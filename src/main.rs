//! Command line: the commands and options of snarkjs for the steps this program implements.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ptau_native::contribute::{self, contribute, Outcome};
#[cfg(feature = "gpu")]
use ptau_native::contribute_ptau::contribute_ptau_on_gpu;
use ptau_native::contribute_ptau::{check_files, contribute_ptau, PtauOutcome};
use ptau_native::export_challenge::{export_challenge, Exported};
use ptau_native::format;
use ptau_native::import_response::import_response;
#[cfg(feature = "gpu")]
use ptau_native::import_response::import_response_on_gpu;
use ptau_native::keypair::HASH_BYTES;
use ptau_native::log::{self, Level};
use ptau_native::prepare_phase2::{self, prepare_phase2, Prepared};
use ptau_native::rng::Rng;
use ptau_native::secure::{protect_process, wipe_stack, Memory};
use zeroize::{Zeroize, Zeroizing};

/// The longest random text read from the terminal, in bytes. The buffer has this size from the
/// start: one that grows leaves copies of the text behind.
const MAX_TEXT_BYTES: usize = 4096;
/// More worker threads than any machine has processors.
const MAX_THREADS: usize = 4096;

const USAGE: &str = "\
Usage:
  ptau-native powersoftau contribute <powersoftau.ptau> <new_powersoftau.ptau> [options]
  ptau-native ptc <powersoftau.ptau> <new_powersoftau.ptau> [options]

    Contributes to a `.ptau` file and writes the new `.ptau` file, as
    `snarkjs powersoftau contribute` does.

  ptau-native powersoftau challenge contribute <curve> <challenge> [response] [options]
  ptau-native ptcc <curve> <challenge> [response] [options]

    Contributes to a challenge file, which `powersoftau export challenge` writes, and writes
    the response file that `powersoftau import response` reads. The curve must be bls12381.
    Without a response name, `.response` replaces the extension of the challenge name.

  ptau-native powersoftau export challenge <powersoftau.ptau> [challenge] [options]
  ptau-native ptec <powersoftau.ptau> [challenge] [options]

    Writes the challenge file of a `.ptau` file, as `snarkjs powersoftau export challenge`
    does. Without a name, the file is `challenge`.

  ptau-native powersoftau import response <powersoftau.ptau> <response> <new_powersoftau.ptau> [options]
  ptau-native ptir <powersoftau.ptau> <response> <new_powersoftau.ptau> [options]

    Writes the new `.ptau` file from the old one and a response file, as
    `snarkjs powersoftau import response` does, after validating every point of the
    response. It does not verify the contribution: run `snarkjs powersoftau verify` on the
    new file.

  ptau-native powersoftau prepare phase2 <powersoftau.ptau> <new_powersoftau.ptau> [options]
  ptau-native pt2 <powersoftau.ptau> <new_powersoftau.ptau> [options]

    Writes the `.ptau` file with the points in the Lagrange basis, as
    `snarkjs powersoftau prepare phase2` does, and validates every point of the old
    file. The new file is three times the old one, and a large ceremony needs a third of
    the old one more while the command runs. Run `snarkjs powersoftau verify` on the new
    file.

Options:
  -n=<name>, --name=<name>      (new .ptau files only) a name for the contribution, written in
                                the new file: 1 to 64 characters (most emoji count as two)
  -e=<text>, --entropy=<text>   (contributions only) a text of your choice, used as extra
                                randomness. Leave the option out and the program asks you to
                                type the text, which is safer: an option stays visible in the
                                process list and in the shell history
  -t=<n>, --threads=<n>         worker threads (default: all the processors)
  -v, --verbose                 print the progress, and more about what was done
  --allow-swap                  (contributions only) run even if secrets could be written to
                                swap space
  --gpu                         validate the points on the GPU, and multiply them there in a
                                contribution; in a preparation, compute the Lagrange points
                                there (a build with the `gpu` feature); the file written is
                                the same file
  -h, --help                    this text";

/// A hash as snarkjs prints it: four lines of four groups of eight hexadecimal digits.
fn format_hash(hash: &[u8; HASH_BYTES]) -> String {
    let mut lines = Vec::new();
    for line in hash.chunks(16) {
        let groups: Vec<String> = line.chunks(4).map(|g| g.iter().map(|b| format!("{b:02x}")).collect()).collect();
        lines.push(format!("\t\t{}", groups.join(" ")));
    }
    lines.join("\n")
}

/// Reads one line of standard input into `line`, without its end-of-line characters. Returns
/// whether the input had anything left.
///
/// It reads byte by byte from the descriptor: the buffer of `std::io::Stdin` would keep a copy
/// of the text that nothing erases.
fn read_line_unbuffered(line: &mut Vec<u8>) -> Result<bool, String> {
    #[cfg(unix)]
    let mut input = {
        use std::os::fd::AsFd;
        std::fs::File::from(io::stdin().as_fd().try_clone_to_owned().map_err(|e| e.to_string())?)
    };
    #[cfg(not(unix))]
    let mut input = io::stdin();
    let mut byte = [0u8; 1];
    let mut any = false;
    while input.read(&mut byte).map_err(|e| e.to_string())? == 1 {
        any = true;
        if byte[0] == b'\n' {
            break;
        }
        if line.len() == line.capacity() {
            line.zeroize();
            return Err(format!("the random text is longer than {} bytes", line.capacity()));
        }
        line.push(byte[0]);
    }
    byte.zeroize();
    while line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(any)
}

/// Asks for the random text until one is typed, as snarkjs does.
fn ask_entropy() -> Result<Zeroizing<Vec<u8>>, String> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_TEXT_BYTES));
    loop {
        print!("Enter a random text. (Entropy): ");
        io::stdout().flush().map_err(|e| e.to_string())?;
        if !read_line_unbuffered(&mut line)? {
            return Err("no random text: the input ended".into());
        }
        if !line.is_empty() {
            return Ok(line);
        }
    }
}

struct Options {
    positional: Vec<String>,
    name: Option<String>,
    entropy: Option<Zeroizing<Vec<u8>>>,
    threads: Option<usize>,
    allow_swap: bool,
    gpu: bool,
    verbose: bool,
    help: bool,
}

/// snarkjs's convention: an argument that starts with `-` is an option, `name` or `name=value`,
/// with any number of leading dashes.
fn parse(arguments: impl Iterator<Item = String>) -> Result<Options, String> {
    let mut options = Options { positional: Vec::new(), name: None, entropy: None, threads: None, allow_swap: false, gpu: false, verbose: false, help: false };
    for argument in arguments {
        let Some(option) = argument.strip_prefix('-') else {
            options.positional.push(argument);
            continue;
        };
        let (name, value) = match option.trim_start_matches('-').split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (option.trim_start_matches('-'), None),
        };
        match (name, value) {
            ("n" | "name", Some(name)) => options.name = Some(name.to_owned()),
            ("e" | "entropy", Some(text)) => options.entropy = Some(Zeroizing::new(text.as_bytes().to_vec())),
            ("t" | "threads", Some(n)) => {
                let n: usize = n.parse().map_err(|_| format!("threads: `{n}` is not a number"))?;
                if !(1..=MAX_THREADS).contains(&n) {
                    return Err(format!("threads: 1 to {MAX_THREADS}"));
                }
                options.threads = Some(n);
            }
            ("allow-swap", None) => options.allow_swap = true,
            ("gpu", None) => options.gpu = true,
            ("h" | "help", None) => options.help = true,
            ("v" | "verbose", None) => options.verbose = true,
            _ => return Err(format!("option not understood: {argument}")),
        }
    }
    Ok(options)
}

/// The lines of a report: the hashes, as snarkjs prints them, and with `-v` the rest. The file
/// written is the same wherever it was computed, so the rest says when it was the GPU.
struct Report(String);

impl Report {
    fn hash(&mut self, title: &str, hash: &[u8; HASH_BYTES]) {
        let line = log::line(Level::Info, format_args!("{title}: \n{}", format_hash(hash)), log::stdout_colours());
        self.0 += &(line + "\n");
    }

    fn more(&mut self, text: std::fmt::Arguments) {
        if log::is_verbose() {
            self.0 += &(log::line(Level::Debug, text, log::stdout_colours()) + "\n");
        }
    }

    fn device_points(&mut self, points: u64) {
        if points != 0 {
            self.more(format_args!("Points multiplied by the GPU: {points}"));
        }
    }
}

/// What a contribution to a challenge prints when it succeeds.
fn report(outcome: &Outcome, response: &Path) -> String {
    let mut report = Report(String::new());
    report.hash("Claimed Previous Response Hash", &outcome.previous_response_hash);
    report.hash("Current Challenge Hash", &outcome.challenge_hash);
    report.hash("Contribution Response Hash", &outcome.response_hash);
    report.device_points(outcome.device_points);
    report.more(format_args!("Response written to {}", response.display()));
    report.0
}

fn warn(text: std::fmt::Arguments) {
    log::complain(Level::Warn, text);
}

/// Protects the secrets of the process that is about to make them: before any exists.
fn protect(options: &Options, threads: usize, input_bytes: u64) -> Result<(), String> {
    match protect_process(threads, input_bytes, options.gpu).map_err(|e| format!("protecting the process: {e}"))? {
        Memory::Locked => {}
        Memory::NoSwap => warn(format_args!("memory is not locked in RAM; this machine has no swap space, so nothing can be written to it")),
        Memory::Swappable if options.allow_swap => warn(format_args!("WARNING: secrets could be written to swap space (--allow-swap)")),
        Memory::Swappable => {
            return Err("memory cannot be locked in RAM and this machine has swap space, so a secret could be written to disk.\n\
                 Raise the limit on locked memory (`ulimit -l unlimited`; with --gpu nothing less will do), turn swap off, \
                 or pass --allow-swap."
                .into())
        }
    }
    Ok(())
}

/// The generator of the secrets, from the randomness of the operating system and the text of
/// the contributor: the one of the option, or the one asked for here.
fn make_rng(entropy: Option<Zeroizing<Vec<u8>>>) -> Result<Box<Rng>, String> {
    let mut text = match entropy {
        Some(text) if !text.is_empty() => {
            warn(format_args!("a text given with -e is not erased: it stays in the arguments of this process"));
            text
        }
        _ => ask_entropy()?,
    };
    let mut os_random = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut os_random[..]).map_err(|e| format!("randomness of the operating system: {e}"))?;
    let rng = match std::str::from_utf8(&text) {
        Ok(text) => Rng::from_entropy(&os_random, text),
        Err(_) => return Err("the random text must be valid UTF-8".into()),
    };
    // erased where they are: moving them into `drop` would leave these copies behind
    os_random.zeroize();
    text.zeroize();
    wipe_stack();
    Ok(rng)
}

fn run_contribute(challenge: &Path, response: &Path, mut options: Options, threads: usize) -> Result<(), String> {
    if options.name.is_some() {
        return Err("a response file has no place for a name: give it to `snarkjs powersoftau import response`".into());
    }
    // what can be refused without the contributor's text is refused before asking for it
    let size = std::fs::metadata(challenge).map_err(|e| format!("{}: {e}", challenge.display()))?.len();
    if format::power_of_challenge_size(size).is_none() {
        return Err(contribute::Error::ChallengeSize(size).to_string());
    }

    if options.gpu && !cfg!(feature = "gpu") {
        return Err("this program was built without the GPU backend (build it with `--features gpu`)".into());
    }

    protect(&options, threads, 0)?;

    // a GPU that cannot be used is found out before the contributor types anything
    #[cfg(feature = "gpu")]
    let mut device = if options.gpu { Some(contribute::open_gpu().map_err(|e| e.to_string())?) } else { None };

    let mut rng = make_rng(options.entropy.take())?;

    // the contribution wipes the generator as soon as it has drawn the keys
    #[cfg(feature = "gpu")]
    let outcome = match device.as_mut() {
        Some(device) => contribute::contribute_on_gpu(challenge, response, &mut rng, threads, device),
        None => contribute(challenge, response, &mut rng, threads),
    };
    #[cfg(not(feature = "gpu"))]
    let outcome = contribute(challenge, response, &mut rng, threads);
    let outcome = outcome.map_err(|e| e.to_string())?;

    let printed = io::stdout()
        .write_all(report(&outcome, response).as_bytes())
        .map_err(|e| format!("the response was written to {}, but its hashes could not be printed: {e}", response.display()));
    // the factors were erased on the device after every batch; this frees its memory
    #[cfg(feature = "gpu")]
    if let Some(Err(e)) = device.map(|device| device.close()) {
        warn(format_args!("WARNING: the response is complete, but the memory of the GPU could not be freed: {e}"));
    }
    printed
}

/// What a contribution to a `.ptau` file prints when it succeeds. snarkjs does not print the
/// first hash: it is the one to compare with the contribution before.
fn report_ptau(outcome: &PtauOutcome, new: &Path) -> String {
    let mut report = Report(String::new());
    report.more(format_args!("Power: {}", outcome.power));
    report.more(format_args!("Contribution: #{}", outcome.contributions));
    report.hash("Current Challenge Hash", &outcome.challenge_hash);
    report.hash("Contribution Response Hash imported", &outcome.response_hash);
    report.hash("Next Challenge Hash", &outcome.next_challenge_hash);
    report.device_points(outcome.device_points);
    report.more(format_args!("New file written to {}", new.display()));
    report.0
}

fn run_contribute_ptau(old: &Path, new: &Path, mut options: Options, threads: usize) -> Result<(), String> {
    if options.gpu && !cfg!(feature = "gpu") {
        return Err("this program was built without the GPU backend (build it with `--features gpu`)".into());
    }
    // what can be refused without the contributor's text is refused before asking for it
    let checked = check_files(old, new, options.name.as_deref()).map_err(|e| match e {
        contribute::Error::Ptau(_) => format!("{}: {e}", old.display()),
        _ => e.to_string(),
    })?;
    if checked.prepared {
        warn(format_args!("WARNING: Contributing into a file that has phase2 calculated. You will have to prepare phase2 again."));
    }

    // the records of the old file stay in memory for the whole contribution
    protect(&options, threads, checked.records_bytes as u64)?;

    // a GPU that cannot be used is found out before the contributor types anything
    #[cfg(feature = "gpu")]
    let mut device = if options.gpu { Some(contribute::open_gpu().map_err(|e| e.to_string())?) } else { None };

    let mut rng = make_rng(options.entropy.take())?;

    // the contribution wipes the generator as soon as it has drawn the keys
    let name = options.name.as_deref();
    #[cfg(feature = "gpu")]
    let outcome = match device.as_mut() {
        Some(device) => contribute_ptau_on_gpu(old, new, name, &mut rng, threads, device),
        None => contribute_ptau(old, new, name, &mut rng, threads),
    };
    #[cfg(not(feature = "gpu"))]
    let outcome = contribute_ptau(old, new, name, &mut rng, threads);
    let outcome = outcome.map_err(|e| e.to_string())?;

    let printed = io::stdout()
        .write_all(report_ptau(&outcome, new).as_bytes())
        .map_err(|e| format!("the new file was written to {}, but its hashes could not be printed: {e}", new.display()));
    // the factors were erased on the device after every batch; this frees its memory
    #[cfg(feature = "gpu")]
    if let Some(Err(e)) = device.map(|device| device.close()) {
        warn(format_args!("WARNING: the new file is complete, but the memory of the GPU could not be freed: {e}"));
    }
    printed
}

/// The two commands that make no secret take none of the options about secrets.
fn no_secret_options(options: &Options, command: &str) -> Result<(), String> {
    if options.entropy.is_some() || options.allow_swap {
        return Err(format!("`{command}` uses no secret: it takes neither a random text nor --allow-swap"));
    }
    Ok(())
}

/// What an export prints when it succeeds: the two hashes that snarkjs prints.
fn report_export(exported: &Exported, challenge: &Path) -> String {
    let mut report = Report(String::new());
    report.more(format_args!("Power: {}", exported.power));
    report.more(format_args!("Contributions: {}", exported.contributions));
    report.hash("Last Response Hash", &exported.last_response_hash);
    report.hash("New Challenge Hash", &exported.challenge_hash);
    report.more(format_args!("Challenge written to {}", challenge.display()));
    report.0
}

fn run_export(old: &Path, challenge: &Path, options: Options, threads: usize) -> Result<(), String> {
    no_secret_options(&options, "powersoftau export challenge")?;
    if options.gpu {
        return Err("`powersoftau export challenge` has no arithmetic for a GPU: run it without --gpu".into());
    }
    if options.name.is_some() {
        return Err("a challenge file has no place for a name".into());
    }
    // a file or a name that cannot be used is refused before the work, not after it
    check_files(old, challenge, None).map_err(|e| match e {
        contribute::Error::Ptau(_) => format!("{}: {e}", old.display()),
        _ => e.to_string(),
    })?;
    let exported = export_challenge(old, challenge, threads).map_err(|e| match e {
        contribute::Error::Ptau(_) | contribute::Error::Point { .. } | contribute::Error::ChallengeMismatch => format!("{}: {e}", old.display()),
        _ => e.to_string(),
    })?;
    io::stdout()
        .write_all(report_export(&exported, challenge).as_bytes())
        .map_err(|e| format!("the challenge was written to {}, but its hashes could not be printed: {e}", challenge.display()))
}

fn run_prepare(old: &Path, new: &Path, options: Options, threads: usize) -> Result<(), String> {
    no_secret_options(&options, "powersoftau prepare phase2")?;
    if options.gpu && !cfg!(feature = "gpu") {
        return Err("this program was built without the GPU backend (build it with `--features gpu`)".into());
    }
    if options.name.is_some() {
        return Err("a preparation is not a contribution: it has no name".into());
    }
    // a file or a name that cannot be used is refused before the work, not after it
    prepare_phase2::check_files(old, new).map_err(|e| match e {
        contribute::Error::Ptau(_) => format!("{}: {e}", old.display()),
        _ => e.to_string(),
    })?;
    #[cfg(feature = "gpu")]
    let mut device = if options.gpu { Some(prepare_phase2::open_gpu().map_err(|e| e.to_string())?) } else { None };
    #[cfg(feature = "gpu")]
    let prepared = match device.as_mut() {
        Some(device) => prepare_phase2::prepare_phase2_with(old, new, device, threads),
        None => prepare_phase2(old, new, threads),
    };
    #[cfg(not(feature = "gpu"))]
    let prepared = prepare_phase2(old, new, threads);
    let prepared: Prepared = prepared.map_err(|e| match e {
        contribute::Error::Ptau(_) | contribute::Error::Point { .. } => format!("{}: {e}", old.display()),
        _ => e.to_string(),
    })?;
    let mut report = Report(String::new());
    report.more(format_args!("Power: {}", prepared.power));
    report.more(format_args!("Contributions: {}", prepared.contributions));
    #[cfg(feature = "gpu")]
    if let Some(device) = &device {
        report.more(format_args!("Points transformed by the GPU: {}", device.points()));
    }
    report.more(format_args!("New file written to {}", new.display()));
    let printed = io::stdout()
        .write_all(report.0.as_bytes())
        .map_err(|e| format!("the new file was written to {}, but that could not be printed: {e}", new.display()));
    #[cfg(feature = "gpu")]
    if let Some(Err(e)) = device.map(|device| device.close()) {
        warn(format_args!("WARNING: the new file is complete, but the memory of the GPU could not be freed: {e}"));
    }
    printed
}

/// What an import prints when it succeeds: the two hashes that snarkjs prints.
fn report_import(outcome: &PtauOutcome, new: &Path) -> String {
    let mut report = Report(String::new());
    report.more(format_args!("Power: {}", outcome.power));
    report.more(format_args!("Contribution: #{}", outcome.contributions));
    report.hash("Contribution Response Hash imported", &outcome.response_hash);
    report.hash("Next Challenge Hash", &outcome.next_challenge_hash);
    if outcome.device_points != 0 {
        report.more(format_args!("Points validated by the GPU: {}", outcome.device_points));
    }
    report.more(format_args!("New file written to {}", new.display()));
    report.0
}

fn run_import(old: &Path, response: &Path, new: &Path, options: Options, threads: usize) -> Result<(), String> {
    no_secret_options(&options, "powersoftau import response")?;
    if options.gpu && !cfg!(feature = "gpu") {
        return Err("this program was built without the GPU backend (build it with `--features gpu`)".into());
    }
    let name = options.name.as_deref();
    // a file or a name that cannot be used is refused before the work, not after it
    check_files(old, new, name).map_err(|e| match e {
        contribute::Error::Ptau(_) => format!("{}: {e}", old.display()),
        _ => e.to_string(),
    })?;
    #[cfg(feature = "gpu")]
    let mut device = if options.gpu { Some(contribute::open_gpu().map_err(|e| e.to_string())?) } else { None };
    #[cfg(feature = "gpu")]
    let outcome = match device.as_mut() {
        Some(device) => import_response_on_gpu(old, response, new, name, threads, device),
        None => import_response(old, response, new, name, threads),
    };
    #[cfg(not(feature = "gpu"))]
    let outcome = import_response(old, response, new, name, threads);
    let outcome = outcome.map_err(|e| match e {
        contribute::Error::Ptau(_) => format!("{}: {e}", old.display()),
        contribute::Error::Point { .. } | contribute::Error::ResponseSize { .. } | contribute::Error::OtherChallenge => format!("{}: {e}", response.display()),
        _ => e.to_string(),
    })?;
    let printed = io::stdout()
        .write_all(report_import(&outcome, new).as_bytes())
        .map_err(|e| format!("the new file was written to {}, but its hashes could not be printed: {e}", new.display()));
    #[cfg(feature = "gpu")]
    if let Some(Err(e)) = device.map(|device| device.close()) {
        warn(format_args!("WARNING: the new file is complete, but the memory of the GPU could not be freed: {e}"));
    }
    printed
}

fn run() -> Result<(), String> {
    let mut arguments = Vec::new();
    for argument in std::env::args_os().skip(1) {
        arguments.push(argument.into_string().map_err(|_| "arguments must be valid UTF-8".to_string())?);
    }
    let mut options = parse(arguments.into_iter())?;
    log::set_verbose(options.verbose);
    if options.help {
        println!("{USAGE}");
        return Ok(());
    }
    let positional = std::mem::take(&mut options.positional);
    let names: Vec<&str> = positional.iter().map(String::as_str).collect();
    let threads = match options.threads {
        Some(n) => n,
        None => std::thread::available_parallelism().map_err(|e| format!("number of processors: {e}"))?.get(),
    };
    let (curve, challenge, response) = match names[..] {
        ["powersoftau", "contribute", old, new] | ["ptc", old, new] => {
            return run_contribute_ptau(Path::new(old), Path::new(new), options, threads);
        }
        ["powersoftau", "export", "challenge", old] | ["ptec", old] => {
            return run_export(Path::new(old), Path::new("challenge"), options, threads);
        }
        ["powersoftau", "export", "challenge", old, challenge] | ["ptec", old, challenge] => {
            return run_export(Path::new(old), Path::new(challenge), options, threads);
        }
        ["powersoftau", "import", "response", old, response, new] | ["ptir", old, response, new] => {
            return run_import(Path::new(old), Path::new(response), Path::new(new), options, threads);
        }
        ["powersoftau", "prepare", "phase2", old, new] | ["pt2", old, new] => {
            return run_prepare(Path::new(old), Path::new(new), options, threads);
        }
        ["powersoftau", "challenge", "contribute", curve, challenge] | ["ptcc", curve, challenge] => (curve, challenge, None),
        ["powersoftau", "challenge", "contribute", curve, challenge, response] | ["ptcc", curve, challenge, response] => {
            (curve, challenge, Some(response))
        }
        _ => return Err(format!("command not understood\n\n{USAGE}")),
    };
    // snarkjs compares curve names without case and punctuation
    let normalized: String = curve.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_uppercase();
    if normalized != "BLS12381" {
        return Err(format!("curve not supported: {curve} (this program works on bls12381 only)"));
    }
    let challenge = Path::new(challenge);
    let response = response.map_or_else(|| challenge.with_extension("response"), PathBuf::from);
    run_contribute(challenge, &response, options, threads)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            log::complain(Level::Error, format_args!("{message}"));
            ExitCode::FAILURE
        }
    }
}
