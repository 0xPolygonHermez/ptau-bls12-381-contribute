//! The lines the program prints, in the form of the logger of snarkjs: a level, the name of the
//! program and the text.

use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// Whether `debug` lines are printed. Off until a program turns it on: the library is silent.
static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Turns the `debug` lines on or off: the `-v` option of the program.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

pub fn is_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

/// One line, without its end: the level padded as snarkjs pads it, then `ptau-native: ` and the
/// text. `colours` adds the escape sequences that snarkjs writes.
pub fn line(level: Level, text: fmt::Arguments, colours: bool) -> String {
    let (tag, colour) = match level {
        Level::Debug => ("[DEBUG] ", 6),
        Level::Info => ("[INFO]  ", 2),
        Level::Warn => ("[WARN]  ", 3),
        Level::Error => ("[ERROR] ", 1),
    };
    if colours {
        format!("\x1b[3{colour};22m{tag}\x1b[39;1mptau-native\x1b[0m: {text}")
    } else {
        format!("{tag}ptau-native: {text}")
    }
}

/// Whether standard output is a terminal: only there are the lines coloured, so that a log
/// file holds plain text.
pub fn stdout_colours() -> bool {
    static COLOURS: OnceLock<bool> = OnceLock::new();
    *COLOURS.get_or_init(|| io::stdout().is_terminal())
}

/// A `debug` line on standard output, if they are on. A line that cannot be written is lost:
/// it does not stop a contribution.
pub fn debug(text: fmt::Arguments) {
    if is_verbose() {
        let _ = writeln!(io::stdout().lock(), "{}", line(Level::Debug, text, stdout_colours()));
    }
}

/// A `warn` or `error` line on standard error.
pub fn complain(level: Level, text: fmt::Arguments) {
    let error = io::stderr();
    let _ = writeln!(error.lock(), "{}", line(level, text, error.is_terminal()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_the_form_of_snarkjs() {
        assert_eq!(line(Level::Info, format_args!("Next Challenge Hash: "), false), "[INFO]  ptau-native: Next Challenge Hash: ");
        assert_eq!(line(Level::Debug, format_args!("processing: tauG1: {}/{}", 0, 15), false), "[DEBUG] ptau-native: processing: tauG1: 0/15");
        assert_eq!(line(Level::Warn, format_args!("w"), false), "[WARN]  ptau-native: w");
        assert_eq!(line(Level::Error, format_args!("e"), false), "[ERROR] ptau-native: e");
        // the bytes snarkjs writes for `[INFO]  snarkJS: text`, with the other name
        assert_eq!(line(Level::Info, format_args!("text"), true), "\x1b[32;22m[INFO]  \x1b[39;1mptau-native\x1b[0m: text");
        assert_eq!(line(Level::Debug, format_args!("text"), true), "\x1b[36;22m[DEBUG] \x1b[39;1mptau-native\x1b[0m: text");
    }
}
