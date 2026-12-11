/* TEST ONLY. Loaded before the program (LD_PRELOAD), it replaces the randomness of the
 * operating system with the bytes 0, 1, 2, ...: the bytes of tools/gen_ptau_fixtures.sh, so
 * that the program must write the file that snarkjs wrote. A contribution made this way has a
 * public secret. */
#include <stddef.h>
#include <sys/types.h>

ssize_t getrandom(void *buffer, size_t length, unsigned int flags) {
    (void)flags;
    for (size_t i = 0; i < length; i++) {
        ((unsigned char *)buffer)[i] = (unsigned char)i;
    }
    return (ssize_t)length;
}
