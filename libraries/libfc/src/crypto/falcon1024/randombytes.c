#include "randombytes.h"

#include <stdlib.h>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
int randombytes(uint8_t *output, size_t n) {
    if (n == 0) {
        return 0;
    }
    if (BCryptGenRandom(NULL, output, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        abort();
    }
    return 0;
}
#else
#include <unistd.h>
#include <sys/random.h>
int randombytes(uint8_t *output, size_t n) {
    uint8_t *p = output;
    while (n) {
        size_t chunk = n > 256 ? 256 : n;
        if (getentropy(p, chunk) != 0) {
            abort();
        }
        p += chunk;
        n -= chunk;
    }
    return 0;
}
#endif
