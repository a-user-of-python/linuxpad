#include "bench.h"
#include <stdlib.h>
#include <string.h>

/* Sieve of Eratosthenes + FNV-1a style mixing over the primes, repeated.
 * Pure compute: no syscalls inside the timed loop, so Gate 1 measures
 * native instruction execution, not shim overhead. */
#define SIEVE_N 2000000u
#define ROUNDS 48u

uint64_t lp_bench_run(void) {
    unsigned char *is_composite = (unsigned char *)malloc(SIEVE_N);
    if (!is_composite) return 0;
    uint64_t hash = 1469598103934665603ULL;
    for (unsigned round = 0; round < ROUNDS; round++) {
        memset(is_composite, 0, SIEVE_N);
        for (uint32_t i = 2; (uint64_t)i * i < SIEVE_N; i++) {
            if (!is_composite[i]) {
                for (uint32_t j = i * i; j < SIEVE_N; j += i)
                    is_composite[j] = 1;
            }
        }
        for (uint32_t i = 2; i < SIEVE_N; i++) {
            if (!is_composite[i]) {
                hash ^= (uint64_t)(i + round);
                hash *= 1099511628211ULL;
                hash ^= hash >> 29;
            }
        }
    }
    free(is_composite);
    return hash;
}
