#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
#include "bench.h"

int main(void) {
    printf("hello from static musl aarch64 guest\n");
    fflush(stdout);
    uint64_t checksum = lp_bench_run();
    printf("guest checksum: %016" PRIx64 "\n", checksum);
    fflush(stdout);
    return 0;
}
