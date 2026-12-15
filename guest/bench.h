#ifndef LP_BENCH_H
#define LP_BENCH_H
#include <stdint.h>
/* Deterministic compute workload shared verbatim by the guest ELF and the
 * native in-app baseline. Returns a checksum; both sides must agree. */
uint64_t lp_bench_run(void);
#endif
