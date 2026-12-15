#ifndef LP_LOADER_H
#define LP_LOADER_H
#include <stddef.h>
#include <stdint.h>

/* Gate 1 native ELF runner.
 * Loads a static aarch64 Linux ELF into JIT executable memory, patches
 * every svc #0 site in executable segments to branch to a per-site
 * trampoline that enters the syscall shim, then jumps to the guest entry
 * with a Linux-style stack (argc/argv/envp/auxv).
 * Guest must be built -ffixed-x18 (Apple reserves x18). */

typedef struct {
    int ok;                 /* guest ran and exited cleanly */
    int exit_code;
    int svc_sites;          /* svc sites found + patched */
    double seconds;         /* wall time of guest run */
    char error[256];        /* plain-language failure, empty on success */
    char *output;           /* captured guest stdout+stderr (malloc'd) */
    char *syscall_log;      /* one line per shimmed syscall (malloc'd) */
} lp_result;

/* Run the ELF at path once. Never fabricates: on any failure ok=0 and
 * error says exactly what failed (e.g. JIT mapping refused). */
lp_result lp_run_guest(const char *elf_path);

/* Native baseline: identical bench code compiled into the app. */
uint64_t lp_native_bench(void);

/* --- internals exposed for host unit tests --- */
#define LP_SVC_ENCODING 0xd4000001u
/* Scan buf (len bytes, 4-aligned) for svc #0; write guest VAs of hits to
 * out (capacity cap). Returns total hits found. */
int lp_scan_svc(const uint32_t *buf, size_t len, uint64_t base_va,
                uint64_t *out, int cap);
/* Encode an unconditional branch from `from` to `to` (both guest VAs).
 * Returns 0 if out of +-128MB range. */
uint32_t lp_encode_b(uint64_t from, uint64_t to);
/* Syscall shim dispatch (also called from asm trampoline entry).
 * a0..a5 = Linux args, nr = x8. Returns Linux-style result/-errno. */
long lp_shim(long a0, long a1, long a2, long a3, long a4, long a5, long nr);

#endif
