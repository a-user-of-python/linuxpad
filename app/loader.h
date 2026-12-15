#ifndef LP_LOADER_H
#define LP_LOADER_H
#include <stddef.h>
#include <stdint.h>

/* Gate 1 native ELF runner.
 * Loads a static aarch64 Linux ELF into executable memory, patches every
 * svc #0 site in executable segments to branch to a per-site trampoline
 * that enters the syscall shim, then jumps to the guest entry with a
 * Linux-style stack (argc/argv/envp/auxv).
 * Guest must be built -ffixed-x18 (Apple reserves x18).
 *
 * Executable-memory acquisition (v0.1.1), in order:
 *  1. mmap MAP_JIT (macOS / dynamic-codesigning environments). On
 *     TXM/SPTM iOS devices this always returns EPERM for sideloaded
 *     apps: com.apple.security.cs.allow-jit is a macOS Hardened Runtime
 *     entitlement and does not grant MAP_JIT on iOS.
 *  2. StikDebug TXM protocol: the app asks the attached debugger
 *     (universal.js script) via brk #0xf00d to prepare an RX region,
 *     creates a writable vm_remap alias of the same pages, writes the
 *     guest through the alias, executes through the RX address, then
 *     detaches. The region is cached and reused across runs (allocation
 *     is effectively one-shot per debugger attach).
 *  3. mmap RW + mprotect RX (pre-TXM debugged processes).
 * Guest loads/stores that fault on the RX region (its .data/.bss live
 * there) are emulated through the writable alias by the SIGSEGV handler.
 */

typedef struct {
    int ok;                 /* guest ran and exited cleanly */
    int exit_code;
    int svc_sites;          /* svc sites found + patched */
    int emulated_faults;    /* guest load/store faults emulated via alias */
    double seconds;         /* wall time of guest run */
    char error[384];        /* plain-language failure, empty on success */
    char method[96];        /* how executable memory was obtained */
    char smoke[256];        /* hand-written asm smoke guest result */
    char breadcrumbs[1024]; /* region/entry/last-syscall/fault state */
    char *output;           /* captured guest stdout+stderr (malloc'd) */
    char *syscall_log;      /* one line per shimmed syscall (malloc'd) */
} lp_result;

/* Run the ELF at path once. Never fabricates: on any failure ok=0 and
 * error says exactly what failed (e.g. JIT mapping refused). */
lp_result lp_run_guest(const char *elf_path);

/* Gate 2: run a dynamic glibc aarch64 binary from the embedded Fedora
 * rootfs slice. rootfs_path is the host path of the rootfs directory in
 * the app bundle; guest_path is the Linux path (e.g. "/usr/bin/ls");
 * argv is the full guest argv (argv[0] included). The loader loads the
 * main image + its PT_INTERP interpreter (ld.so) into the executable
 * region arena, patches svc/TPIDR sites in both, and ld.so then loads
 * libraries itself through the shim: file-backed PROT_EXEC mappings
 * land in the arena and are svc/TPIDR-patched before the shim returns.
 * Guest file I/O goes through a virtual FS rooted at rootfs_path
 * (read-only). Same never-fabricate rule as lp_run_guest. */
lp_result lp_run_command(const char *rootfs_path, const char *guest_path,
                         const char *const *argv, int argc);

/* Virtual FS (host-testable): set the host root directory, then
 * translate a guest path (absolute, or relative to the guest cwd) to a
 * host path. Handles /lib64 -> /usr/lib64, /lib -> /usr/lib, /bin ->
 * /usr/bin style fallbacks, and lexical "." / ".." resolution that
 * cannot escape the root. Returns 0 on success (out filled; the file
 * may or may not exist), -1 if the path is invalid. */
void lp_vfs_set_root(const char *root);
int lp_vfs_translate(const char *guest_path, char *out, size_t outlen);
/* Normalize a guest path against the guest cwd into an absolute guest
 * path (lexical, no symlink resolution). Returns 0 on success. */
int lp_vfs_normalize(const char *guest_path, char *out, size_t outlen);
/* Encode one linux_dirent64 record into buf; returns record length
 * (8-aligned) or 0 if it does not fit in cap. Host-testable. */
size_t lp_encode_dirent64(unsigned char *buf, size_t cap, uint64_t ino,
                          uint64_t off, unsigned char type,
                          const char *name);

/* Native baseline: identical bench code compiled into the app. */
uint64_t lp_native_bench(void);

/* Human-readable JIT/process diagnostics: csops status flags (raw hex +
 * decoded CS_DEBUGGED / CS_GET_TASK_ALLOW / CS_ADHOC / CS_RUNTIME),
 * get-task-allow / allow-jit / dynamic-codesigning entitlement presence,
 * cached-region state. Written into buf, always NUL-terminated. */
void lp_jit_diagnostics(char *buf, size_t len);

/* --- internals exposed for host unit tests --- */
#define LP_SVC_ENCODING 0xd4000001u
/* Scan buf (len bytes, 4-aligned) for svc #0; write guest VAs of hits to
 * out (capacity cap). Returns total hits found. */
int lp_scan_svc(const uint32_t *buf, size_t len, uint64_t base_va,
                uint64_t *out, int cap);
/* Encode an unconditional branch from `from` to `to` (both guest VAs).
 * Returns 0 if out of +-128MB range. */
uint32_t lp_encode_b(uint64_t from, uint64_t to);
/* Build one svc trampoline at stub (32 bytes): ldr x17,ret; ldr x16,shim;
 * br x16; nop; .quad ret; .quad shim. Literals are 8-aligned (v0.1.1 put
 * them at +12/+20, unaligned). Returns bytes used (32). Host-testable. */
#define LP_TRAMP_SZ 32u
int lp_build_trampoline(unsigned char *stub, uint64_t ret_addr,
                        uint64_t shim_addr);
/* TPIDR_EL0 virtualization (v0.1.3): XNU does not preserve TPIDR_EL0
 * for EL0 code (Darwin TLS uses TPIDRRO_EL0); on device the guest's
 * musl TLS base was clobbered to 0x1007 across the bench, so
 * __errno_location returned 0xf63 and __libc_free segfaulted.
 * Every mrs/msr TPIDR_EL0 site is patched to a trampoline that
 * loads/stores a host-maintained cell instead of the real register. */
#define LP_MRS_TPIDR_BASE 0xd53bd040u
#define LP_MSR_TPIDR_BASE 0xd51bd040u
#define LP_TPIDR_TRAMP_SZ 48u
int lp_is_tpidr(uint32_t instr); /* 1=mrs, 2=msr, 0=neither */
/* Gate 2: system registers glibc/ld.so read that trap at EL0 on iOS
 * (MIDR_EL1 in init_cpu_features, GCSPR_EL0 shadow-stack, POR_EL0).
 * If instr is one of those mrs/msr sites, write the replacement
 * (mov Xt,#0 for mrs, nop for msr POR) to *out and return 1. */
int lp_patch_sysreg(uint32_t instr, uint32_t *out);
int lp_build_tpidr_trampoline(unsigned char *stub, uint64_t stub_rx,
                              uint64_t ret_addr, uint64_t cell_addr,
                              uint32_t instr);
/* Build the hand-written asm smoke guest at dst (executed at rx_base):
 * write(1,"smoke-ok\n",9) via the shim entry, then exit_group(42) via
 * the shim. Separates loader/entry/shim bugs from musl startup bugs.
 * Returns bytes used. Host-testable (encoding only). */
size_t lp_build_smoke(unsigned char *dst, uint64_t rx_base,
                      uint64_t shim_addr);
/* Syscall shim dispatch (also called from asm trampoline entry).
 * a0..a5 = Linux args, nr = x8. Returns Linux-style result/-errno. */
long lp_shim(long a0, long a1, long a2, long a3, long a4, long a5, long nr);

/* Register file snapshot for load/store fault emulation. x[29]=fp,
 * x[30]=lr; sp/pc separate. v[] holds FP/SIMD regs as lo/hi halves. */
typedef struct {
    uint64_t x[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t v[32][2];
} lp_regs;

/* Emulate one guest load/store instruction that faulted on the RX region
 * [rx_base, rx_base+rx_size), performing the memory access through the
 * writable alias (effective_addr + alias_delta). Updates regs (including
 * writeback) but NOT pc; caller advances pc by 4 on success.
 * Returns 1 if emulated, 0 if the instruction form is unsupported or the
 * effective address is outside the region. Host-testable. */
int lp_emulate_fault(uint32_t instr, lp_regs *regs,
                     uint64_t rx_base, uint64_t rx_size,
                     int64_t alias_delta);

#endif
