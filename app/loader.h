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
 *  3. mmap RW + mprotect RX (pre-TXM debugged processes) — only kept
 *     if a probe `ret` proves the region executes (v0.2.3); on TXM
 *     the flip silently grants no execute, so the probe faults and
 *     acquisition fails plainly naming the TXM-protocol failure
 *     instead of caching a dead region. Every attempt is logged in
 *     the diagnostics; the TXM prepare is retried 3x.
 * Guest loads/stores that fault on the RX region (its .data/.bss live
 * there) are emulated through the writable alias by the SIGSEGV handler.
 */

typedef struct {
    int ok;                 /* guest ran and exited cleanly */
    int exit_code;
    int svc_sites;          /* svc sites found + patched */
    int emulated_faults;    /* guest load/store faults emulated via alias */
    double seconds;         /* wall time of guest run */
    char error[768];        /* plain-language failure, empty on success */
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

/* Per-run watchdog (v0.2.4): guest runs are interrupted after this
 * many seconds and reported as a plain timeout with breadcrumbs,
 * instead of freezing Run-all. */
int lp_watchdog_seconds(void);
/* Live guest status line (phase/elapsed/syscalls/last/faults/
 * watchdog_armed/traced), polled by UI heartbeat while a command
 * runs (v0.2.8). Guest entry is refused while traced==1 (v0.2.9):
 * a debugger still attached at entry stops the whole process on
 * any unpatched trap. */
void lp_guest_status(char *buf, size_t len);
/* Max consecutive repeats of one syscall number in the last run
 * (spin detection for timeout breadcrumbs). Host-testable. */
long lp_syscall_repeat_max(void);

/* Native baseline: identical bench code compiled into the app. */
uint64_t lp_native_bench(void);

/* Human-readable JIT/process diagnostics: csops status flags (raw hex +
 * decoded CS_DEBUGGED / CS_GET_TASK_ALLOW / CS_ADHOC / CS_RUNTIME),
 * get-task-allow / allow-jit / dynamic-codesigning entitlement presence,
 * cached-region state. Written into buf, always NUL-terminated. */
void lp_jit_diagnostics(char *buf, size_t len);
/* 1 if a debugger is attached right now (P_TRACED), 0 if not,
 * -1 unknown. CS_DEBUGGED is sticky and does NOT imply this. */
int lp_jit_traced(void);
/* Prepare/cache the executable region NOW (Gate 2 size), while the
 * StikDebug script is freshly attached and in its dispatch loop.
 * v0.2.6: deferring the TXM prepare brk until a command tap (long
 * after attach) froze on device even with the debugger attached --
 * by tap time the script may no longer be servicing breakpoints,
 * and a brk then stops the whole process. The integration order is:
 * attach -> prepare -> detach -> workload. Returns 0 on success. */
int lp_prepare_region(char *err, size_t errlen);
/* 1 if a probe-verified region is already cached. */
int lp_region_ready(void);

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
/* Guest brk patching (v0.2.8): brk #imm in guest text branches to a
 * trap trampoline entering the shim, so a glibc trap/abort cannot
 * stop the whole process via an attached debugger. */
/* Trap trampoline layout (56 bytes): mov x8,#9998; ldr x0,site;
 * ldr x1,orig_instr; ldr x17,site+4 (shim-entry return address --
 * v0.2.8 never set x17, and its mov/ldr encodings were wrong);
 * ldr x16,shim; br x16; literals site/ret/shim/orig at +24/+32/
 * +40/+48 (8-aligned). The builder defaults orig to brk #0; the
 * patcher overwrites the +48 literal with the actual brk word so
 * the shim can record fault_pc/fault_instr. */
#define LP_TRAP_TRAMP_SZ 56u
#define LP_TRAP_TRAMP_ORIG_OFF 48u
int lp_is_brk(uint32_t instr);
int lp_build_trap_trampoline(unsigned char *stub, uint64_t site,
                             uint64_t shim_addr);
int lp_run_timed_out(double elapsed, long syscalls, long faults);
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
 * (MIDR_EL1 in init_cpu_features, GCSPR_EL0 shadow-stack, POR_EL0,
 * TPIDR2_EL0 SME state). If instr is one of those mrs/msr sites,
 * write the replacement (mov Xt,#0 for mrs, nop for msr) to *out
 * and return 1. mrs DCZID_EL0 is replaced with mov Xt,#0x14
 * (DZP=1: DC ZVA prohibited, block size 64) so glibc/musl memset
 * never selects the dc zva path -- on device (v0.2.1) ld.so memset
 * read the real DCZID_EL0, saw ZVA allowed with 64-byte blocks,
 * and SIGBUSed executing dc zva against the TXM RX region. */
int lp_patch_sysreg(uint32_t instr, uint32_t *out);
/* mrs CTR_EL0 sites (glibc sysconf cache sizes, pcre2 clear_cache):
 * replaced via a constant trampoline (value does not fit movz).
 * LP_CTR_EL0_VALUE advertises 64-byte I/D lines with IDC+DIC set
 * (no cache maintenance needed to instruction/data coherence),
 * consistent with the NOPed dc/ic maintenance below. */
#define LP_CTR_EL0_VALUE 0x30040004u
int lp_is_ctr(uint32_t instr);
#define LP_CONST_TRAMP_SZ 48u
int lp_build_const_trampoline(unsigned char *stub, uint64_t stub_rx,
                              uint64_t ret_addr, uint64_t value,
                              uint32_t instr);
/* Cache-maintenance / cache-zeroing system instructions. On iOS EL0
 * these trap (SIGBUS) against the TXM RX region; v0.2.1 device
 * evidence: ld.so memset dc zva at VA 0x1eee4. Classification is by
 * exact encoding (mask ~31), never by SYS-op fields alone: the
 * executable LOAD segment also holds .rodata, and a field-wide
 * pattern would eventually match a literal-pool word.
 * Returns 1 for pure maintenance ops (dc cvau/cvac/cvap/cvadp/
 * civac/ivac/isw/csw/cisw/gva, ic ivau/iallu/ialluis) which the
 * patcher NOPs -- safe because the host invalidates icache after
 * patching and the RW alias is the same physical pages, so there
 * is no guest-visible coherence to maintain. Returns 2 for
 * dc zva / dc gzva, which are DATA operations (zero a 64-byte
 * block) and must NOT be NOPed: the patcher branches to a
 * trampoline that zeroes the block with ordinary stores (which
 * fault-emulate through the alias on the RX region). */
int lp_cache_op(uint32_t instr);
#define LP_ZVA_TRAMP_SZ 64u
int lp_build_zva_trampoline(unsigned char *stub, uint64_t stub_rx,
                            uint64_t ret_addr, uint32_t instr);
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
