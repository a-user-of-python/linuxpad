#include "loader.h"
#include "../guest/bench.h"

#include <errno.h>
#include <setjmp.h>
#define _XOPEN_SOURCE 700
#include <signal.h>
#ifdef __APPLE__
#include <sys/ucontext.h>
#endif
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/mman.h>
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef __APPLE__
#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <sys/sysctl.h>
#ifndef MAP_JIT
#define MAP_JIT 0x0800
#endif
/* pthread_jit_write_protect_np is marked unavailable in iOS SDK headers
 * though the symbol exists at runtime; resolve it dynamically. If it is
 * absent, MAP_JIT pages stay as mapped and we proceed (the mapping call
 * itself is the JIT gate). */
static void lp_jit_write_protect(int enabled) {
    typedef void (*fn_t)(int);
    static fn_t fn;
    static int looked_up;
    if (!looked_up) {
        looked_up = 1;
        fn = (fn_t)dlsym(RTLD_DEFAULT, "pthread_jit_write_protect_np");
    }
    if (fn) fn(enabled);
}
#endif

/* ---------- small dynamic string buffer ---------- */
typedef struct { char *buf; size_t len, cap; } sbuf;
static void sb_put(sbuf *s, const char *data, size_t n) {
    if (s->len + n + 1 > s->cap) {
        size_t nc = (s->len + n + 1) * 2 + 256;
        s->buf = realloc(s->buf, nc);
        s->cap = nc;
    }
    memcpy(s->buf + s->len, data, n);
    s->len += n;
    s->buf[s->len] = 0;
}
static void sb_printf(sbuf *s, const char *fmt, ...) {
    char tmp[512];
    va_list ap; va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n > 0) sb_put(s, tmp, (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1);
}

/* ---------- guest run state (single-threaded Gate 1) ---------- */
static sbuf g_out, g_log;
static sigjmp_buf g_exit_jmp;
static volatile sig_atomic_t g_guest_active;
static volatile sig_atomic_t g_guest_signal;
static uintptr_t g_heap_base, g_heap_end, g_brk;
static int g_exit_code;
/* Breadcrumbs: where the guest was loaded/entered, last syscall seen,
 * and the last fault (recorded for EVERY guest trap, not only faults
 * inside the RX region — v0.1.1 printed pc=0x0 because a trap outside
 * the region left the fault fields at their zero defaults). */
static uintptr_t g_crumb_region, g_crumb_bias, g_crumb_lo, g_crumb_entry;
static volatile long g_last_syscall_nr;
static volatile long g_syscall_count;
/* Spin detection (v0.2.4): consecutive repeats of one syscall number.
 * A guest looping on futex/getdents64/read looks identical to a freeze
 * from the UI; breadcrumbs report the repeat count so the timeout
 * report names the spinning syscall. */
static volatile long g_repeat_nr;
static volatile long g_repeat_count;
static volatile long g_repeat_max;
static volatile long g_last_a0, g_last_a1, g_last_a2;
/* Per-run watchdog (v0.2.4): a guest that hangs (futex retry loop,
 * stdin wait, atomic livelock, huge sleep) froze Run-all with no
 * report. A watchdog thread SIGALRMs the guest thread after
 * LP_WATCHDOG_SECONDS; the signal handler records pc/lr/sp and
 * longjmps out with jump code 4, so the run reports a plain timeout
 * with breadcrumbs instead of freezing. */
#define LP_WATCHDOG_SECONDS 10
static volatile sig_atomic_t g_watchdog_fired;
static volatile sig_atomic_t g_watchdog_done;
static volatile sig_atomic_t g_watchdog_gen;
int lp_watchdog_seconds(void) { return LP_WATCHDOG_SECONDS; }
/* v0.2.8 live guest status: v0.2.7 froze at step 3 (ls after region
 * ready) with no usable info. Phase + counters are updated by the
 * guest/shim/handler and polled once a second by the UI heartbeat,
 * so a spinning guest shows moving counters and a stopped process
 * shows frozen ones -- the two freeze classes are distinguishable
 * from a screenshot. */
static volatile sig_atomic_t g_emulated_faults_fwd_decl;
static uintptr_t g_last_fault_pc_fwd;
#define LP_TRAP_NR 9998
static volatile int g_phase; /* 0 idle 1 smoke 2 loading 3 running 4 done */
static volatile double g_run_start_mono;
static const char *lp_phase_name(int ph) {
    switch (ph) { case 1: return "smoke"; case 2: return "loading";
                  case 3: return "running"; case 4: return "done";
                  default: return "idle"; }
}
void lp_guest_status(char *buf, size_t len);
long lp_syscall_repeat_max(void) { return g_repeat_max; }
static uintptr_t g_last_fault_lr, g_last_fault_sp;
static char g_smoke_result[256];
/* Virtual guest TPIDR_EL0 (see loader.h). Host cell, reset per run. */
static volatile uint64_t g_guest_tpidr;
static int g_tpidr_sites;
static uintptr_t g_last_fault_tpidr_raw;

/* ---------- Gate 2 state: virtual FS, fd table, arena ----------
 * The executable region is laid out as: [arena 6MB][trampolines 512KB]
 * [smoke page]. The arena is a bump allocator reset per command; it
 * holds the main image, ld.so, every library ld.so maps PROT_EXEC,
 * and PROT_NONE reservations ld.so makes before mapping segments
 * MAP_FIXED over them. Guest munmap of arena memory is a no-op
 * (reclaimed by the per-command reset); that is a documented
 * simplification, safe because commands are short-lived and the arena
 * is sized for the whole library set several times over. */
/* v0.2.6: region shrunk 14MB -> ~6.5MB. The StikDebug script prepares
 * the region by writing one byte per 16KB page through the debugger
 * while the whole process is stopped at the brk, so every extra MB
 * is 64 more debugger round-trips with the UI/heartbeat frozen.
 * Measured spans: ls+ld.so+libc+libselinux+libcap+libpcre2 ~3.7MB;
 * trampolines for ~2500 patched sites ~120KB. 6MB+512KB is ample. */
#define LP_ARENA_SZ   (6u << 20)
#define LP_TRAMP_AREA (512u << 10)
#define LP_REGION_NEED (LP_ARENA_SZ + LP_TRAMP_AREA + 16384u)
static size_t g_arena_off;      /* bump offset inside arena */
static size_t g_tramp_off;      /* bump offset inside trampoline area */
static int g_patched_svc;       /* totals across all images this run */
static int g_patched_tpidr;
static int g_patched_sysreg;
static int g_patched_cache;
static int g_patched_brk;    /* dc/ic maintenance NOPed + dc zva emulated */
static char g_rootfs[1024];     /* host path of rootfs slice */
static char g_cwd[512] = "/";   /* guest cwd */
static char g_guest_exe[256];   /* guest path of running command */
/* Cached executable region (one-shot per debugger attach; reused,
 * upgraded in place if a later gate needs a bigger one and the
 * debugger is attached again). */
enum lp_method { LP_M_NONE = 0, LP_M_MAP_JIT, LP_M_TXM_ALIAS, LP_M_MPROTECT };
static unsigned char *g_rx, *g_rw;
static size_t g_region_sz;
static enum lp_method g_method;
/* Region-acquisition attempt log (v0.2.3): every method tried and why
 * it failed, shown in diagnostics. v0.2.2 silently fell back from a
 * failed StikDebug TXM prepare to the pre-TXM mprotect path, which on
 * TXM grants no execute at all, and cached that dead region for the
 * whole launch (smoke SIGBUS at first instruction). */
static char g_acquire_log[1536] = "no acquisition attempted yet";
static int g_acquire_count; /* actual acquisition attempts this launch */
static pthread_mutex_t g_acquire_mutex = PTHREAD_MUTEX_INITIALIZER;
static double g_acquire_t0; /* monotonic seconds at acquisition start */
static double lp_mono_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}
void lp_guest_status(char *buf, size_t len) {
    double el = g_run_start_mono ? lp_mono_now() - g_run_start_mono : 0;
    snprintf(buf, len,
             "guest: phase=%s elapsed=%.0fs syscalls=%ld last=%ld "
             "repeat=%ld emulated_faults=%d watchdog_fired=%d fault_pc=0x%lx",
             lp_phase_name(g_phase), el, (long)g_syscall_count,
             (long)g_last_syscall_nr, (long)g_repeat_count,
             (int)g_emulated_faults_fwd_decl, (int)g_watchdog_fired,
             (unsigned long)g_last_fault_pc_fwd);
}
static void lp_acquire_logf(const char *fmt, ...) {
    size_t used = strlen(g_acquire_log);
    if (used && used < sizeof g_acquire_log - 1)
        g_acquire_log[used++] = '\n';
    /* Timestamp every line (v0.2.5): a freeze during acquisition
     * leaves a log whose last line + timestamp names the step. */
    int n = snprintf(g_acquire_log + used, sizeof g_acquire_log - used,
                     "[t+%.2fs] ", g_acquire_t0 ? lp_mono_now() - g_acquire_t0 : 0.0);
    if (n > 0) used += (size_t)n < sizeof g_acquire_log - used ? (size_t)n : 0;
    va_list ap; va_start(ap, fmt);
    vsnprintf(g_acquire_log + used, sizeof g_acquire_log - used, fmt, ap);
    va_end(ap);
}

/* Guest fd table. 0/1/2 are captured stdio; >=3 are VFS objects. */
enum lp_fd_kind { LP_FD_FREE = 0, LP_FD_STDIO, LP_FD_FILE, LP_FD_DIR,
                  LP_FD_DEVNULL, LP_FD_DEVZERO, LP_FD_DEVURANDOM };
#define LP_MAX_FD 64
typedef struct {
    int kind;
    int refcount;
    FILE *f;                    /* LP_FD_FILE */
    DIR *d;                     /* LP_FD_DIR */
    uint64_t dir_cookie;        /* getdents64 d_off counter */
    char guest_path[256];
} lp_fd;
static lp_fd g_fds[LP_MAX_FD] = {
    { LP_FD_STDIO, 1, NULL, NULL, 0, "" },
    { LP_FD_STDIO, 1, NULL, NULL, 0, "" },
    { LP_FD_STDIO, 1, NULL, NULL, 0, "" },
};

/* Host anonymous mappings handed to the guest (malloc arenas, TLS,
 * thread stacks). Tracked so munmap/mprotect only ever touch memory
 * we actually gave out, never arbitrary host addresses. */
#define LP_MAX_HOST_MAPS 128
static struct { uintptr_t addr; size_t len; } g_host_maps[LP_MAX_HOST_MAPS];
static int g_host_maps_n;

/* Defined later; used by the shim's mmap path. */
static int lp_patch_range(uintptr_t rx_addr, unsigned char *rw_ptr,
                          size_t len);
static void lp_region_write_begin(void);
static void lp_region_write_end(uintptr_t rx_addr, size_t len);
static unsigned char *lp_rx_to_rw(uintptr_t rx_addr);

uint64_t lp_native_bench(void) { return lp_bench_run(); }

/* ---------- JIT diagnostics (csops + entitlements) ---------- */
/* csops status flags (bsd/sys/codesign.h). CS_ALLOW_JIT does not exist as
 * a csops flag on iOS; allow-jit is a macOS entitlement, checked below via
 * the entitlement query instead. */
#define LP_CS_VALID        0x00000001u
#define LP_CS_ADHOC        0x00000002u
#define LP_CS_GET_TASK_ALLOW 0x00000004u
#define LP_CS_HARD         0x00000100u
#define LP_CS_KILL         0x00000200u
#define LP_CS_ENFORCEMENT  0x00001000u
#define LP_CS_RUNTIME      0x00010000u
#define LP_CS_LINKER_SIGNED 0x00020000u
#define LP_CS_PLATFORM_BINARY 0x04000000u
#define LP_CS_DEBUGGED     0x10000000u
#define LP_CS_SIGNED       0x20000000u
#define LP_CS_DEV_CODE     0x40000000u

#ifdef __APPLE__
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
#define LP_CS_OPS_STATUS 0
static uint32_t lp_cs_status(void) {
    uint32_t flags = 0;
    if (csops(getpid(), LP_CS_OPS_STATUS, &flags, sizeof flags) != 0) return 0;
    return flags;
}
/* Is a debugger attached RIGHT NOW? CS_DEBUGGED is sticky: it stays
 * set after the debugger detaches (we detach ourselves after a
 * successful prepare), so gating the TXM brk on CS_DEBUGGED alone
 * (v0.1.1-v0.2.5) can issue brk #0xf00d with no script listening --
 * under a debugger that attached without universal.js that stops the
 * whole process with no way to recover from inside. P_TRACED in
 * kinfo_proc is the live-attachment bit. Returns 1 traced, 0 not,
 * -1 unknown (sysctl failed). */
#define LP_P_TRACED 0x00000800
static int lp_debugger_traced(void) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)getpid() };
    struct kinfo_proc kp;
    size_t len = sizeof kp;
    memset(&kp, 0, sizeof kp);
    if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0) return -1;
    return (kp.kp_proc.p_flag & LP_P_TRACED) ? 1 : 0;
}
/* SecTask entitlement query via dlsym (Security SPI; sideload workflow). */
static int lp_entitlement_bool(const char *name) {
    typedef void *(*create_fn)(void *);
    typedef void *(*copy_fn)(void *, const void *, void *);
    typedef const void *(*cfstr_fn)(void *, const char *, int);
    static create_fn create; static copy_fn copyv; static cfstr_fn cfstr;
    static void *cf_true;
    static int looked;
    if (!looked) {
        looked = 1;
        void *sec = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_NOW);
        void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_NOW);
        if (sec) {
            create = (create_fn)dlsym(sec, "SecTaskCreateFromSelf");
            copyv = (copy_fn)dlsym(sec, "SecTaskCopyValueForEntitlement");
        }
        if (cf) {
            cfstr = (cfstr_fn)dlsym(cf, "CFStringCreateWithCString");
            void **t = (void **)dlsym(cf, "kCFBooleanTrue");
            if (t) cf_true = *t;
        }
    }
    if (!create || !copyv || !cfstr) return -1;
    void *task = create(NULL);
    if (!task) return -1;
    const void *key = cfstr(NULL, name, 0x08000100 /* kCFStringEncodingUTF8 */);
    void *val = copyv(task, key, NULL);
    int result = (val != NULL && val == cf_true) ? 1 : 0;
    return result;
}
#else
static uint32_t lp_cs_status(void) { return 0; }
static int lp_debugger_traced(void) { return -1; }
static int lp_entitlement_bool(const char *name) { (void)name; return -1; }
#endif

/* Cached executable region globals are defined with the Gate 2 state
 * near the top of this file (the shim's mmap path needs them). */
static const char *lp_method_name(enum lp_method m) {
    switch (m) {
    case LP_M_MAP_JIT: return "MAP_JIT";
    case LP_M_TXM_ALIAS: return "StikDebug TXM prepared region + RW alias";
    case LP_M_MPROTECT: return "mmap RW + mprotect RX (pre-TXM debugged)";
    default: return "none yet";
    }
}

void lp_jit_diagnostics(char *buf, size_t len) {
    uint32_t cs = lp_cs_status();
    int gta = lp_entitlement_bool("get-task-allow");
    int aj = lp_entitlement_bool("com.apple.security.cs.allow-jit");
    int dc = lp_entitlement_bool("dynamic-codesigning");
    snprintf(buf, len,
        "pid: %d\n"
        "csops status: 0x%08x\n"
        "CS_DEBUGGED: %s\n"
        "debugger attached now (P_TRACED): %s\n"
        "CS_GET_TASK_ALLOW: %s\n"
        "CS_ADHOC: %s  CS_RUNTIME: %s  CS_SIGNED: %s\n"
        "entitlement get-task-allow: %s\n"
        "entitlement allow-jit (macOS only): %s\n"
        "entitlement dynamic-codesigning: %s\n"
        "executable region: %s (%zu bytes)\n"
        "region ready: %s  acquisition count: %d\n"
        "region acquisition:\n%s\n",
        (int)getpid(), cs,
        (cs & LP_CS_DEBUGGED) ? "YES (was attached at some point; sticky)" : "no",
        lp_debugger_traced() > 0 ? "YES" :
            lp_debugger_traced() == 0 ? "no" : "unknown",
        (cs & LP_CS_GET_TASK_ALLOW) ? "yes" : "no",
        (cs & LP_CS_ADHOC) ? "yes" : "no",
        (cs & LP_CS_RUNTIME) ? "yes" : "no",
        (cs & LP_CS_SIGNED) ? "yes" : "no",
        gta < 0 ? "unknown" : gta ? "yes" : "NO",
        aj < 0 ? "unknown" : aj ? "yes" : "no",
        dc < 0 ? "unknown" : dc ? "yes" : "no",
        lp_method_name(g_method), g_region_sz,
        (g_rx && g_region_sz >= LP_REGION_NEED) ? "yes" : "no",
        g_acquire_count, g_acquire_log);
}


int lp_jit_traced(void) { return lp_debugger_traced(); }

/* ---------- svc scan / branch encode (host-testable) ---------- */
int lp_scan_svc(const uint32_t *buf, size_t len, uint64_t base_va,
                uint64_t *out, int cap) {
    int found = 0;
    for (size_t i = 0; i + 4 <= len; i += 4) {
        if (buf[i / 4] == LP_SVC_ENCODING) {
            if (out && found < cap) out[found] = base_va + i;
            found++;
        }
    }
    return found;
}

uint32_t lp_encode_b(uint64_t from, uint64_t to) {
    int64_t diff = (int64_t)(to - from);
    if (diff & 3) return 0;
    int64_t imm = diff >> 2;
    if (imm < -(1 << 25) || imm >= (1 << 25)) return 0;
    return 0x14000000u | (uint32_t)(imm & 0x03ffffff);
}


/* ---------- guest load/store fault emulation ----------
 * On the TXM path the guest image lives in an RX region; its .data/.bss
 * writes (and reads, if the region is execute-only) fault. The handler
 * emulates the single instruction through the writable alias. Only the
 * common load/store forms are decoded; anything else is reported
 * plainly with pc/instruction/fault address, never silently skipped. */
static uint64_t lp_reg(lp_regs *r, int n) { return n == 31 ? r->sp : r->x[n]; }
/* Data-source register: Rt/Rm/Rs=31 is xzr/wzr (zero), NOT sp. Only the
 * base register Rn=31 means sp. v0.2 bug: lp_ls_single stored lp_reg(rt)
 * so every `str xzr,[global]` that faulted on the RX region wrote the
 * guest stack pointer into ld.so/glibc globals instead of zero (194 such
 * stores in ld.so alone), corrupting rtld/malloc state before the first
 * brk could grow the heap. */
static uint64_t lp_reg_src(lp_regs *r, int n) { return n == 31 ? 0 : r->x[n]; }
static void lp_set_reg(lp_regs *r, int n, uint64_t v) {
    if (n == 31) r->sp = v; else r->x[n] = v;
}
static int64_t lp_sext(uint64_t v, int bits) {
    return (int64_t)(v << (64 - bits)) >> (64 - bits);
}
/* Perform one access of `size` bytes at guest addr via alias.
 * is_load: read into *val (zero-extended). else write *val. */
static int lp_alias_access(uint64_t addr, int size, int is_load,
                           uint64_t *val, uint64_t rx_base, uint64_t rx_size,
                           int64_t alias_delta) {
    if (addr < rx_base || addr + (uint64_t)size > rx_base + rx_size) return 0;
    unsigned char *p = (unsigned char *)(uintptr_t)(addr + (uint64_t)alias_delta);
    if (is_load) {
        uint64_t v = 0;
        memcpy(&v, p, (size_t)size);
        *val = v;
    } else {
        memcpy(p, val, (size_t)size);
    }
    return 1;
}
/* Load/store single register, shared tail. opc: 0 store, 1 load,
 * 2 load sign-extend to 64, 3 load sign-extend to 32. fp: SIMD reg
 * (opc already normalized to 0 store / 1 load, size_log2 0..4). */
static int lp_ls_single(lp_regs *r, int size_log2, int opc, int fp,
                        uint64_t addr, int rt,
                        uint64_t rx_base, uint64_t rx_size, int64_t delta) {
    int size = 1 << size_log2;
    if (fp) {
        if (opc > 1 || size > 16) return 0;
        unsigned char *vreg = (unsigned char *)&r->v[rt][0];
        if (addr < rx_base || addr + (uint64_t)size > rx_base + rx_size) return 0;
        unsigned char *p = (unsigned char *)(uintptr_t)(addr + (uint64_t)delta);
        if (opc == 1) { memset(vreg, 0, 16); memcpy(vreg, p, (size_t)size); }
        else memcpy(p, vreg, (size_t)size);
        return 1;
    }
    if (opc == 0) {
        uint64_t v = lp_reg_src(r, rt);
        return lp_alias_access(addr, size, 0, &v, rx_base, rx_size, delta);
    }
    uint64_t v = 0;
    if (!lp_alias_access(addr, size, 1, &v, rx_base, rx_size, delta)) return 0;
    if (opc == 2) v = (uint64_t)lp_sext(v, size * 8);
    else if (opc == 3) v = (uint64_t)(uint32_t)lp_sext(v, size * 8);
    else if (size < 8) v &= (size == 4) ? 0xffffffffull : ((1ull << (size * 8)) - 1);
    if (rt != 31) r->x[rt] = v; /* Rt=31 is xzr for loads */
    return 1;
}

/* FP load/store size/opc normalization: for unsigned-imm, unscaled and
 * register-offset forms, opc 0=store 1=load with size_log2 = log2(size)
 * for B/H/S/D, while Q is size=0 opc=2 (store) / opc=3 (load).
 * Encodings verified against clang/llvm-objdump. */
static void lp_fp_norm(int *size_log2, int *opc) {
    if (*opc >= 2) { *size_log2 = 4; *opc &= 1; }
}

/* Atomics + ordered accesses (Gate 2: glibc locks/errno/malloc metadata
 * live in library .data/.bss inside the RX region, so ldxr/stxr, ldar/
 * stlr, cas, swp and ldadd-family instructions fault there). The guest
 * is single-threaded (clone returns ENOSYS), so exclusives always
 * succeed and RMW ops are plain read-modify-write through the alias.
 * Encodings verified against clang -march=armv8-a+lse / llvm-objdump. */
static int lp_emulate_atomic(uint32_t instr, lp_regs *r,
                             uint64_t rx_base, uint64_t rx_size,
                             int64_t delta) {
    int size_log2 = (instr >> 30) & 3;
    int size = 1 << size_log2;
    int rn = (instr >> 5) & 31;
    int rt = instr & 31;
    uint64_t addr = lp_reg(r, rn);
    uint64_t mask = size == 8 ? ~0ull : ((1ull << (size * 8)) - 1);

    /* Exclusive / ordered / CAS: size 001000 o2 L o1 Rs o0 Rt2 Rn Rt */
    if (((instr >> 24) & 0x3f) == 0x08) {
        int o2 = (instr >> 23) & 1, L = (instr >> 22) & 1;
        int o1 = (instr >> 21) & 1, rs = (instr >> 16) & 31;
        int rt2 = (instr >> 10) & 31;
        if (!o2 && !o1) {           /* ldxr/ldaxr, stxr/stlxr */
            if (L) return lp_ls_single(r, size_log2, 1, 0, addr, rt,
                                       rx_base, rx_size, delta);
            uint64_t v = lp_reg_src(r, rt);
            if (!lp_alias_access(addr, size, 0, &v, rx_base, rx_size, delta))
                return 0;
            if (rs != 31) r->x[rs] = 0; /* exclusive store always succeeds */
            return 1;
        }
        if (!o2 && o1) {            /* ldxp/ldaxp, stxp/stlxp */
            if (size_log2 < 2) return 0;
            if (L) {
                return lp_ls_single(r, size_log2, 1, 0, addr, rt,
                                    rx_base, rx_size, delta) &&
                       lp_ls_single(r, size_log2, 1, 0, addr + (uint64_t)size,
                                    rt2, rx_base, rx_size, delta);
            }
            uint64_t v1 = lp_reg_src(r, rt), v2 = lp_reg_src(r, rt2);
            if (!lp_alias_access(addr, size, 0, &v1, rx_base, rx_size, delta) ||
                !lp_alias_access(addr + (uint64_t)size, size, 0, &v2,
                                 rx_base, rx_size, delta))
                return 0;
            if (rs != 31) r->x[rs] = 0;
            return 1;
        }
        if (o2 && !o1) {            /* ldar / stlr (Rs must be 31) */
            if (rs != 31) return 0;
            return lp_ls_single(r, size_log2, L ? 1 : 0, 0, addr, rt,
                                rx_base, rx_size, delta);
        }
        /* o2 && o1: CAS/CASAL. Rs = expected (old value returned in Rs),
         * Rt = new value. Rt2 must be 31. */
        if (rt2 != 31) return 0;
        uint64_t old = 0;
        if (!lp_alias_access(addr, size, 1, &old, rx_base, rx_size, delta))
            return 0;
        uint64_t expected = (rs == 31 ? 0 : r->x[rs]) & mask;
        if (old == expected) {
            uint64_t nv = lp_reg_src(r, rt) & mask;
            if (!lp_alias_access(addr, size, 0, &nv, rx_base, rx_size, delta))
                return 0;
        }
        if (rs != 31) r->x[rs] = old;
        return 1;
    }

    /* LSE RMW: size 111000 0 R Rs 1 opc(4) Rn Rt. opc: 0 add, 1 clr,
     * 2 eor, 3 set, 4 smax, 5 smin, 6 umax, 7 umin, 8 swp.
     * Rt=31 is the store-only form (stadd etc.). HWCAP omits ATOMICS
     * so glibc normally picks LL/SC; supported anyway. */
    /* bits11-10 must be 00: register-offset load/store shares the
     * 111000 prefix and has bits11-10=10, and an odd Rm sets bit21;
     * without this check `str x1,[x2,x11]` was misdecoded as an LSE
     * RMW and wrote the wrong value to the wrong address. */
    if (((instr >> 24) & 0x3f) == 0x38 && ((instr >> 21) & 1) &&
        ((instr >> 10) & 3) == 0) {
        int rs = (instr >> 16) & 31;
        int opc = (instr >> 12) & 0xf;
        if (opc > 8) return 0;
        uint64_t old = 0;
        if (!lp_alias_access(addr, size, 1, &old, rx_base, rx_size, delta))
            return 0;
        uint64_t src = (rs == 31 ? 0 : r->x[rs]) & mask;
        uint64_t nv;
        switch (opc) {
        case 0: nv = (old + src) & mask; break;
        case 1: nv = old & ~src; break;
        case 2: nv = old ^ src; break;
        case 3: nv = old | src; break;
        case 4: nv = lp_sext(old, size * 8) > lp_sext(src, size * 8)
                     ? old : src; break;
        case 5: nv = lp_sext(old, size * 8) < lp_sext(src, size * 8)
                     ? old : src; break;
        case 6: nv = old > src ? old : src; break;
        case 7: nv = old < src ? old : src; break;
        default: nv = src; break;   /* swp */
        }
        if (!lp_alias_access(addr, size, 0, &nv, rx_base, rx_size, delta))
            return 0;
        if (rt != 31) r->x[rt] = old;
        return 1;
    }
    return 0;
}

int lp_emulate_fault(uint32_t instr, lp_regs *r,
                     uint64_t rx_base, uint64_t rx_size, int64_t delta) {
    int rt = instr & 31;
    int rn = (instr >> 5) & 31;
    int size_log2 = (instr >> 30) & 3;
    int fp = (instr >> 26) & 1;
    int opc = (instr >> 22) & 3;

    if (lp_emulate_atomic(instr, r, rx_base, rx_size, delta)) return 1;

    /* LDR (literal): opc 011000 imm19 Rt; FP variant has bit26 set.
     * Integer opc: 0 = 32-bit, 1 = 64-bit, 2 = sign-extend 32.
     * FP opc: 0 = S, 1 = D, 2 = Q. PRFM literal (opc 3, integer) is a
     * prefetch hint: emulate as nop. */
    if ((instr & 0x3b000000u) == 0x18000000u) {
        int64_t imm = lp_sext((instr >> 5) & 0x7ffff, 19) * 4;
        uint64_t addr = (r->pc & ~3ull) + (uint64_t)imm;
        if (fp) {
            if (size_log2 > 2) return 0;
            return lp_ls_single(r, size_log2 + 2, 1, 1, addr, rt,
                                rx_base, rx_size, delta);
        }
        if (size_log2 == 0) return lp_ls_single(r, 2, 1, 0, addr, rt, rx_base, rx_size, delta);
        if (size_log2 == 1) return lp_ls_single(r, 3, 1, 0, addr, rt, rx_base, rx_size, delta);
        if (size_log2 == 2) return lp_ls_single(r, 2, 2, 0, addr, rt, rx_base, rx_size, delta);
        return (addr >= rx_base && addr < rx_base + rx_size) ? 1 : 0; /* prfm */
    }
    /* Load/store unsigned immediate: size 111 fp 01 opc imm12 Rn Rt.
     * Integer size=3 opc=2 is PRFM (prefetch): nop if in region. */
    if ((instr & 0x3b000000u) == 0x39000000u) {
        int sl = size_log2, op = opc;
        if (fp) lp_fp_norm(&sl, &op);
        uint64_t imm = ((instr >> 10) & 0xfff) << sl;
        uint64_t addr = lp_reg(r, rn) + imm;
        if (!fp && size_log2 == 3 && opc == 2)
            return (addr >= rx_base && addr < rx_base + rx_size) ? 1 : 0;
        return lp_ls_single(r, sl, op, fp, addr, rt, rx_base, rx_size, delta);
    }
    /* Load/store unscaled / pre / post index:
     * size 111 fp 00 opc imm9 idx(2) Rn Rt; idx 00 unscaled, 01 post, 11 pre.
     * Integer size=3 opc=2 unscaled is PRFUM: nop if in region. */
    if ((instr & 0x3b200000u) == 0x38000000u) {
        int idx = (instr >> 10) & 3;
        if (idx == 2) return 0;
        int64_t imm = lp_sext((instr >> 12) & 0x1ff, 9);
        uint64_t base = lp_reg(r, rn);
        uint64_t addr = (idx == 1) ? base : base + (uint64_t)imm;
        if (!fp && size_log2 == 3 && opc == 2 && idx == 0)
            return (addr >= rx_base && addr < rx_base + rx_size) ? 1 : 0;
        int sl = size_log2, op = opc;
        if (fp) lp_fp_norm(&sl, &op);
        if (!lp_ls_single(r, sl, op, fp, addr, rt, rx_base, rx_size, delta))
            return 0;
        if (idx != 0) lp_set_reg(r, rn, base + (uint64_t)imm);
        return 1;
    }
    /* Load/store register offset:
     * size 111 fp 00 opc Rm option S 10 Rn Rt.
     * Integer size=3 opc=2 is PRFM register form: nop if in region. */
    if ((instr & 0x3b200c00u) == 0x38200800u) {
        int rm = (instr >> 16) & 31;
        int option = (instr >> 13) & 7;
        int sl = size_log2, op = opc;
        if (fp) lp_fp_norm(&sl, &op);
        int shift = ((instr >> 12) & 1) ? sl : 0;
        uint64_t off;
        switch (option) {
        case 2: off = (uint64_t)(uint32_t)lp_reg_src(r, rm) << shift; break;      /* UXTW */
        case 3: off = lp_reg_src(r, rm) << shift; break;                          /* LSL/UXTX */
        case 6: off = (uint64_t)lp_sext(lp_reg_src(r, rm), 32) << shift; break;   /* SXTW */
        case 7: off = (uint64_t)((int64_t)lp_reg_src(r, rm) << shift); break;     /* SXTX */
        default: return 0;
        }
        uint64_t addr = lp_reg(r, rn) + off;
        if (!fp && size_log2 == 3 && opc == 2)
            return (addr >= rx_base && addr < rx_base + rx_size) ? 1 : 0;
        return lp_ls_single(r, sl, op, fp, addr, rt, rx_base, rx_size, delta);
    }
    /* Load/store pair: opc2 101 fp idx(2) load imm7 Rt2 Rn Rt
     * opc2 integer: 00 = 32-bit, 10 = 64-bit; FP: 00 S, 01 D, 10 Q.
     * idx: 01 post, 10 signed offset, 11 pre. */
    if (((instr >> 27) & 7) == 5 && ((instr >> 25) & 1) == 0) {
        int idx = (instr >> 23) & 3;
        if (idx == 0) return 0;
        int load = (instr >> 22) & 1;
        int rt2 = (instr >> 10) & 31;
        int pair_size_log2;
        if (fp) pair_size_log2 = size_log2 + 2;       /* S=2,D=3,Q=4 */
        else pair_size_log2 = (size_log2 == 2) ? 3 : (size_log2 == 0) ? 2 : -1;
        if (pair_size_log2 < 0 || pair_size_log2 > 4) return 0;
        int64_t imm = lp_sext((instr >> 15) & 0x7f, 7) << pair_size_log2;
        uint64_t base = lp_reg(r, rn);
        uint64_t addr = (idx == 1) ? base : base + (uint64_t)imm;
        int esize = 1 << pair_size_log2;
        if (!lp_ls_single(r, pair_size_log2, load, fp, addr, rt,
                          rx_base, rx_size, delta))
            return 0;
        if (!lp_ls_single(r, pair_size_log2, load, fp,
                          addr + (uint64_t)esize, rt2,
                          rx_base, rx_size, delta))
            return 0;
        if (idx != 2) lp_set_reg(r, rn, base + (uint64_t)imm);
        return 1;
    }
    return 0;
}

/* ---------- virtual FS (Gate 2) ----------
 * Guest paths resolve against the embedded rootfs slice (read-only).
 * Lexical normalization only: "." and ".." are resolved textually and
 * ".." at the root stays at the root, so no guest path can escape the
 * slice. Fedora layout fallbacks: /lib64 -> /usr/lib64, /lib ->
 * /usr/lib (and /lib itself, where ld.so lives), /bin -> /usr/bin,
 * /sbin -> /usr/sbin. First existing candidate wins; if none exists
 * the first candidate is returned so open() fails with a plain ENOENT
 * against a sensible host path. */
void lp_vfs_set_root(const char *root) {
    snprintf(g_rootfs, sizeof g_rootfs, "%s", root ? root : "");
}

int lp_vfs_normalize(const char *guest_path, char *out, size_t outlen) {
    if (!guest_path || !guest_path[0]) return -1;
    char combined[1024];
    if (guest_path[0] == '/')
        snprintf(combined, sizeof combined, "%s", guest_path);
    else
        snprintf(combined, sizeof combined, "%s/%s", g_cwd, guest_path);
    /* Split into components and resolve . / .. lexically. */
    char *parts[64];
    int n = 0;
    char work[1024];
    snprintf(work, sizeof work, "%s", combined);
    for (char *tok = strtok(work, "/"); tok; tok = strtok(NULL, "/")) {
        if (strcmp(tok, ".") == 0) continue;
        if (strcmp(tok, "..") == 0) { if (n > 0) n--; continue; }
        if (n < 64) parts[n++] = tok;
    }
    size_t pos = 0;
    if (outlen < 2) return -1;
    out[pos++] = '/';
    out[pos] = 0;
    for (int i = 0; i < n; i++) {
        size_t l = strlen(parts[i]);
        if (pos + l + 2 > outlen) return -1;
        if (i) out[pos++] = '/';
        memcpy(out + pos, parts[i], l);
        pos += l;
        out[pos] = 0;
    }
    return 0;
}

int lp_vfs_translate(const char *guest_path, char *out, size_t outlen) {
    char norm[1024];
    if (lp_vfs_normalize(guest_path, norm, sizeof norm) != 0) return -1;
    if (!g_rootfs[0]) return -1;
    /* Candidate guest prefixes to try, in order. */
    static const struct { const char *from, *to; } map[] = {
        { "/lib64/", "/usr/lib64/" }, { "/lib/", "/usr/lib/" },
        { "/bin/", "/usr/bin/" },     { "/sbin/", "/usr/sbin/" },
    };
    char candidates[3][1200];
    int nc = 0;
    snprintf(candidates[nc++], 1200, "%s%s", g_rootfs,
             strcmp(norm, "/") == 0 ? "" : norm);
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++) {
        size_t fl = strlen(map[i].from);
        if (strncmp(norm, map[i].from, fl) == 0 && nc < 3) {
            snprintf(candidates[nc++], 1200, "%s%s%s", g_rootfs,
                     map[i].to, norm + fl);
        }
    }
    /* Bare /lib64, /bin etc. (no trailing slash) map to the usr dir. */
    static const struct { const char *from, *to; } bare[] = {
        { "/lib64", "/usr/lib64" }, { "/bin", "/usr/bin" },
        { "/sbin", "/usr/sbin" },
    };
    for (size_t i = 0; i < sizeof bare / sizeof bare[0]; i++) {
        if (strcmp(norm, bare[i].from) == 0 && nc < 3)
            snprintf(candidates[nc++], 1200, "%s%s", g_rootfs, bare[i].to);
    }
    for (int i = 0; i < nc; i++) {
        struct stat st;
        if (stat(candidates[i], &st) == 0) {
            snprintf(out, outlen, "%s", candidates[i]);
            return 0;
        }
    }
    snprintf(out, outlen, "%s", candidates[0]);
    return 0;
}

size_t lp_encode_dirent64(unsigned char *buf, size_t cap, uint64_t ino,
                          uint64_t off, unsigned char type,
                          const char *name) {
    size_t name_len = strlen(name);
    size_t reclen = (19 + name_len + 1 + 7) & ~(size_t)7;
    if (reclen > cap) return 0;
    memset(buf, 0, reclen);
    memcpy(buf + 0, &ino, 8);            /* d_ino */
    memcpy(buf + 8, &off, 8);            /* d_off */
    uint16_t rl = (uint16_t)reclen;
    memcpy(buf + 16, &rl, 2);            /* d_reclen */
    buf[18] = type;                      /* d_type */
    memcpy(buf + 19, name, name_len + 1);
    return reclen;
}

/* Fill a Linux aarch64 struct stat (128 bytes) from a host stat.
 * uid/gid are reported as 1000/1000 to match /etc/passwd in the slice,
 * regardless of the host sandbox uid. */
static void lp_fill_stat(unsigned char *st, const struct stat *hst) {
    memset(st, 0, 128);
    uint64_t ino = (uint64_t)hst->st_ino;
    uint32_t mode = (uint32_t)hst->st_mode;
    uint32_t nlink = (uint32_t)hst->st_nlink;
    uint32_t uid = 1000, gid = 1000;
    uint64_t rdev = (uint64_t)hst->st_rdev;
    int64_t size = (int64_t)hst->st_size;
    int64_t blksize = 4096;
    int64_t blocks = (int64_t)hst->st_blocks;
    memcpy(st + 8, &ino, 8);
    memcpy(st + 16, &mode, 4);
    memcpy(st + 20, &nlink, 4);
    memcpy(st + 24, &uid, 4);
    memcpy(st + 28, &gid, 4);
    memcpy(st + 40, &rdev, 8);
    memcpy(st + 48, &size, 8);
    memcpy(st + 56, &blksize, 8);
    memcpy(st + 64, &blocks, 8);
#ifdef __APPLE__
    int64_t at = (int64_t)hst->st_atimespec.tv_sec;
    int64_t atn = (int64_t)hst->st_atimespec.tv_nsec;
    int64_t mt = (int64_t)hst->st_mtimespec.tv_sec;
    int64_t mtn = (int64_t)hst->st_mtimespec.tv_nsec;
    int64_t ct = (int64_t)hst->st_ctimespec.tv_sec;
    int64_t ctn = (int64_t)hst->st_ctimespec.tv_nsec;
#else
    int64_t at = (int64_t)hst->st_atim.tv_sec;
    int64_t atn = (int64_t)hst->st_atim.tv_nsec;
    int64_t mt = (int64_t)hst->st_mtim.tv_sec;
    int64_t mtn = (int64_t)hst->st_mtim.tv_nsec;
    int64_t ct = (int64_t)hst->st_ctim.tv_sec;
    int64_t ctn = (int64_t)hst->st_ctim.tv_nsec;
#endif
    memcpy(st + 72, &at, 8);  memcpy(st + 80, &atn, 8);
    memcpy(st + 88, &mt, 8);  memcpy(st + 96, &mtn, 8);
    memcpy(st + 104, &ct, 8); memcpy(st + 112, &ctn, 8);
}

/* Fill a Linux struct statx (256 bytes). */
static void lp_fill_statx(unsigned char *sx, const struct stat *hst) {
    memset(sx, 0, 256);
    uint32_t mask = 0x000007ff; /* STATX_BASIC_STATS */
    uint32_t blksize = 4096;
    uint32_t nlink = (uint32_t)hst->st_nlink;
    uint32_t uid = 1000, gid = 1000;
    uint16_t mode = (uint16_t)hst->st_mode;
    uint64_t ino = (uint64_t)hst->st_ino;
    uint64_t size = (uint64_t)hst->st_size;
    uint64_t blocks = (uint64_t)hst->st_blocks;
    memcpy(sx + 0, &mask, 4);
    memcpy(sx + 4, &blksize, 4);
    memcpy(sx + 16, &nlink, 4);
    memcpy(sx + 20, &uid, 4);
    memcpy(sx + 24, &gid, 4);
    memcpy(sx + 28, &mode, 2);
    memcpy(sx + 32, &ino, 8);
    memcpy(sx + 40, &size, 8);
    memcpy(sx + 48, &blocks, 8);
    /* timestamps at 64/80/96: sec(8) nsec(4) pad(4) each */
#ifdef __APPLE__
    int64_t ts[3] = { (int64_t)hst->st_atimespec.tv_sec,
                      (int64_t)hst->st_mtimespec.tv_sec,
                      (int64_t)hst->st_ctimespec.tv_sec };
    int32_t tn[3] = { (int32_t)hst->st_atimespec.tv_nsec,
                      (int32_t)hst->st_mtimespec.tv_nsec,
                      (int32_t)hst->st_ctimespec.tv_nsec };
#else
    int64_t ts[3] = { (int64_t)hst->st_atim.tv_sec,
                      (int64_t)hst->st_mtim.tv_sec,
                      (int64_t)hst->st_ctim.tv_sec };
    int32_t tn[3] = { (int32_t)hst->st_atim.tv_nsec,
                      (int32_t)hst->st_mtim.tv_nsec,
                      (int32_t)hst->st_ctim.tv_nsec };
#endif
    for (int i = 0; i < 3; i++) {
        memcpy(sx + 64 + i * 16, &ts[i], 8);
        memcpy(sx + 72 + i * 16, &tn[i], 4);
    }
    uint32_t rdev_major = 0, rdev_minor = 0;
    memcpy(sx + 128, &rdev_major, 4);
    memcpy(sx + 132, &rdev_minor, 4);
}

/* Reset fd table to stdio-only, closing any host objects. */
static void lp_fds_reset(void) {
    for (int i = 0; i < LP_MAX_FD; i++) {
        if (g_fds[i].kind == LP_FD_FILE && g_fds[i].f) fclose(g_fds[i].f);
        if (g_fds[i].kind == LP_FD_DIR && g_fds[i].d) closedir(g_fds[i].d);
        memset(&g_fds[i], 0, sizeof g_fds[i]);
    }
    for (int i = 0; i < 3; i++) {
        g_fds[i].kind = LP_FD_STDIO;
        g_fds[i].refcount = 1;
    }
}

static lp_fd *lp_fd_get(long fd) {
    if (fd < 0 || fd >= LP_MAX_FD || g_fds[fd].kind == LP_FD_FREE)
        return NULL;
    return &g_fds[fd];
}

static int lp_fd_alloc(void) {
    for (int i = 3; i < LP_MAX_FD; i++)
        if (g_fds[i].kind == LP_FD_FREE) return i;
    return -1;
}

static void lp_fd_close_entry(lp_fd *e) {
    if (--e->refcount > 0) return;
    if (e->kind == LP_FD_FILE && e->f) fclose(e->f);
    if (e->kind == LP_FD_DIR && e->d) closedir(e->d);
    memset(e, 0, sizeof *e);
}

/* ---------- syscall shim ---------- */
/* Linux aarch64 (asm-generic) syscall numbers. Gate 1 needed a dozen;
 * Gate 2 glibc/coreutils need the wider surface below. Unknown numbers
 * return -ENOSYS and are logged, never faked as success. */
enum {
    SYS_getcwd = 17, SYS_dup = 23, SYS_dup3 = 24, SYS_fcntl = 25,
    SYS_ioctl = 29, SYS_mknodat = 33, SYS_mkdirat = 34,
    SYS_unlinkat = 35, SYS_faccessat = 48, SYS_chdir = 49,
    SYS_openat = 56, SYS_close = 57, SYS_pipe2 = 59,
    SYS_getdents64 = 61, SYS_lseek = 62, SYS_read = 63, SYS_write = 64,
    SYS_readv = 65, SYS_writev = 66, SYS_pread64 = 67, SYS_pwrite64 = 68,
    SYS_readlinkat = 78, SYS_newfstatat = 79, SYS_fstat = 80,
    SYS_exit = 93, SYS_exit_group = 94, SYS_set_tid_address = 96,
    SYS_futex = 98, SYS_set_robust_list = 99, SYS_get_robust_list = 100,
    SYS_nanosleep = 101, SYS_clock_gettime = 113, SYS_clock_getres = 114,
    SYS_clock_nanosleep = 115, SYS_sched_yield = 124,
    SYS_sched_getaffinity = 123, SYS_kill = 129, SYS_tkill = 130,
    SYS_sigaltstack = 132, SYS_rt_sigaction = 134,
    SYS_rt_sigprocmask = 135, SYS_rt_sigpending = 136,
    SYS_getrusage = 165, SYS_prctl = 167, SYS_getcpu = 168,
    SYS_gettimeofday = 169, SYS_getpid = 172, SYS_getppid = 173,
    SYS_getuid = 174, SYS_geteuid = 175, SYS_getgid = 176,
    SYS_getegid = 177, SYS_gettid = 178, SYS_sysinfo = 179,
    SYS_brk = 214, SYS_munmap = 215, SYS_mremap = 216, SYS_mmap = 222,
    SYS_mprotect = 226, SYS_madvise = 233, SYS_prlimit64 = 261,
    SYS_getrandom = 278, SYS_membarrier = 283, SYS_statx = 291,
    SYS_rseq = 293, SYS_clone = 220, SYS_clone3 = 435,
    SYS_uname = 160, SYS_times = 153, SYS_getrlimit = 163,
    SYS_capget = 90, SYS_capset = 91,
    SYS_getxattr = 8, SYS_lgetxattr = 9, SYS_fgetxattr = 10,
    SYS_listxattr = 11, SYS_llistxattr = 12, SYS_flistxattr = 13,
    SYS_tgkill = 131, SYS_getresuid = 148, SYS_getresgid = 150,
    SYS_getpgid = 155, SYS_getgroups = 158,
    SYS_pselect6 = 72, SYS_ppoll = 73, SYS_epoll_pwait = 22,
};

static const char *sys_name(long nr) {
    switch (nr) {
    case SYS_read: return "read"; case SYS_write: return "write";
    case SYS_close: return "close"; case SYS_fstat: return "fstat";
    case SYS_exit: return "exit"; case SYS_exit_group: return "exit_group";
    case SYS_set_tid_address: return "set_tid_address";
    case SYS_clock_gettime: return "clock_gettime";
    case SYS_clock_getres: return "clock_getres";
    case SYS_clock_nanosleep: return "clock_nanosleep";
    case SYS_nanosleep: return "nanosleep";
    case SYS_sched_getaffinity: return "sched_getaffinity";
    case SYS_sched_yield: return "sched_yield";
    case SYS_rt_sigaction: return "rt_sigaction";
    case SYS_rt_sigprocmask: return "rt_sigprocmask";
    case SYS_rt_sigpending: return "rt_sigpending";
    case SYS_sigaltstack: return "sigaltstack";
    case SYS_uname: return "uname"; case SYS_getpid: return "getpid";
    case SYS_getppid: return "getppid";
    case SYS_getuid: return "getuid"; case SYS_geteuid: return "geteuid";
    case SYS_getgid: return "getgid"; case SYS_getegid: return "getegid";
    case SYS_gettid: return "gettid"; case SYS_brk: return "brk";
    case SYS_munmap: return "munmap"; case SYS_mremap: return "mremap";
    case SYS_mmap: return "mmap"; case SYS_mprotect: return "mprotect";
    case SYS_ioctl: return "ioctl"; case SYS_prlimit64: return "prlimit64";
    case SYS_getrandom: return "getrandom";
    case SYS_set_robust_list: return "set_robust_list";
    case SYS_get_robust_list: return "get_robust_list";
    case SYS_readlinkat: return "readlinkat";
    case SYS_openat: return "openat"; case SYS_readv: return "readv";
    case SYS_writev: return "writev"; case SYS_madvise: return "madvise";
    case SYS_futex: return "futex"; case SYS_getcwd: return "getcwd";
    case SYS_chdir: return "chdir"; case SYS_getdents64: return "getdents64";
    case SYS_lseek: return "lseek"; case SYS_pread64: return "pread64";
    case SYS_pwrite64: return "pwrite64";
    case SYS_newfstatat: return "newfstatat";
    case SYS_faccessat: return "faccessat"; case SYS_dup: return "dup";
    case SYS_dup3: return "dup3"; case SYS_fcntl: return "fcntl";
    case SYS_statx: return "statx"; case SYS_clone: return "clone";
    case SYS_clone3: return "clone3"; case SYS_rseq: return "rseq";
    case SYS_membarrier: return "membarrier";
    case SYS_prctl: return "prctl"; case SYS_getcpu: return "getcpu";
    case SYS_gettimeofday: return "gettimeofday";
    case SYS_sysinfo: return "sysinfo"; case SYS_times: return "times";
    case SYS_getrlimit: return "getrlimit";
    case SYS_getrusage: return "getrusage";
    case SYS_capget: return "capget"; case SYS_capset: return "capset";
    case SYS_kill: return "kill"; case SYS_tkill: return "tkill";
    case SYS_tgkill: return "tgkill"; case SYS_pipe2: return "pipe2";
    case SYS_mkdirat: return "mkdirat"; case SYS_unlinkat: return "unlinkat";
    case SYS_getgroups: return "getgroups";
    case SYS_getresuid: return "getresuid";
    case SYS_getresgid: return "getresgid";
    case SYS_getpgid: return "getpgid";
    case SYS_getxattr: return "getxattr";
    case SYS_listxattr: return "listxattr";
    case SYS_llistxattr: return "llistxattr";
    case SYS_flistxattr: return "flistxattr";
    case SYS_pselect6: return "pselect6"; case SYS_ppoll: return "ppoll";
    case SYS_epoll_pwait: return "epoll_pwait";
    default: return "?";
    }
}

/* Linux errno values (asm-generic); host errno is translated. */
enum {
    L_EPERM = 1, L_ENOENT = 2, L_EIO = 5, L_EBADF = 9, L_EAGAIN = 11,
    L_ENOMEM = 12, L_EACCES = 13, L_EFAULT = 14, L_EBUSY = 16,
    L_EEXIST = 17, L_ENOTDIR = 20, L_EISDIR = 21, L_EINVAL = 22,
    L_EMFILE = 24, L_ENOTTY = 25, L_ESPIPE = 29, L_EROFS = 30,
    L_EPIPE = 32, L_ENAMETOOLONG = 36, L_ENOSYS = 38, L_ELOOP = 40,
    L_ERANGE = 34, L_EOVERFLOW = 75, L_ENOTSUP = 95, L_ETIMEDOUT = 110,
};
static long lp_linux_errno(int e) {
    switch (e) {
    case ENOENT: return -L_ENOENT;
    case EACCES: return -L_EACCES;
    case EPERM: return -L_EPERM;
    case EBADF: return -L_EBADF;
    case EINVAL: return -L_EINVAL;
    case ENOMEM: return -L_ENOMEM;
    case EISDIR: return -L_EISDIR;
    case ENOTDIR: return -L_ENOTDIR;
    case EEXIST: return -L_EEXIST;
    case EMFILE: return -L_EMFILE;
    case ENFILE: return -L_EMFILE;
    case ELOOP: return -L_ELOOP;
    case ENAMETOOLONG: return -L_ENAMETOOLONG;
    case EIO: return -L_EIO;
    default: return -L_EIO;
    }
}

/* Linux open/mmap flag values (asm-generic), distinct from Darwin's. */
#define L_O_ACCMODE   00000003
#define L_O_CREAT     00000100
#define L_O_TRUNC     00001000
#define L_O_APPEND    00002000
#define L_O_DIRECTORY 00200000
#define L_O_CLOEXEC   02000000
#define L_O_PATH      010000000
#define L_AT_FDCWD    (-100)
#define L_AT_SYMLINK_NOFOLLOW 0x100
#define L_AT_EMPTY_PATH       0x1000
#define L_MAP_SHARED    0x01
#define L_MAP_PRIVATE   0x02
#define L_MAP_FIXED     0x10
#define L_MAP_ANONYMOUS 0x20
#define L_PROT_READ  1
#define L_PROT_WRITE 2
#define L_PROT_EXEC  4

/* Arena helpers (defined with the Gate 2 loader below). */
static uintptr_t lp_arena_alloc(size_t len, size_t align);
static int lp_in_region(uintptr_t addr, size_t len);
static void lp_host_map_track(uintptr_t addr, size_t len);

static int lp_host_map_known(uintptr_t addr);

long lp_shim(long a0, long a1, long a2, long a3, long a4, long a5, long nr) {
    if (nr == LP_TRAP_NR) {
        /* Patched guest brk (see lp_build_trap_trampoline). */
        g_last_fault_pc_fwd = (uintptr_t)a0;
        g_guest_signal = SIGTRAP;
        siglongjmp(g_exit_jmp, 3);
    }
    /* In-shim spin guard (v0.2.8): if the watchdog SIGALRM is blocked
     * or lost, a syscall-looping guest still aborts itself here with
     * a timeout report instead of freezing. Checked every 512 calls
     * so the clock read is not on the hot path. */
    if (g_guest_active && (g_syscall_count & 511) == 0 &&
        g_run_start_mono &&
        lp_run_timed_out(lp_mono_now() - g_run_start_mono,
                         g_syscall_count, g_emulated_faults_fwd_decl)) {
        g_watchdog_fired = 1;
        siglongjmp(g_exit_jmp, 4);
    }
    g_last_syscall_nr = nr;
    g_syscall_count++;
    g_last_a0 = a0; g_last_a1 = a1; g_last_a2 = a2;
    if (nr == g_repeat_nr) {
        if (++g_repeat_count > g_repeat_max) g_repeat_max = g_repeat_count;
    } else { g_repeat_nr = nr; g_repeat_count = 1; }
    long ret;
    switch (nr) {
    case SYS_write: {
        lp_fd *e = lp_fd_get(a0);
        if (!e) { ret = -L_EBADF; break; }
        if (e->kind == LP_FD_STDIO) {
            sb_put(&g_out, (const char *)(uintptr_t)a1, (size_t)a2);
            ret = a2;
        } else if (e->kind == LP_FD_DEVNULL || e->kind == LP_FD_DEVZERO ||
                   e->kind == LP_FD_DEVURANDOM) {
            ret = a2;
        } else if (e->kind == LP_FD_FILE) {
            ret = -L_EROFS; /* rootfs slice is read-only */
        } else ret = -L_EBADF;
        break;
    }
    case SYS_read: {
        lp_fd *e = lp_fd_get(a0);
        if (!e) { ret = -L_EBADF; break; }
        if (e->kind == LP_FD_STDIO || e->kind == LP_FD_DEVNULL) {
            ret = 0; /* EOF: no stdin in Gate 2 */
        } else if (e->kind == LP_FD_DEVZERO) {
            memset((void *)(uintptr_t)a1, 0, (size_t)a2);
            ret = a2;
        } else if (e->kind == LP_FD_DEVURANDOM) {
            unsigned char *p = (unsigned char *)(uintptr_t)a1;
#ifdef __APPLE__
            arc4random_buf(p, (size_t)a2);
#else
            for (long i = 0; i < a2; i++) p[i] = (unsigned char)(rand() & 0xff);
#endif
            ret = a2;
        } else if (e->kind == LP_FD_FILE) {
            size_t n = fread((void *)(uintptr_t)a1, 1, (size_t)a2, e->f);
            ret = (long)n;
            if (n == 0 && ferror(e->f)) ret = -L_EIO;
        } else if (e->kind == LP_FD_DIR) {
            ret = -L_EISDIR;
        } else ret = -L_EBADF;
        break;
    }
    case SYS_writev: {
        lp_fd *e = lp_fd_get(a0);
        if (!e || (e->kind != LP_FD_STDIO && e->kind != LP_FD_DEVNULL)) {
            ret = -L_EBADF; break;
        }
        long total = 0;
        for (long i = 0; i < a2; i++) {
            const unsigned char *iov =
                (const unsigned char *)(uintptr_t)a1 + i * 16;
            uintptr_t base; size_t len;
            memcpy(&base, iov, 8); memcpy(&len, iov + 8, 8);
            if (e->kind == LP_FD_STDIO)
                sb_put(&g_out, (const char *)base, len);
            total += (long)len;
        }
        ret = total;
        break;
    }
    case SYS_readv: {
        lp_fd *e = lp_fd_get(a0);
        if (!e) { ret = -L_EBADF; break; }
        long total = 0;
        for (long i = 0; i < a2; i++) {
            const unsigned char *iov =
                (const unsigned char *)(uintptr_t)a1 + i * 16;
            uintptr_t base; size_t len;
            memcpy(&base, iov, 8); memcpy(&len, iov + 8, 8);
            long n = lp_shim(a0, (long)base, (long)len, 0, 0, 0, SYS_read);
            if (n < 0) { ret = total ? total : n; goto readv_done; }
            total += n;
            if ((size_t)n < len) break;
        }
        ret = total;
    readv_done:
        break;
    }
    case SYS_pread64: {
        lp_fd *e = lp_fd_get(a0);
        if (!e || e->kind != LP_FD_FILE) { ret = -L_EBADF; break; }
        ssize_t n = pread(fileno(e->f), (void *)(uintptr_t)a1,
                          (size_t)a2, (off_t)a3);
        ret = n < 0 ? lp_linux_errno(errno) : (long)n;
        break;
    }
    case SYS_pwrite64:
        ret = -L_EROFS;
        break;
    case SYS_lseek: {
        lp_fd *e = lp_fd_get(a0);
        if (!e) { ret = -L_EBADF; break; }
        if (e->kind == LP_FD_STDIO) { ret = -L_ESPIPE; break; }
        if (e->kind != LP_FD_FILE) { ret = 0; break; }
        int whence = (int)a2; /* SEEK_SET/CUR/END values match POSIX */
        if (fseek(e->f, (long)a1, whence) != 0) {
            ret = lp_linux_errno(errno); break;
        }
        ret = (long)ftell(e->f);
        break;
    }
    case SYS_openat: {
        /* a0=dirfd (only AT_FDCWD supported), a1=path, a2=flags */
        const char *path = (const char *)(uintptr_t)a1;
        long flags = a2;
        if (a0 != L_AT_FDCWD) { ret = -L_ENOSYS; break; }
        int fd = lp_fd_alloc();
        if (fd < 0) { ret = -L_EMFILE; break; }
        char norm[1024];
        if (lp_vfs_normalize(path, norm, sizeof norm) != 0) {
            ret = -L_ENAMETOOLONG; break;
        }
        lp_fd *e = &g_fds[fd];
        memset(e, 0, sizeof *e);
        e->refcount = 1;
        snprintf(e->guest_path, sizeof e->guest_path, "%s", norm);
        if (strcmp(norm, "/dev/null") == 0) e->kind = LP_FD_DEVNULL;
        else if (strcmp(norm, "/dev/zero") == 0) e->kind = LP_FD_DEVZERO;
        else if (strcmp(norm, "/dev/urandom") == 0 ||
                 strcmp(norm, "/dev/random") == 0) e->kind = LP_FD_DEVURANDOM;
        else if (strncmp(norm, "/dev/", 5) == 0 ||
                 strncmp(norm, "/proc/", 6) == 0 ||
                 strncmp(norm, "/sys/", 5) == 0) {
            ret = -L_ENOENT; break; /* no dev/proc/sys in Gate 2 */
        } else {
            if ((flags & L_O_ACCMODE) != 0 || (flags & L_O_CREAT) ||
                (flags & L_O_TRUNC) || (flags & L_O_APPEND)) {
                ret = -L_EROFS; break;
            }
            char host[1200];
            if (lp_vfs_translate(path, host, sizeof host) != 0) {
                ret = -L_ENOENT; break;
            }
            struct stat hst;
            if (stat(host, &hst) != 0) { ret = lp_linux_errno(errno); break; }
            if (S_ISDIR(hst.st_mode)) {
                e->d = opendir(host);
                if (!e->d) { ret = lp_linux_errno(errno); break; }
                e->kind = LP_FD_DIR;
            } else {
                if (flags & L_O_DIRECTORY) { ret = -L_ENOTDIR; break; }
                e->f = fopen(host, "rb");
                if (!e->f) { ret = lp_linux_errno(errno); break; }
                e->kind = LP_FD_FILE;
            }
        }
        ret = fd;
        break;
    }
    case SYS_close: {
        lp_fd *e = lp_fd_get(a0);
        if (!e) { ret = -L_EBADF; break; }
        lp_fd_close_entry(e);
        ret = 0;
        break;
    }
    case SYS_dup:
    case SYS_dup3: {
        lp_fd *e = lp_fd_get(a0);
        if (!e) { ret = -L_EBADF; break; }
        long want = (nr == SYS_dup3) ? a1 : -1;
        int fd = (want >= 0 && want < LP_MAX_FD) ? (int)want : lp_fd_alloc();
        if (fd < 0) { ret = -L_EMFILE; break; }
        if (g_fds[fd].kind != LP_FD_FREE && fd != (int)a0)
            lp_fd_close_entry(&g_fds[fd]);
        g_fds[fd] = *e;
        g_fds[fd].refcount = e->refcount + 1;
        e->refcount++;
        ret = fd;
        break;
    }
    case SYS_fcntl: {
        lp_fd *e = lp_fd_get(a0);
        if (!e) { ret = -L_EBADF; break; }
        /* F_GETFD=1, F_SETFD=2, F_GETFL=3, F_SETFL=4, F_DUPFD=0 */
        if (a1 == 3) ret = 0;            /* O_RDONLY */
        else if (a1 == 0) {              /* F_DUPFD */
            ret = lp_shim(a0, 0, 0, 0, 0, 0, SYS_dup);
            g_syscall_count--;           /* don't double-count inner call */
        } else ret = 0;
        break;
    }
    case SYS_getdents64: {
        lp_fd *e = lp_fd_get(a0);
        if (!e || e->kind != LP_FD_DIR) { ret = -L_EBADF; break; }
        unsigned char *buf = (unsigned char *)(uintptr_t)a1;
        size_t cap = (size_t)a2, used = 0;
        for (;;) {
            long pos = telldir(e->d);
            struct dirent *de = readdir(e->d);
            if (!de) break;
            unsigned char type = de->d_type; /* DT_* values match Linux */
            size_t rl = lp_encode_dirent64(buf + used, cap - used,
                                           (uint64_t)de->d_ino,
                                           e->dir_cookie + 1, type,
                                           de->d_name);
            if (rl == 0) {
                seekdir(e->d, pos);
                /* First entry does not fit: Linux returns -EINVAL.
                 * Returning 0 would read as EOF to some callers and
                 * as "retry" to others -- a hang either way. */
                if (used == 0) { ret = -L_EINVAL; goto getdents_done; }
                break;
            }
            used += rl;
            e->dir_cookie++;
        }
        ret = (long)used;
    getdents_done:
        break;
    }
    case SYS_newfstatat: {
        /* a0=dirfd, a1=path, a2=statbuf, a3=flags */
        const char *path = (const char *)(uintptr_t)a1;
        char host[1200];
        struct stat hst;
        if ((a3 & L_AT_EMPTY_PATH) && path[0] == 0) {
            lp_fd *e = lp_fd_get(a0);
            if (!e) { ret = -L_EBADF; break; }
            if (e->kind == LP_FD_FILE) {
                if (fstat(fileno(e->f), &hst) != 0) {
                    ret = lp_linux_errno(errno); break;
                }
            } else if (e->kind == LP_FD_DIR) {
                if (lp_vfs_translate(e->guest_path, host, sizeof host) != 0 ||
                    stat(host, &hst) != 0) {
                    ret = lp_linux_errno(errno); break;
                }
            } else {
                memset(&hst, 0, sizeof hst);
                hst.st_mode = S_IFCHR | 0600;
                hst.st_nlink = 1;
            }
        } else {
            if (a0 != L_AT_FDCWD) { ret = -L_ENOSYS; break; }
            char norm[1024];
            if (lp_vfs_normalize(path, norm, sizeof norm) != 0) {
                ret = -L_ENAMETOOLONG; break;
            }
            if (strncmp(norm, "/dev/", 5) == 0 ||
                strncmp(norm, "/proc/", 6) == 0 ||
                strncmp(norm, "/sys/", 5) == 0) {
                if (strcmp(norm, "/dev/null") == 0 ||
                    strcmp(norm, "/dev/zero") == 0 ||
                    strcmp(norm, "/dev/urandom") == 0) {
                    memset(&hst, 0, sizeof hst);
                    hst.st_mode = S_IFCHR | 0666;
                    hst.st_nlink = 1;
                } else { ret = -L_ENOENT; break; }
            } else {
                if (lp_vfs_translate(path, host, sizeof host) != 0) {
                    ret = -L_ENOENT; break;
                }
                int rc = (a3 & L_AT_SYMLINK_NOFOLLOW)
                             ? lstat(host, &hst) : stat(host, &hst);
                if (rc != 0) { ret = lp_linux_errno(errno); break; }
            }
        }
        lp_fill_stat((unsigned char *)(uintptr_t)a2, &hst);
        ret = 0;
        break;
    }
    case SYS_fstat: {
        lp_fd *e = lp_fd_get(a0);
        if (!e) { ret = -L_EBADF; break; }
        struct stat hst;
        memset(&hst, 0, sizeof hst);
        if (e->kind == LP_FD_FILE) {
            if (fstat(fileno(e->f), &hst) != 0) {
                ret = lp_linux_errno(errno); break;
            }
        } else if (e->kind == LP_FD_DIR) {
            char host[1200];
            if (lp_vfs_translate(e->guest_path, host, sizeof host) != 0 ||
                stat(host, &hst) != 0) {
                ret = lp_linux_errno(errno); break;
            }
        } else {
            hst.st_mode = S_IFCHR | 0600;
            hst.st_nlink = 1;
        }
        lp_fill_stat((unsigned char *)(uintptr_t)a1, &hst);
        ret = 0;
        break;
    }
    case SYS_statx: {
        /* a0=dirfd, a1=path, a2=flags, a3=mask, a4=statxbuf */
        const char *path = (const char *)(uintptr_t)a1;
        struct stat hst;
        char host[1200];
        if ((a2 & L_AT_EMPTY_PATH) && path[0] == 0) {
            lp_fd *e = lp_fd_get(a0);
            if (!e || e->kind != LP_FD_FILE) { ret = -L_EBADF; break; }
            if (fstat(fileno(e->f), &hst) != 0) {
                ret = lp_linux_errno(errno); break;
            }
        } else {
            if (a0 != L_AT_FDCWD) { ret = -L_ENOSYS; break; }
            if (lp_vfs_translate(path, host, sizeof host) != 0) {
                ret = -L_ENOENT; break;
            }
            int rc = (a2 & L_AT_SYMLINK_NOFOLLOW) ? lstat(host, &hst)
                                                  : stat(host, &hst);
            if (rc != 0) { ret = lp_linux_errno(errno); break; }
        }
        lp_fill_statx((unsigned char *)(uintptr_t)a4, &hst);
        ret = 0;
        break;
    }
    case SYS_faccessat: {
        const char *path = (const char *)(uintptr_t)a1;
        if (a0 != L_AT_FDCWD) { ret = -L_ENOSYS; break; }
        char host[1200];
        if (lp_vfs_translate(path, host, sizeof host) != 0) {
            ret = -L_ENOENT; break;
        }
        /* Linux F_OK=0 X_OK=1 W_OK=2 R_OK=4 match POSIX values. */
        if (access(host, (int)a2) != 0) ret = lp_linux_errno(errno);
        else ret = 0;
        break;
    }
    case SYS_readlinkat: {
        const char *path = (const char *)(uintptr_t)a1;
        char norm[1024];
        if (lp_vfs_normalize(path, norm, sizeof norm) != 0) {
            ret = -L_ENAMETOOLONG; break;
        }
        if (strcmp(norm, "/proc/self/exe") == 0) {
            size_t l = strlen(g_guest_exe);
            if (l > (size_t)a3) l = (size_t)a3;
            memcpy((void *)(uintptr_t)a2, g_guest_exe, l);
            ret = (long)l;
            break;
        }
        char host[1200];
        if (lp_vfs_translate(path, host, sizeof host) != 0) {
            ret = -L_ENOENT; break;
        }
        ssize_t n = readlink(host, (char *)(uintptr_t)a2, (size_t)a3);
        ret = n < 0 ? lp_linux_errno(errno) : (long)n;
        break;
    }
    case SYS_getcwd: {
        size_t l = strlen(g_cwd) + 1;
        if (l > (size_t)a1) { ret = -L_ERANGE; break; }
        memcpy((void *)(uintptr_t)a0, g_cwd, l);
        ret = (long)l;
        break;
    }
    case SYS_chdir: {
        const char *path = (const char *)(uintptr_t)a0;
        char norm[1024], host[1200];
        if (lp_vfs_normalize(path, norm, sizeof norm) != 0) {
            ret = -L_ENAMETOOLONG; break;
        }
        if (lp_vfs_translate(path, host, sizeof host) != 0) {
            ret = -L_ENOENT; break;
        }
        struct stat hst;
        if (stat(host, &hst) != 0) { ret = lp_linux_errno(errno); break; }
        if (!S_ISDIR(hst.st_mode)) { ret = -L_ENOTDIR; break; }
        snprintf(g_cwd, sizeof g_cwd, "%s", norm);
        ret = 0;
        break;
    }
    case SYS_madvise:
        ret = 0; /* hint only */
        break;
    case SYS_exit:
    case SYS_exit_group:
        g_exit_code = (int)a0;
        sb_printf(&g_log, "%s(%ld) -> exit\n", sys_name(nr), a0);
        siglongjmp(g_exit_jmp, 2);
        ret = 0;
        break;
    case SYS_kill:
    case SYS_tkill:
    case SYS_tgkill: {
        /* No signal delivery model yet. A fatal signal to self (glibc
         * abort) exits the guest with 128+sig instead of looping. */
        long sig = (nr == SYS_kill) ? a1 : (nr == SYS_tkill ? a1 : a2);
        if (sig == 6 || sig == 11 || sig == 4 || sig == 8) {
            g_exit_code = 128 + (int)sig;
            sb_printf(&g_log, "%s(sig=%ld) -> exit %d\n",
                      sys_name(nr), sig, g_exit_code);
            siglongjmp(g_exit_jmp, 2);
        }
        ret = -L_ENOSYS;
        break;
    }
    case SYS_clock_gettime: {
        struct timespec ts;
        clockid_t clk = (a0 == 0) ? CLOCK_REALTIME : CLOCK_MONOTONIC;
        if (clock_gettime(clk, &ts) != 0) { ret = -L_EINVAL; break; }
        long *tp = (long *)(uintptr_t)a1;
        tp[0] = (long)ts.tv_sec;
        tp[1] = (long)ts.tv_nsec;
        ret = 0;
        break;
    }
    case SYS_clock_getres: {
        long *tp = (long *)(uintptr_t)a1;
        if (tp) { tp[0] = 0; tp[1] = 1; }
        ret = 0;
        break;
    }
    case SYS_nanosleep:
    case SYS_clock_nanosleep: {
        /* clock_nanosleep with TIMER_ABSTIME (flags a1 & 1) takes an
         * absolute deadline: treating it as relative sleeps for
         * ~epoch seconds, i.e. an app freeze (v0.2.4 suspect).
         * Convert to a delta, and cap any single sleep at 2s,
         * reporting the remainder honestly via rem. */
        const long *req = (const long *)(uintptr_t)(nr == SYS_nanosleep ? a0 : a2);
        long *rem = (long *)(uintptr_t)(nr == SYS_nanosleep ? a1 : a3);
        double want = (double)req[0] + (double)req[1] / 1e9;
        if (nr == SYS_clock_nanosleep && (a1 & 1)) {
            struct timespec now;
            clock_gettime(a0 == 0 ? CLOCK_REALTIME : CLOCK_MONOTONIC, &now);
            want -= (double)now.tv_sec + (double)now.tv_nsec / 1e9;
        }
        if (want < 0) want = 0;
        double capped = want > 2.0 ? 2.0 : want;
        struct timespec ts = { (time_t)capped,
                               (long)((capped - (double)(time_t)capped) * 1e9) };
        nanosleep(&ts, NULL);
        if (rem) {
            double left = want - capped;
            rem[0] = (long)left;
            rem[1] = (long)((left - (double)(long)left) * 1e9);
        }
        ret = 0;
        break;
    }
    case SYS_gettimeofday: {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        long *tv = (long *)(uintptr_t)a0;
        if (tv) { tv[0] = (long)ts.tv_sec; tv[1] = (long)(ts.tv_nsec / 1000); }
        ret = 0;
        break;
    }
    case SYS_times: {
        long *tms = (long *)(uintptr_t)a0;
        if (tms) memset(tms, 0, 4 * sizeof(long));
        ret = (long)(clock() * 100 / CLOCKS_PER_SEC);
        break;
    }
    case SYS_brk: {
        uintptr_t want = (uintptr_t)a0;
        if (want >= g_heap_base && want <= g_heap_end) g_brk = want;
        ret = (long)g_brk;
        break;
    }
    case SYS_mmap: {
        /* a0=addr a1=len a2=prot a3=flags a4=fd a5=offset (Linux flags) */
        uintptr_t addr = (uintptr_t)a0;
        size_t len = (size_t)a1;
        int prot = (int)a2;
        long flags = a3;
        if (len == 0) { ret = -L_EINVAL; break; }
        size_t alen = (len + 16383) & ~(size_t)16383;
        int is_fixed = (flags & L_MAP_FIXED) != 0;
        int is_anon = (flags & L_MAP_ANONYMOUS) != 0;
        lp_fd *e = is_anon ? NULL : lp_fd_get(a4);
        if (!is_anon && (!e || e->kind != LP_FD_FILE)) {
            ret = -L_EBADF; break;
        }
        if (is_fixed) {
            if (!lp_in_region(addr, alen)) {
                /* Fixed map over a host anonymous range we handed out
                 * (e.g. malloc arena commit): host mmap it. Never
                 * MAP_FIXED over arbitrary host memory. */
                if (!lp_host_map_known(addr) || (prot & L_PROT_EXEC)) {
                    ret = -L_ENOMEM; break;
                }
                int hprot = ((prot & L_PROT_READ) ? PROT_READ : 0) |
                            ((prot & L_PROT_WRITE) ? PROT_WRITE : 0);
                void *p = mmap((void *)addr, alen, hprot,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                               -1, 0);
                ret = p == MAP_FAILED ? -L_ENOMEM : (long)addr;
                break;
            }
            /* Fixed map inside the arena: ld.so segment mapping. Copy
             * file bytes through the writable alias, zero the rest,
             * patch svc/TPIDR sites if executable. */
            unsigned char *rw = lp_rx_to_rw(addr);
            lp_region_write_begin();
            memset(rw, 0, alen);
            if (!is_anon) {
                ssize_t n = pread(fileno(e->f), rw, len, (off_t)a5);
                (void)n;
            }
            if (prot & L_PROT_EXEC)
                lp_patch_range(addr, rw, len);
            lp_region_write_end(addr, alen);
            ret = (long)addr;
            break;
        }
        if ((prot & L_PROT_EXEC) || (is_anon && prot == 0 && len <= (8u << 20))) {
            /* Executable mappings, and ld.so's PROT_NONE library-span
             * reservations (<=8MB; malloc's 64MB arena stays host-side),
             * come from the arena so later MAP_FIXED segment maps and
             * patching work. */
            uintptr_t base = lp_arena_alloc(alen, 65536);
            if (!base) { ret = -L_ENOMEM; break; }
            unsigned char *rw = lp_rx_to_rw(base);
            lp_region_write_begin();
            memset(rw, 0, alen);
            if (!is_anon) {
                ssize_t n = pread(fileno(e->f), rw, len, (off_t)a5);
                (void)n;
            }
            if (prot & L_PROT_EXEC)
                lp_patch_range(base, rw, len);
            lp_region_write_end(base, alen);
            ret = (long)base;
            break;
        }
        /* Plain data mapping: host memory, writable, atomics work. */
        {
            int hprot = ((prot & L_PROT_READ) ? PROT_READ : 0) |
                        ((prot & L_PROT_WRITE) ? PROT_WRITE : 0);
            void *p;
            if (is_anon) {
                p = mmap(NULL, alen, hprot, MAP_PRIVATE | MAP_ANONYMOUS,
                         -1, 0);
            } else {
                p = mmap(NULL, alen, hprot, MAP_PRIVATE, fileno(e->f),
                         (off_t)a5);
            }
            if (p == MAP_FAILED) { ret = -L_ENOMEM; break; }
            lp_host_map_track((uintptr_t)p, alen);
            ret = (long)(uintptr_t)p;
        }
        break;
    }
    case SYS_munmap: {
        uintptr_t addr = (uintptr_t)a0;
        size_t len = (size_t)a1;
        if (lp_in_region(addr, 1)) {
            ret = 0; /* arena: reclaimed at per-command reset */
        } else if (lp_host_map_known(addr)) {
            ret = munmap((void *)addr, len) == 0 ? 0 : -L_EINVAL;
        } else {
            ret = 0; /* unknown range: never unmap host memory blindly */
        }
        break;
    }
    case SYS_mremap:
        ret = -L_ENOMEM; /* glibc malloc falls back to mmap+copy */
        break;
    case SYS_mprotect: {
        uintptr_t addr = (uintptr_t)a0;
        if (lp_in_region(addr, 1)) {
            /* Arena pages are RX with a writable alias; RELRO is a
             * no-op here. Documented simplification. */
            ret = 0;
        } else if (lp_host_map_known(addr)) {
            int hprot = ((a2 & L_PROT_READ) ? PROT_READ : 0) |
                        ((a2 & L_PROT_WRITE) ? PROT_WRITE : 0);
            if (a2 & L_PROT_EXEC) { ret = -L_EPERM; break; }
            ret = mprotect((void *)addr, (size_t)a1, hprot) == 0
                      ? 0 : -L_EINVAL;
        } else {
            ret = 0; /* stack guard etc.: nothing to protect */
        }
        break;
    }
    case SYS_set_tid_address:
        ret = 1;
        break;
    case SYS_set_robust_list:
    case SYS_rt_sigaction:
    case SYS_rt_sigprocmask:
    case SYS_rt_sigpending:
    case SYS_sigaltstack:
        /* No guest signal delivery model yet (Gate 3). Accepting
         * registration keeps glibc/coreutils startup honest about
         * what does not work: handlers simply never fire, except
         * fatal self-signals handled above. Old-action buffers are
         * zeroed where the ABI requires. */
        if (nr == SYS_rt_sigaction && a2)
            memset((void *)(uintptr_t)a2, 0, 40);
        if (nr == SYS_rt_sigprocmask && a2)
            memset((void *)(uintptr_t)a2, 0, 8);
        if (nr == SYS_rt_sigpending && a0)
            memset((void *)(uintptr_t)a0, 0, 8);
        if (nr == SYS_sigaltstack && a1)
            memset((void *)(uintptr_t)a1, 0, 24);
        ret = 0;
        break;
    case SYS_get_robust_list: {
        long *head = (long *)(uintptr_t)a1;
        long *lenp = (long *)(uintptr_t)a2;
        if (head) *head = 0;
        if (lenp) *lenp = 24;
        ret = 0;
        break;
    }
    case SYS_futex: {
        /* Single-threaded guest: WAIT with a mismatched value is
         * -EAGAIN (correct); WAIT with a matching value would block
         * forever in real Linux too, so report -ETIMEDOUT instead of
         * hanging the app. WAKE/REQUEUE wake nobody: 0. */
        int op = (int)a1 & 0x7f; /* strip FUTEX_PRIVATE/CLOCK flags */
        if (op == 0 || op == 9) { /* FUTEX_WAIT / FUTEX_WAIT_BITSET:
                                   * glibc timed waits use BITSET; it
                                   * was -ENOSYS, which some glibc paths
                                   * retry instead of failing. */
            uint32_t val;
            memcpy(&val, (const void *)(uintptr_t)a0, 4);
            ret = (val != (uint32_t)a2) ? -L_EAGAIN : -L_ETIMEDOUT;
        } else if (op == 1 || op == 3 || op == 4 || op == 10) {
            ret = 0;              /* WAKE / REQUEUE / CMP_REQUEUE /
                                     WAKE_BITSET */
        } else {
            ret = -L_ENOSYS;
        }
        break;
    }
    case SYS_getpid:
    case SYS_gettid:
        ret = 1;
        break;
    case SYS_getppid:
        ret = 1;
        break;
    case SYS_getuid:
    case SYS_geteuid:
    case SYS_getgid:
    case SYS_getegid:
        ret = 1000; /* matches /etc/passwd in the slice */
        break;
    case SYS_getresuid:
    case SYS_getresgid: {
        unsigned *ids[3] = { (unsigned *)(uintptr_t)a0,
                             (unsigned *)(uintptr_t)a1,
                             (unsigned *)(uintptr_t)a2 };
        for (int i = 0; i < 3; i++) if (ids[i]) *ids[i] = 1000;
        ret = 0;
        break;
    }
    case SYS_getgroups: {
        if (a0 == 0) { ret = 1; break; }
        unsigned *groups = (unsigned *)(uintptr_t)a1;
        if (groups) groups[0] = 1000;
        ret = 1;
        break;
    }
    case SYS_getpgid:
        ret = 1;
        break;
    case SYS_ioctl: {
        /* TCGETS/TIOCGWINSZ: stdout is captured, not a terminal. */
        if (a1 == 0x541b) { /* FIONREAD */
            int *n = (int *)(uintptr_t)a2;
            if (n) *n = 0;
            ret = 0;
        } else ret = -L_ENOTTY;
        break;
    }
    case SYS_uname: {
        char *u = (char *)(uintptr_t)a0; /* 6 fields x 65 bytes */
        memset(u, 0, 6 * 65);
        strcpy(u + 0 * 65, "Linux");
        strcpy(u + 1 * 65, "linuxpad");
        strcpy(u + 2 * 65, "6.0.0-linuxpad-gate2");
        strcpy(u + 3 * 65, "#2");
        strcpy(u + 4 * 65, "aarch64");
        ret = 0;
        break;
    }
    case SYS_sysinfo: {
        unsigned char *si = (unsigned char *)(uintptr_t)a0;
        memset(si, 0, 112);
        int64_t uptime = 3600;
        uint64_t totalram = 8ull << 30, freeram = 4ull << 30;
        uint16_t procs = 1;
        uint32_t mem_unit = 1;
        memcpy(si + 0, &uptime, 8);
        memcpy(si + 32, &totalram, 8);
        memcpy(si + 40, &freeram, 8);
        memcpy(si + 80, &procs, 2);
        memcpy(si + 104, &mem_unit, 4);
        ret = 0;
        break;
    }
    case SYS_getrandom: {
        unsigned char *p = (unsigned char *)(uintptr_t)a0;
#ifdef __APPLE__
        arc4random_buf(p, (size_t)a1);
#else
        for (long i = 0; i < a1; i++) p[i] = (unsigned char)(rand() & 0xff);
#endif
        ret = a1;
        break;
    }
    case SYS_sched_getaffinity: {
        unsigned char *mask = (unsigned char *)(uintptr_t)a2;
        memset(mask, 0, (size_t)a1);
        if (a1 >= 1) mask[0] = 0x01; /* 1 CPU: guest is single-threaded;
                                     * claiming 4 makes glibc size malloc
                                     * arenas/locks for threads that
                                     * cannot exist (clone is ENOSYS) */
        ret = (long)a1;
        break;
    }
    case SYS_sched_yield:
        ret = 0;
        break;
    case SYS_getcpu: {
        unsigned *cpu = (unsigned *)(uintptr_t)a0;
        unsigned *node = (unsigned *)(uintptr_t)a1;
        if (cpu) *cpu = 0;
        if (node) *node = 0;
        ret = 0;
        break;
    }
    case SYS_prlimit64:
    case SYS_getrlimit: {
        /* struct rlimit { u64 cur, max; } */
        long resource = a0;
        unsigned char *old = (unsigned char *)(uintptr_t)
            (nr == SYS_prlimit64 ? a3 : a1);
        if (old) {
            uint64_t cur = ~0ull, max = ~0ull;
            if (resource == 3) cur = 8ull << 20;       /* RLIMIT_STACK */
            else if (resource == 7) { cur = 1024; max = 4096; } /* NOFILE */
            else if (resource == 9) { cur = 8ull << 30; } /* RLIMIT_AS */
            memcpy(old, &cur, 8);
            memcpy(old + 8, &max, 8);
        }
        ret = 0;
        break;
    }
    case SYS_getrusage: {
        memset((void *)(uintptr_t)a1, 0, 144);
        ret = 0;
        break;
    }
    case SYS_prctl: {
        /* PR_SET_NAME=15, PR_GET_NAME=16, PR_GET_DUMPABLE=3,
         * PR_CAPBSET_READ=23. Others: -EINVAL, logged. */
        if (a0 == 15) ret = 0;
        else if (a0 == 16) {
            char *name = (char *)(uintptr_t)a1;
            memset(name, 0, 16);
            strcpy(name, "linuxpad");
            ret = 0;
        } else if (a0 == 3) ret = 1;
        else if (a0 == 23) ret = 0;
        else ret = -L_EINVAL;
        break;
    }
    case SYS_capget: {
        /* header {u32 version; int pid;} data[2] {eff,perm,inh} */
        unsigned char *data = (unsigned char *)(uintptr_t)a1;
        if (data) memset(data, 0, 24); /* no capabilities */
        ret = 0;
        break;
    }
    case SYS_capset:
        ret = -L_EPERM;
        break;
    case SYS_getxattr:
    case SYS_lgetxattr:
    case SYS_fgetxattr:
    case SYS_listxattr:
    case SYS_llistxattr:
    case SYS_flistxattr:
        ret = -L_ENOTSUP; /* no xattrs in the slice; ls handles this */
        break;
    case SYS_mkdirat:
    case SYS_unlinkat:
    case SYS_mknodat:
        ret = -L_EROFS;
        break;
    case SYS_clone:
    case SYS_clone3:
        /* No fake processes yet (Gate 3). glibc pthread_create fails
         * cleanly with ENOSYS; sort is run with --parallel=1. */
        ret = -L_ENOSYS;
        break;
    case SYS_rseq:
        /* glibc disables rseq when registration fails. */
        ret = -L_ENOSYS;
        break;
    case SYS_ppoll: {
        /* a0=pollfds a1=nfds a2=timeout(timespec*) . No guest fd can
         * become ready asynchronously (stdin is EOF, files are plain
         * reads), so report readiness immediately for stdio/file fds
         * and otherwise sleep the timeout capped at 100ms, then 0.
         * Never block forever on a NULL timeout. */
        unsigned char *fds = (unsigned char *)(uintptr_t)a0;
        long ready = 0;
        for (long i = 0; i < a1; i++) {
            int fd; short events, revents = 0;
            memcpy(&fd, fds + i * 8, 4);
            memcpy(&events, fds + i * 8 + 4, 2);
            lp_fd *e = lp_fd_get(fd);
            if (!e) revents = 0x20;            /* POLLNVAL */
            else {
                if (events & 0x1) revents |= 0x1;   /* POLLIN: EOF/file */
                if (events & 0x4) revents |= 0x4;   /* POLLOUT */
                if (e->kind == LP_FD_STDIO) revents |= 0x10; /* POLLHUP */
            }
            memcpy(fds + i * 8 + 6, &revents, 2);
            if (revents) ready++;
        }
        if (!ready) {
            double t = 0.1;
            if (a2) {
                const long *to = (const long *)(uintptr_t)a2;
                t = (double)to[0] + (double)to[1] / 1e9;
                if (t > 0.1) t = 0.1;
                if (t < 0) t = 0;
            }
            struct timespec ts = { 0, (long)(t * 1e9) };
            nanosleep(&ts, NULL);
        }
        ret = ready;
        break;
    }
    case SYS_pselect6: {
        /* a0=nfds a4=timeout. Same no-async-readiness model: sleep
         * capped, report 0 ready (timeout). Zeroing the fd sets is
         * the caller's job on timeout per POSIX; do it here. */
        for (int i = 1; i <= 3; i++) {
            long set = (i == 1) ? a1 : (i == 2) ? a2 : a3;
            if (set) memset((void *)(uintptr_t)set, 0, 128);
        }
        double t = 0.1;
        if (a4) {
            const long *to = (const long *)(uintptr_t)a4;
            t = (double)to[0] + (double)to[1] / 1e9;
            if (t > 0.1) t = 0.1;
            if (t < 0) t = 0;
        }
        struct timespec ts = { 0, (long)(t * 1e9) };
        nanosleep(&ts, NULL);
        ret = 0;
        break;
    }
    case SYS_epoll_pwait:
        ret = -L_ENOSYS; /* no epoll in Gate 2; logged, not faked */
        break;
    default:
        ret = -L_ENOSYS; /* logged below, never faked as success */
        break;
    }
    if (g_log.len < 65536)
        sb_printf(&g_log, "%s(%ld) a0=0x%lx a1=0x%lx a2=0x%lx = %ld\n",
                  sys_name(nr), nr, (unsigned long)a0,
                  (unsigned long)a1, (unsigned long)a2, ret);
    else if (g_log.len < 65600)
        sb_put(&g_log, "... syscall log truncated ...\n", 31);
    return ret;
}


/* ---------- trampoline / smoke-guest builders (host-testable) ---------- */
int lp_build_trampoline(unsigned char *stub, uint64_t ret_addr,
                        uint64_t shim_addr) {
    uint32_t *sw = (uint32_t *)stub;
    sw[0] = 0x58000091u; /* ldr x17, [pc, #16] -> ret_addr at +16 */
    sw[1] = 0x580000b0u; /* ldr x16, [pc, #20] -> shim_addr at +24 */
    sw[2] = 0xd61f0200u; /* br x16 */
    sw[3] = 0xd503201fu; /* nop (pad so literals are 8-aligned) */
    memcpy(stub + 16, &ret_addr, 8);
    memcpy(stub + 24, &shim_addr, 8);
    return (int)LP_TRAMP_SZ;
}

/* v0.2.8: guest brk sites (25 in libc+ld.so) are patched to a trap
 * trampoline. If the debugger is still attached when guest code hits
 * a glibc trap/abort brk, the debugger stops the WHOLE process --
 * UI, heartbeat and watchdog included -- which is a silent freeze
 * with no in-process recovery. Patched, the trap enters the shim
 * (nr=LP_TRAP_NR, a0=site VA) and reports as a plain guest trap. */
int lp_is_brk(uint32_t instr) {
    return (instr & 0xffe0001fu) == 0xd4200000u;
}
int lp_build_trap_trampoline(unsigned char *stub, uint64_t site,
                             uint64_t shim_addr) {
    uint32_t *sw = (uint32_t *)stub;
    sw[0] = 0xd2820008u | ((uint32_t)LP_TRAP_NR << 5); /* mov x8,#9998 */
    sw[1] = 0x58000080u; /* ldr x0, [pc, #16] -> site at +24 */
    sw[2] = 0x580000d0u; /* ldr x16, [pc, #24] -> shim at +32 */
    sw[3] = 0xd61f0200u; /* br x16 */
    sw[4] = 0xd503201fu; /* nop pad: literals 8-aligned at +24 */
    sw[5] = 0xd503201fu;
    memcpy(stub + 24, &site, 8);
    memcpy(stub + 32, &shim_addr, 8);
    return (int)LP_TRAP_TRAMP_SZ;
}
/* Spin/timeout predicate (host-testable): a run is over budget if it
 * exceeds the watchdog wall time, or makes an absurd number of
 * syscalls / emulated faults (tight shim or fault loop). */
int lp_run_timed_out(double elapsed, long syscalls, long faults) {
    if (elapsed > LP_WATCHDOG_SECONDS) return 1;
    if (syscalls > 4000000L) return 1;
    if (faults > 20000000L) return 1;
    return 0;
}

int lp_is_tpidr(uint32_t instr) {
    if ((instr & ~31u) == LP_MRS_TPIDR_BASE) return 1;
    if ((instr & ~31u) == LP_MSR_TPIDR_BASE) return 2;
    return 0;
}

int lp_patch_sysreg(uint32_t instr, uint32_t *out) {
    uint32_t base = instr & ~31u;
    uint32_t rt = instr & 31u;
    if (base == 0xd5380000u ||   /* mrs Xt, MIDR_EL1 */
        base == 0xd53b2520u ||   /* mrs Xt, GCSPR_EL0 */
        base == 0xd53ba280u ||   /* mrs Xt, POR_EL0 */
        base == 0xd53bd0a0u) {   /* mrs Xt, TPIDR2_EL0 (SME ZA state) */
        *out = 0xd2800000u | rt; /* mov Xt, #0: unknown CPU / no GCS */
        return 1;
    }
    if (base == 0xd53b00e0u) {   /* mrs Xt, DCZID_EL0 */
        /* mov Xt, #0x14: DZP=1 (DC ZVA prohibited), BS=4 (64B).
         * Real register reads fine on iOS and advertises ZVA
         * allowed, but dc zva itself SIGBUSes on the TXM RX
         * region (v0.2.1 ld.so memset). Advertising prohibited
         * makes glibc/musl memset take the store path instead;
         * unconditional dc zva sites are still emulated below. */
        *out = 0xd2800280u | rt;
        return 1;
    }
    if (base == 0xd51ba280u ||   /* msr POR_EL0, Xt */
        base == 0xd51bd0a0u) {   /* msr TPIDR2_EL0, Xt */
        *out = 0xd503201fu;      /* nop */
        return 1;
    }
    return 0;
}

int lp_is_ctr(uint32_t instr) {
    return (instr & ~31u) == 0xd53b0020u; /* mrs Xt, CTR_EL0 */
}

/* 48-byte trampoline; literal value at +32 (8-aligned).
 * ldr Xt,[pc,#32]; b ret  (clobbers only Xt) */
int lp_build_const_trampoline(unsigned char *stub, uint64_t stub_rx,
                              uint64_t ret_addr, uint64_t value,
                              uint32_t instr) {
    if (!lp_is_ctr(instr)) return 0;
    uint32_t rt = instr & 31u;
    uint32_t *sw = (uint32_t *)stub;
    for (int i = 0; i < 12; i++) sw[i] = 0xd503201fu; /* nop */
    sw[0] = 0x58000100u | rt;              /* ldr Xt, [pc, #32] */
    sw[1] = lp_encode_b(stub_rx + 4, ret_addr);
    if (!sw[1]) return 0;
    memcpy(stub + 32, &value, 8);
    return (int)LP_CONST_TRAMP_SZ;
}

int lp_cache_op(uint32_t instr) {
    uint32_t base = instr & ~31u;
    /* dc zva / dc gzva: data operation, emulate (see loader.h). */
    if (base == 0xd50b7420u ||   /* dc zva, Xt */
        base == 0xd50b7480u)     /* dc gzva, Xt (MTE tag zeroing) */
        return 2;
    /* Pure cache maintenance / tag ops: NOP. Encodings verified
     * against clang/llvm-objdump (armv9-a+memtag). Audit of the
     * shipped rootfs + guest found only dc zva/gzva/gva/cvau and
     * ic ivau; the rest are architected siblings a future rootfs
     * could emit. No AT/TLBI sites exist in the guest binaries
     * (guest has no page tables to maintain). */
    if (base == 0xd50b7b20u ||   /* dc cvau, Xt */
        base == 0xd50b7a20u ||   /* dc cvac, Xt */
        base == 0xd50b7c20u ||   /* dc cvap, Xt */
        base == 0xd50b7d20u ||   /* dc cvadp, Xt */
        base == 0xd50b7e20u ||   /* dc civac, Xt */
        base == 0xd5087620u ||   /* dc ivac, Xt */
        base == 0xd5087640u ||   /* dc isw, Xt */
        base == 0xd5087a40u ||   /* dc csw, Xt */
        base == 0xd5087e40u ||   /* dc cisw, Xt */
        base == 0xd50b7460u ||   /* dc gva, Xt (tags only, no data) */
        base == 0xd50b7520u ||   /* ic ivau, Xt */
        base == 0xd5087500u ||   /* ic iallu */
        base == 0xd5087100u)     /* ic ialluis */
        return 1;
    return 0;
}

/* 64-byte trampoline emulating dc zva/gzva: zero the 64-byte block
 * containing Xt with ordinary stores. x16/x17 saved on the guest
 * stack; every other register (including Xt) preserved. Stores
 * into the RX region fault and are emulated through the RW alias
 * by the SIGSEGV/SIGBUS handler, exactly like guest .data stores.
 * Encodings verified against clang/llvm-objdump. */
int lp_build_zva_trampoline(unsigned char *stub, uint64_t stub_rx,
                            uint64_t ret_addr, uint32_t instr) {
    if (lp_cache_op(instr) != 2) return 0;
    uint32_t rt = instr & 31u;
    uint32_t *sw = (uint32_t *)stub;
    for (int i = 0; i < 16; i++) sw[i] = 0xd503201fu; /* nop */
    sw[0] = 0xa9bf47f0u;                  /* stp x16,x17,[sp,#-16]! */
    sw[1] = 0xaa0003f0u | (rt << 16);      /* mov x16, Xt (xzr if rt=31) */
    sw[2] = 0x927ae610u;                  /* and x16,x16,#~63 */
    sw[3] = 0xa9007e1fu;                  /* stp xzr,xzr,[x16] */
    sw[4] = 0xa9017e1fu;                  /* stp xzr,xzr,[x16,#16] */
    sw[5] = 0xa9027e1fu;                  /* stp xzr,xzr,[x16,#32] */
    sw[6] = 0xa9037e1fu;                  /* stp xzr,xzr,[x16,#48] */
    sw[7] = 0xa8c147f0u;                  /* ldp x16,x17,[sp],#16 */
    sw[8] = lp_encode_b(stub_rx + 32, ret_addr);
    if (!sw[8]) return 0;
    return (int)LP_ZVA_TRAMP_SZ;
}

/* 48-byte trampoline; literal cell address at +32 (8-aligned).
 * mrs Xt: ldr Xt,[pc,#32]; ldr Xt,[Xt]; b ret   (clobbers only Xt)
 * msr Xt: str x16,[sp,#-16]!; ldr x16,[pc,#28]; str Xt,[x16];
 *         ldr x16,[sp],#16; b ret               (x16 saved/restored)
 * Encodings verified against clang/llvm-objdump. */
int lp_build_tpidr_trampoline(unsigned char *stub, uint64_t stub_rx,
                              uint64_t ret_addr, uint64_t cell_addr,
                              uint32_t instr) {
    int kind = lp_is_tpidr(instr);
    if (!kind) return 0;
    uint32_t rt = instr & 31u;
    uint32_t *sw = (uint32_t *)stub;
    for (int i = 0; i < 12; i++) sw[i] = 0xd503201fu; /* nop */
    if (kind == 1) {
        sw[0] = 0x58000100u | rt;              /* ldr Xt, [pc, #32] */
        sw[1] = 0xf9400000u | (rt << 5) | rt;  /* ldr Xt, [Xt] */
        sw[2] = lp_encode_b(stub_rx + 8, ret_addr);
    } else {
        sw[0] = 0xf81f0ff0u;                   /* str x16, [sp, #-16]! */
        sw[1] = 0x580000f0u;                   /* ldr x16, [pc, #28] -> +32 */
        sw[2] = 0xf9000200u | rt;              /* str Xt, [x16] */
        sw[3] = 0xf84107f0u;                   /* ldr x16, [sp], #16 */
        sw[4] = lp_encode_b(stub_rx + 16, ret_addr);
    }
    if ((kind == 1 && !sw[2]) || (kind == 2 && !sw[4])) return 0;
    memcpy(stub + 32, &cell_addr, 8);
    return (int)LP_TPIDR_TRAMP_SZ;
}

/* Smoke guest (hand asm, encodings verified with clang/llvm-objdump):
 *   mov x0,#1; adr x1,msg; mov x2,#9; mov x8,#64 (write)
 *   ldr x17,ret1; ldr x16,shim; br x16        ; shim returns to ret1
 *   mov x0,#42; mov x8,#94 (exit_group)
 *   ldr x17,ret2; ldr x16,shim; br x16        ; shim longjmps out
 *   b .                                        ; never reached
 *   nop; msg: "smoke-ok\n"; nop; ret1/shim/ret2 quads (8-aligned) */
size_t lp_build_smoke(unsigned char *dst, uint64_t rx_base,
                      uint64_t shim_addr) {
    static const uint32_t code[] = {
        0xd2800020u, /* mov x0, #1 */
        0x100001a1u, /* adr x1, msg (+0x38) */
        0xd2800122u, /* mov x2, #9 */
        0xd2800808u, /* mov x8, #64 */
        0x580001d1u, /* ldr x17, ret1 (+0x48) */
        0x580001f0u, /* ldr x16, shim (+0x50) */
        0xd61f0200u, /* br x16 */
        0xd2800540u, /* mov x0, #42 */
        0xd2800bc8u, /* mov x8, #94 */
        0x580001b1u, /* ldr x17, ret2 (+0x58) */
        0x58000150u, /* ldr x16, shim (+0x50) */
        0xd61f0200u, /* br x16 */
        0x14000000u, /* b . */
        0xd503201fu, /* nop */
    };
    memcpy(dst, code, sizeof code);              /* 0x00..0x37 */
    memcpy(dst + 0x38, "smoke-ok\n", 9);         /* msg */
    uint32_t nop = 0xd503201fu;
    memcpy(dst + 0x44, &nop, 4);
    uint64_t ret1 = rx_base + 0x1c, ret2 = rx_base + 0x30;
    memcpy(dst + 0x48, &ret1, 8);
    memcpy(dst + 0x50, &shim_addr, 8);
    memcpy(dst + 0x58, &ret2, 8);
    return 0x60;
}

/* ---------- ELF loading ---------- */
typedef struct {
    uint32_t p_type, p_flags;
    uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} Elf64_Phdr;

static uint16_t rd16(const unsigned char *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const unsigned char *p) { uint64_t v; memcpy(&v, p, 8); return v; }

/* Fault state for diagnostics. */
static volatile sig_atomic_t g_emulated_faults;
static uintptr_t g_last_fault_addr;
static uint32_t g_last_fault_instr;
static uintptr_t g_last_fault_pc;

/* Non-static: entered via _lp_signal_entry (shim_asm.S), which swaps
 * x18 to the host value first — Fedora guest code allocates x18, host
 * C must not run with a guest x18. */
static volatile sig_atomic_t g_in_handler;
void lp_guest_signal_handler(int sig, siginfo_t *info, void *uctx) {
    if (sig == SIGALRM && (!g_watchdog_fired || !g_guest_active))
        return; /* stray/disarm race: never kill the app */
    if (!g_guest_active) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    if (g_in_handler && sig != SIGALRM) {
        /* Fault inside the handler itself (or a second trap while
         * emulating): do not recurse until the app dies (v0.2 second
         * ls run crashed to home screen). Report as a guest trap. */
        g_guest_signal = sig;
        g_in_handler = 0;
        siglongjmp(g_exit_jmp, 3);
    }
    g_in_handler = 1;
#if defined(__APPLE__) && defined(__aarch64__) && !defined(LP_HOST_TEST)
    /* Record breadcrumbs for every guest trap first, wherever it hit. */
    if (info) g_last_fault_addr = (uintptr_t)info->si_addr;
    {
        ucontext_t *uc0 = (ucontext_t *)uctx;
        if (uc0) {
            g_last_fault_pc = (uintptr_t)uc0->uc_mcontext->__ss.__pc; g_last_fault_pc_fwd = g_last_fault_pc;
            { uint64_t raw; __asm__ volatile("mrs %0, TPIDR_EL0" : "=r"(raw));
              g_last_fault_tpidr_raw = (uintptr_t)raw; }
            g_last_fault_lr = (uintptr_t)uc0->uc_mcontext->__ss.__lr;
            g_last_fault_sp = (uintptr_t)uc0->uc_mcontext->__ss.__sp;
            if (g_rx && g_last_fault_pc >= (uintptr_t)g_rx &&
                g_last_fault_pc + 4 <= (uintptr_t)g_rx + g_region_sz)
                memcpy(&g_last_fault_instr,
                       g_rw + (g_last_fault_pc - (uintptr_t)g_rx), 4);
        }
    }
    if (sig != SIGALRM && (sig == SIGSEGV || sig == SIGBUS) && info && g_rx) {
        uintptr_t addr = (uintptr_t)info->si_addr;
        if (addr >= (uintptr_t)g_rx && addr < (uintptr_t)g_rx + g_region_sz) {
            ucontext_t *uc = (ucontext_t *)uctx;
            lp_regs regs;
            memset(&regs, 0, sizeof regs);
            for (int i = 0; i < 29; i++) regs.x[i] = uc->uc_mcontext->__ss.__x[i];
            regs.x[29] = uc->uc_mcontext->__ss.__fp;
            regs.x[30] = uc->uc_mcontext->__ss.__lr;
            regs.sp = uc->uc_mcontext->__ss.__sp;
            regs.pc = uc->uc_mcontext->__ss.__pc;
            memcpy(regs.v, uc->uc_mcontext->__ns.__v, sizeof regs.v);
            uint32_t instr = 0;
            /* Read the faulting instruction through the writable alias. */
            if (regs.pc >= (uintptr_t)g_rx &&
                regs.pc + 4 <= (uintptr_t)g_rx + g_region_sz) {
                memcpy(&instr,
                       g_rw + (regs.pc - (uintptr_t)g_rx), 4);
            }
            int64_t delta = (int64_t)((uintptr_t)g_rw - (uintptr_t)g_rx);
            int done = 0;
            if (g_method == LP_M_MPROTECT) {
                /* Same mapping: temporarily make the page writable. */
                uintptr_t page = addr & ~(uintptr_t)16383;
                mprotect((void *)page, 16384, PROT_READ | PROT_WRITE);
                done = lp_emulate_fault(instr, &regs, (uintptr_t)g_rx,
                                        g_region_sz, 0);
                mprotect((void *)page, 16384, PROT_READ | PROT_EXEC);
            } else {
                done = lp_emulate_fault(instr, &regs, (uintptr_t)g_rx,
                                        g_region_sz, delta);
            }
            if (done) {
                for (int i = 0; i < 29; i++) uc->uc_mcontext->__ss.__x[i] = regs.x[i];
                uc->uc_mcontext->__ss.__fp = regs.x[29];
                uc->uc_mcontext->__ss.__lr = regs.x[30];
                uc->uc_mcontext->__ss.__sp = regs.sp;
                uc->uc_mcontext->__ss.__pc = regs.pc + 4;
                memcpy(uc->uc_mcontext->__ns.__v, regs.v, sizeof regs.v);
                g_emulated_faults++; g_emulated_faults_fwd_decl = g_emulated_faults;
                g_in_handler = 0;
                /* Fault-loop guard (v0.2.8): a guest store loop into
                 * the RX region faults per iteration; if SIGALRM is
                 * blocked this is the only thing that ends it. */
                if ((g_emulated_faults & 4095) == 0 && g_run_start_mono &&
                    lp_run_timed_out(lp_mono_now() - g_run_start_mono,
                                     g_syscall_count, g_emulated_faults)) {
                    g_watchdog_fired = 1;
                    siglongjmp(g_exit_jmp, 4);
                }
                return;
            }
            g_last_fault_addr = addr;
            g_last_fault_instr = instr;
            g_last_fault_pc = (uintptr_t)regs.pc; g_last_fault_pc_fwd = g_last_fault_pc;
        }
    }
#else
    (void)info; (void)uctx;
#endif
    g_guest_signal = sig;
    g_in_handler = 0;
    siglongjmp(g_exit_jmp, sig == SIGALRM ? 4 : 3);
}


#if defined(__aarch64__) && !defined(LP_HOST_TEST)
extern void lp_signal_entry(int sig, siginfo_t *info, void *uctx);
#endif
static void lp_install_guest_handlers(struct sigaction olds[5]) {
    /* Run the handler on a dedicated host altstack, never the guest
     * stack: guest sp may be near its limit or corrupted, and handler
     * frames on it would fault recursively. Installed once. */
    static unsigned char *altstack_mem;
    if (!altstack_mem) {
        altstack_mem = mmap(NULL, 256u << 10, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (altstack_mem != MAP_FAILED) {
            stack_t ss;
            memset(&ss, 0, sizeof ss);
            ss.ss_sp = altstack_mem;
            ss.ss_size = 256u << 10;
            sigaltstack(&ss, NULL);
        } else altstack_mem = NULL;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
    sa.sa_sigaction = lp_signal_entry;
#else
    sa.sa_sigaction = lp_guest_signal_handler;
#endif
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, &olds[0]);
    sigaction(SIGSEGV, &sa, &olds[1]);
    sigaction(SIGBUS, &sa, &olds[2]);
    /* Guest brk (glibc trap/abort paths) must report, not kill the app. */
    sigaction(SIGTRAP, &sa, &olds[3]);
    /* Watchdog SIGALRM. Deliberately never restored to the previous
     * disposition: a watchdog signal already in flight when a run
     * ends must land in our handler (which ignores it when not
     * fired/active), not in SIG_DFL, which would kill the app. */
    sigaction(SIGALRM, &sa, &olds[4]);
    /* v0.2.8: guest runs on a GCD worker thread, and libdispatch
     * workers may run with signals blocked. A blocked SIGALRM means
     * the watchdog pthread_kill pends forever and a hung guest is a
     * silent freeze (v0.2.7 step-3 signature). Unblock the signals
     * the guest path depends on, on this thread, explicitly. */
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, SIGALRM);
    sigaddset(&unblock, SIGSEGV);
    sigaddset(&unblock, SIGBUS);
    sigaddset(&unblock, SIGILL);
    sigaddset(&unblock, SIGTRAP);
    pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
}
static void lp_restore_handlers(struct sigaction olds[5]) {
    sigaction(SIGILL, &olds[0], NULL);
    sigaction(SIGSEGV, &olds[1], NULL);
    sigaction(SIGBUS, &olds[2], NULL);
    sigaction(SIGTRAP, &olds[3], NULL);
    /* SIGALRM handler stays installed (see install comment). */
}

typedef struct { pthread_t guest; int gen; } lp_watchdog_arg;
static void *lp_watchdog_thread(void *argp) {
    lp_watchdog_arg *arg = (lp_watchdog_arg *)argp;
    sigset_t set; sigemptyset(&set); sigaddset(&set, SIGALRM);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    for (int i = 0; i < LP_WATCHDOG_SECONDS * 20; i++) {
        if (g_watchdog_done || arg->gen != g_watchdog_gen) { free(arg); return NULL; }
        struct timespec ts = { 0, 50 * 1000 * 1000 };
        nanosleep(&ts, NULL);
    }
    if (!g_watchdog_done && arg->gen == g_watchdog_gen && g_guest_active) {
        g_watchdog_fired = 1;
        pthread_kill(arg->guest, SIGALRM);
        /* Escalate once: if the first SIGALRM was lost/blocked and
         * the guest is still active 2s later, send it again. The UI
         * status line shows watchdog_fired=1 either way. */
        for (int i = 0; i < 40; i++) {
            if (g_watchdog_done || arg->gen != g_watchdog_gen || !g_guest_active)
                break;
            struct timespec ts = { 0, 50 * 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
        if (!g_watchdog_done && arg->gen == g_watchdog_gen && g_guest_active)
            pthread_kill(arg->guest, SIGALRM);
    }
    free(arg);
    return NULL;
}
static void __attribute__((unused)) lp_watchdog_start(void) {
    g_watchdog_fired = 0;
    g_watchdog_done = 0;
    int gen = ++g_watchdog_gen;
    lp_watchdog_arg *arg = malloc(sizeof *arg);
    if (!arg) return;
    arg->guest = pthread_self();
    arg->gen = gen;
    pthread_t th;
    if (pthread_create(&th, NULL, lp_watchdog_thread, arg) == 0)
        pthread_detach(th);
    else free(arg);
}
static void __attribute__((unused)) lp_watchdog_stop(void) {
    g_watchdog_done = 1;
    g_watchdog_gen++; /* invalidate any in-flight watchdog thread */
}

/* Implemented in shim_asm.S (arm64). On other hosts (unit tests) the
 * guest is never entered; these are only referenced on arm64. */
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
extern void lp_shim_entry(void);
extern void lp_enter_guest(void *entry, void *stack_top);
#endif

#define PAGE_SZ 16384u
#define HEAP_SZ (16u << 20)
#define STACK_SZ (8u << 20)
#define TRAMP_SZ LP_TRAMP_SZ

/* ---------- executable region acquisition ---------- */
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
extern void *lp_jit26_prepare(void *address, size_t length);
extern void lp_jit26_detach(void);
#endif

#if defined(__APPLE__) && defined(__aarch64__) && !defined(LP_HOST_TEST)
static sigjmp_buf g_trap_jmp;
static volatile sig_atomic_t g_expecting_trap;
static volatile sig_atomic_t g_trap_fired;
static volatile sig_atomic_t g_trap_sig;
static void trap_guard_handler(int sig) {
    if (g_expecting_trap) {
        g_expecting_trap = 0;
        g_trap_fired = 1;
        g_trap_sig = sig;
        siglongjmp(g_trap_jmp, 1);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

#endif

/* Prove a candidate region actually executes before caching it:
 * write a bare `ret` at offset 0 through the writable side, then
 * call it under a signal guard. On TXM the pre-TXM mprotect path
 * maps fine but the RX flip silently grants no execute (v0.2.2
 * smoke SIGBUS) -- probing turns that silent poison into a plain
 * acquisition failure while re-requesting JIT can still fix it.
 * Returns 1 if the ret executed, 0 if it faulted (signal in
 * *sig_out). Caller sets up writability per method beforehand;
 * for LP_M_MPROTECT the region must already be flipped RX. */
static int lp_probe_executable(unsigned char *rx, unsigned char *rw,
                               enum lp_method method, int *sig_out) {
    *sig_out = 0;
#if defined(__APPLE__) && defined(__aarch64__) && !defined(LP_HOST_TEST)
    uint32_t ret_insn = 0xd65f03c0u; /* ret */
    /* MPROTECT caller writes the ret while RW, before flipping RX;
     * rewriting here would fault on the RX page. */
    if (method != LP_M_MPROTECT) {
        if (method == LP_M_MAP_JIT) lp_jit_write_protect(0);
        memcpy(rw, &ret_insn, 4);
        if (method == LP_M_MAP_JIT) lp_jit_write_protect(1);
    }
    sys_icache_invalidate(rx, 4);
    static const int sigs[4] = { SIGBUS, SIGSEGV, SIGILL, SIGTRAP };
    struct sigaction sa, olds[4];
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = trap_guard_handler;
    sigemptyset(&sa.sa_mask);
    for (int i = 0; i < 4; i++) sigaction(sigs[i], &sa, &olds[i]);
    g_trap_fired = 0; g_trap_sig = 0;
    g_expecting_trap = 1;
    if (sigsetjmp(g_trap_jmp, 1) == 0)
        ((void (*)(void))(void *)rx)();
    g_expecting_trap = 0;
    for (int i = 0; i < 4; i++) sigaction(sigs[i], &olds[i], NULL);
    if (g_trap_fired) { *sig_out = (int)g_trap_sig; return 0; }
    return 1;
#else
    (void)rx; (void)rw; (void)method;
    return 1;
#endif
}

/* Obtain (or reuse) an executable region of at least `need` bytes.
 * Sets g_rx (execute/read address), g_rw (writable alias), g_method.
 * Returns 0 on success; on failure returns -1 and fills err.
 * v0.2.3: every attempt is logged (diagnostics), the TXM prepare is
 * retried (script injection can race the first run tap), and no
 * region is cached until a probe `ret` proves it executes. The
 * pre-TXM mprotect fallback is only kept if that probe passes; on
 * TXM it faults, and the error names the TXM failure instead of
 * caching a dead region for the whole launch (v0.2.2). */
static int lp_acquire_region_locked(size_t need, char *err, size_t errlen) {
    if (g_rx && g_region_sz >= need) return 0; /* cached, probe-verified */
    g_acquire_count++;
    g_acquire_log[0] = 0;
    g_acquire_t0 = lp_mono_now();
    lp_acquire_logf("acquisition start: need %zu bytes", need);
    if (g_rx)
        lp_acquire_logf("cached region %zu bytes too small for %zu; "
                        "preparing a fresh bigger one (needs debugger "
                        "attached again)", g_region_sz, need);
    /* Cached region too small (e.g. Gate 1 ran first, Gate 2 needs
     * 14MB): fall through and prepare a fresh, bigger region. The old
     * region is leaked (never unmapped; TXM regions cannot be safely
     * recycled) and globals are only replaced on success. */
    size_t size = (need + 16383) & ~(size_t)16383;
    char txm_fail[256] = "not attempted";
    int mapjit_errno = 0;

    /* 1. MAP_JIT (macOS / dynamic-codesigning). EPERM on TXM iOS. */
#ifdef __APPLE__
    {
        errno = 0;
        void *p = mmap(NULL, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, -1, 0);
        if (p != MAP_FAILED) {
            int psig = 0;
            if (lp_probe_executable(p, p, LP_M_MAP_JIT, &psig)) {
                lp_acquire_logf("MAP_JIT: ok, probe executed");
                g_rx = g_rw = (unsigned char *)p;
                g_region_sz = size;
                g_method = LP_M_MAP_JIT;
                return 0;
            }
            lp_acquire_logf("MAP_JIT: mapped but probe faulted "
                            "(signal %d); discarding", psig);
            munmap(p, size);
        } else {
            mapjit_errno = errno;
            lp_acquire_logf("MAP_JIT: refused (%s)", strerror(mapjit_errno));
        }
    }
#endif

    uint32_t cs = lp_cs_status();
    int traced = lp_debugger_traced();
    if (traced == 0) {
        /* v0.2.6: gate on live attachment (P_TRACED), not sticky
         * CS_DEBUGGED. No debugger now => plain error, NO brk issued.
         * A brk with no script servicing it stops the whole process
         * (heartbeat, watchdog, UI) with no in-process recovery --
         * that is the v0.2.4/v0.2.5 freeze signature. */
        lp_acquire_logf("no debugger attached now (P_TRACED clear, "
                        "csops=0x%08x, CS_DEBUGGED %s); TXM brk NOT issued",
                        cs, (cs & LP_CS_DEBUGGED) ? "set (sticky)" : "clear");
        snprintf(err, errlen,
                 "No debugger is attached right now (P_TRACED clear, "
                 "csops=0x%08x), so the StikDebug region request was not "
                 "sent. Tap \"Request JIT from StikDebug\", approve the "
                 "request, wait until diagnostics say \"debugger attached "
                 "now (P_TRACED): YES\", then run again. (MAP_JIT: %s.)",
                 cs, strerror(mapjit_errno));
        return -1;
    }
    lp_acquire_logf("debugger attached now (P_TRACED %s, csops=0x%08x); "
                    "preparing %zu bytes (%zu pages for the script to touch)",
                    traced > 0 ? "yes" : "unknown", cs, size, size / 16384);

    /* 2. StikDebug TXM protocol: ask the attached debugger's universal
     * script to prepare an RX region (brk #0xf00d, x16=1, NULL address
     * selects fresh allocation), then alias it writable with vm_remap.
     * v0.2.5: ONE attempt per run tap, after a settle delay. The
     * v0.2.4 freeze (instant, UI never updated, watchdog dead) fits
     * the debugger stopping the whole process at brk #0xf00d before
     * universal.js entered its dispatch loop: CS_DEBUGGED appears at
     * attach, but the script loop starts later, and a stopped
     * process cannot run retry logic, the watchdog, or the UI.
     * Retrying inside the process cannot fix that; a settle delay
     * before the single brk, plus a plain error the user can act on
     * (re-request JIT, tap run again), can. */
#if defined(__APPLE__) && defined(__aarch64__) && !defined(LP_HOST_TEST)
    {
        struct sigaction sa, old_trap;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = trap_guard_handler;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTRAP, &sa, &old_trap);
        void *rx = NULL;
        {
            /* Settle: give universal.js time to reach its dispatch
             * loop after attach (see above). Logged, so a freeze
             * screenshot shows whether we got past this line. */
            lp_acquire_logf("settling 750ms for universal.js dispatch "
                            "loop, then single TXM prepare brk");
            struct timespec ts = { 0, 750 * 1000 * 1000 };
            nanosleep(&ts, NULL);
            lp_acquire_logf("issuing TXM prepare brk #0xf00d (x16=1, "
                            "x0=NULL, x1=%zu) -- if the app freezes "
                            "here, universal.js is not servicing: "
                            "force-quit, re-request JIT", size);
            int attempt = 1;
            g_trap_fired = 0; g_trap_sig = 0;
            g_expecting_trap = 1;
            if (sigsetjmp(g_trap_jmp, 1) == 0)
                rx = lp_jit26_prepare(NULL, size);
            g_expecting_trap = 0;
            if (rx) {
                lp_acquire_logf("TXM prepare attempt %d: region %p",
                                attempt, rx);
            } else if (g_trap_fired) {
                snprintf(txm_fail, sizeof txm_fail,
                         "brk #0xf00d unserviced (signal %d) — universal.js "
                         "script not attached or wrong script selected",
                         (int)g_trap_sig);
                lp_acquire_logf("TXM prepare attempt %d: %s",
                                attempt, txm_fail);
            } else {
                snprintf(txm_fail, sizeof txm_fail,
                         "script returned NULL region — one-shot allocation "
                         "may already be consumed this attach");
                lp_acquire_logf("TXM prepare attempt %d: %s",
                                attempt, txm_fail);
            }
        }
        if (rx) {
            vm_address_t rw = 0;
            vm_prot_t cur = 0, max = 0;
            kern_return_t kr = vm_remap(mach_task_self(), &rw, size, 0,
                                        VM_FLAGS_ANYWHERE, mach_task_self(),
                                        (vm_address_t)(uintptr_t)rx, FALSE,
                                        &cur, &max, VM_INHERIT_NONE);
            if (kr == KERN_SUCCESS) {
                kr = vm_protect(mach_task_self(), rw, size, FALSE,
                                VM_PROT_READ | VM_PROT_WRITE);
            }
            if (kr != KERN_SUCCESS) {
                lp_acquire_logf("TXM alias vm_remap/vm_protect failed "
                                "(kr=%d)", (int)kr);
                snprintf(err, errlen,
                         "StikDebug prepared an RX region at %p but vm_remap/"
                         "vm_protect for the writable alias failed (kr=%d). "
                         "Force-quit LinuxPad, relaunch, and request JIT "
                         "again.", rx, (int)kr);
                sigaction(SIGTRAP, &old_trap, NULL);
                return -1;
            }
            int psig = 0;
            if (!lp_probe_executable(rx, (void *)(uintptr_t)rw,
                                     LP_M_TXM_ALIAS, &psig)) {
                lp_acquire_logf("TXM region probe faulted (signal %d); "
                                "not caching", psig);
                snprintf(err, errlen,
                         "StikDebug prepared a region at %p but executing "
                         "from it faulted (signal %d). Force-quit LinuxPad, "
                         "relaunch, request JIT with universal.js, and run "
                         "again.", rx, psig);
                sigaction(SIGTRAP, &old_trap, NULL);
                return -1;
            }
            lp_acquire_logf("TXM probe executed; region cached");
            g_rx = (unsigned char *)rx;
            g_rw = (unsigned char *)(uintptr_t)rw;
            g_region_sz = size;
            g_method = LP_M_TXM_ALIAS;
            /* Detach: region stays executable, guest runs debugger-free. */
            g_trap_fired = 0;
            g_expecting_trap = 1;
            if (sigsetjmp(g_trap_jmp, 1) == 0) lp_jit26_detach();
            g_expecting_trap = 0;
            sigaction(SIGTRAP, &old_trap, NULL);
            return 0;
        }
        sigaction(SIGTRAP, &old_trap, NULL);
        /* TXM failed: fall through to the pre-TXM path ONLY as a
         * probe-verified fallback (genuine pre-TXM devices). */
    }
#endif

    /* 3. Pre-TXM debugged: mmap RW, write probe, mprotect RX, prove
     * execute. On TXM the flip silently grants no execute and the
     * probe faults — then this is a plain error naming the TXM
     * failure, never a cached dead region. */
    {
        void *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            uint32_t ret_insn = 0xd65f03c0u;
            memcpy(p, &ret_insn, 4);
            int mp = mprotect(p, size, PROT_READ | PROT_EXEC);
            int psig = 0;
            int ok = (mp == 0) &&
                     lp_probe_executable(p, p, LP_M_MPROTECT, &psig);
            if (ok) {
                lp_acquire_logf("pre-TXM mprotect fallback: probe "
                                "executed (genuine pre-TXM device)");
                g_rx = g_rw = (unsigned char *)p;
                g_region_sz = size;
                g_method = LP_M_MPROTECT;
                return 0;
            }
            lp_acquire_logf("pre-TXM mprotect fallback: %s; discarding "
                            "(TXM device needs the StikDebug path)",
                            mp != 0 ? "mprotect failed" :
                            "probe faulted, no execute granted");
            munmap(p, size);
            snprintf(err, errlen,
                     "StikDebug TXM protocol failed: %s. The pre-TXM "
                     "mprotect fallback does not grant execute on this "
                     "device, so no region was cached. Tap \"Request JIT "
                     "from StikDebug\", make sure universal.js is the "
                     "selected script, approve, check diagnostics say "
                     "\"StikDebug TXM prepared region\", then run again. "
                     "If it still fails, force-quit LinuxPad, relaunch, "
                     "and request JIT fresh (allocation is one-shot per "
                     "attach).", txm_fail);
            return -1;
        }
        lp_acquire_logf("pre-TXM mprotect fallback: mmap failed (%s)",
                        strerror(errno));
    }
    snprintf(err, errlen,
             "could not obtain executable memory by any method "
             "(csops=0x%08x). TXM protocol: %s. If StikDebug launched "
             "the app, make sure the universal.js script is selected "
             "for LinuxPad.", cs, txm_fail);
    return -1;
}

static int lp_acquire_region(size_t need, char *err, size_t errlen);
int lp_prepare_region(char *err, size_t errlen) {
    return lp_acquire_region(LP_REGION_NEED, err, errlen);
}
int lp_region_ready(void) {
    return g_rx && g_region_sz >= LP_REGION_NEED;
}
/* Serialize acquisition: v0.2.6 auto-prepare ran on a background queue
 * while Run buttons stayed enabled, so a tap during prepare ran a
 * SECOND concurrent lp_acquire_region -- two threads issuing TXM brk
 * and racing g_rx/g_method/detach. That is a freeze/crash path. */
static int lp_acquire_region(size_t need, char *err, size_t errlen) {
    pthread_mutex_lock(&g_acquire_mutex);
    int rc = lp_acquire_region_locked(need, err, errlen);
    pthread_mutex_unlock(&g_acquire_mutex);
    return rc;
}
/* Commands NEVER acquire (never brk) at tap time. Region is prepared
 * once, immediately on debugger attach (lp_prepare_region); after
 * detach universal.js is gone and a tap-time brk stops the process.
 * Not ready => plain error, no brk issued. */
static int lp_require_region(size_t need, char *err, size_t errlen) {
    if (g_rx && g_region_sz >= need) return 0;
    snprintf(err, errlen,
             "Executable region is not ready (region ready: no, "
             "acquisition count: %d), so no StikDebug request was sent "
             "from this tap. Tap \"Request JIT from StikDebug\", approve "
             "with universal.js, wait for \"Executable region ready\", "
             "then run again.", g_acquire_count);
    return -1;
}

/* ---------- arena / trampoline allocation + patching (Gate 2) ---------- */
static int lp_in_region(uintptr_t addr, size_t len) {
    return g_rx && addr >= (uintptr_t)g_rx &&
           addr + len >= addr &&
           addr + len <= (uintptr_t)g_rx + g_region_sz;
}
static unsigned char *lp_rx_to_rw(uintptr_t rx_addr) {
    return g_rw + (rx_addr - (uintptr_t)g_rx);
}
/* Host writes into the region: MAP_JIT needs the write-protect toggle,
 * the mprotect method needs the whole region flipped RW (it is RX
 * while the guest runs; library loading happens inside the shim, so
 * flip, write, flip back). TXM alias is always writable. */
static void lp_region_write_begin(void) {
#ifdef __APPLE__
    if (g_method == LP_M_MAP_JIT) lp_jit_write_protect(0);
    if (g_method == LP_M_MPROTECT)
        mprotect(g_rx, g_region_sz, PROT_READ | PROT_WRITE);
#endif
}
static void lp_region_write_end(uintptr_t rx_addr, size_t len) {
#ifdef __APPLE__
    if (g_method == LP_M_MAP_JIT) lp_jit_write_protect(1);
    if (g_method == LP_M_MPROTECT)
        mprotect(g_rx, g_region_sz, PROT_READ | PROT_EXEC);
    if (rx_addr && len) sys_icache_invalidate((void *)rx_addr, len);
#else
    (void)rx_addr; (void)len;
#endif
}

static uintptr_t lp_arena_alloc(size_t len, size_t align) {
    size_t off = (g_arena_off + align - 1) & ~(align - 1);
    if (off + len > LP_ARENA_SZ || off + len < off) return 0;
    g_arena_off = off + len;
    return (uintptr_t)g_rx + off;
}
static unsigned char *lp_tramp_alloc(size_t len, uint64_t *rx_out) {
    size_t off = (g_tramp_off + 7) & ~(size_t)7;
    if (off + len > LP_TRAMP_AREA) return NULL;
    g_tramp_off = off + len;
    *rx_out = (uint64_t)(uintptr_t)(g_rx + LP_ARENA_SZ + off);
    return g_rw + LP_ARENA_SZ + off;
}

static void lp_host_map_track(uintptr_t addr, size_t len) {
    if (g_host_maps_n < LP_MAX_HOST_MAPS) {
        g_host_maps[g_host_maps_n].addr = addr;
        g_host_maps[g_host_maps_n].len = len;
        g_host_maps_n++;
    }
}
static int lp_host_map_known(uintptr_t addr) {
    for (int i = 0; i < g_host_maps_n; i++)
        if (addr >= g_host_maps[i].addr &&
            addr < g_host_maps[i].addr + g_host_maps[i].len)
            return 1;
    return 0;
}

/* Patch every svc #0 and TPIDR_EL0 site in [rx_addr, rx_addr+len)
 * (host writes via rw_ptr) to a fresh trampoline. Caller must have
 * called lp_region_write_begin. Returns 0 on success, -1 if the
 * trampoline area is exhausted or a branch is out of range. */
static int lp_patch_range(uintptr_t rx_addr, unsigned char *rw_ptr,
                          size_t len) {
    uint32_t *text = (uint32_t *)rw_ptr;
    for (size_t j = 0; j + 4 <= len; j += 4) {
        uint32_t instr = text[j / 4];
        uint64_t site = (uint64_t)rx_addr + j;
        uint32_t sysreg_repl;
        int cache_op = lp_cache_op(instr);
        if (lp_patch_sysreg(instr, &sysreg_repl)) {
            text[j / 4] = sysreg_repl;
            g_patched_sysreg++;
        } else if (lp_is_ctr(instr)) {
            uint64_t stub_rx;
            unsigned char *stub = lp_tramp_alloc(LP_CONST_TRAMP_SZ, &stub_rx);
            if (!stub) return -1;
            if (!lp_build_const_trampoline(stub, stub_rx, site + 4,
                                           LP_CTR_EL0_VALUE, instr))
                return -1;
            uint32_t b = lp_encode_b(site, stub_rx);
            if (!b) return -1;
            text[j / 4] = b;
            g_patched_sysreg++;
        } else if (cache_op == 1) {
            text[j / 4] = 0xd503201fu; /* nop: maintenance, see loader.h */
            g_patched_cache++;
        } else if (cache_op == 2) {
            uint64_t stub_rx;
            unsigned char *stub = lp_tramp_alloc(LP_ZVA_TRAMP_SZ, &stub_rx);
            if (!stub) return -1;
            if (!lp_build_zva_trampoline(stub, stub_rx, site + 4, instr))
                return -1;
            uint32_t b = lp_encode_b(site, stub_rx);
            if (!b) return -1;
            text[j / 4] = b;
            g_patched_cache++;
        } else if (lp_is_tpidr(instr)) {
            uint64_t stub_rx;
            unsigned char *stub = lp_tramp_alloc(LP_TPIDR_TRAMP_SZ, &stub_rx);
            if (!stub) return -1;
            if (!lp_build_tpidr_trampoline(
                    stub, stub_rx, site + 4,
                    (uint64_t)(uintptr_t)&g_guest_tpidr, instr))
                return -1;
            uint32_t b = lp_encode_b(site, stub_rx);
            if (!b) return -1;
            text[j / 4] = b;
            g_patched_tpidr++;
        } else if (lp_is_brk(instr)) {
            uint64_t stub_rx;
            unsigned char *stub = lp_tramp_alloc(LP_TRAP_TRAMP_SZ, &stub_rx);
            if (!stub) return -1;
            uint64_t entry_addr = 0;
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
            entry_addr = (uint64_t)(uintptr_t)&lp_shim_entry;
#endif
            lp_build_trap_trampoline(stub, site, entry_addr);
            uint32_t b = lp_encode_b(site, stub_rx);
            if (!b) return -1;
            text[j / 4] = b;
            g_patched_brk++;
        } else if (instr == LP_SVC_ENCODING) {
            uint64_t stub_rx;
            unsigned char *stub = lp_tramp_alloc(LP_TRAMP_SZ, &stub_rx);
            if (!stub) return -1;
            uint64_t entry_addr = 0;
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
            entry_addr = (uint64_t)(uintptr_t)&lp_shim_entry;
#endif
            lp_build_trampoline(stub, site + 4, entry_addr);
            uint32_t b = lp_encode_b(site, stub_rx);
            if (!b) return -1;
            text[j / 4] = b;
            g_patched_svc++;
        }
    }
    return 0;
}

/* Reset all per-run guest state. */
static void lp_reset_run_state(void) {
    free(g_out.buf); free(g_log.buf);
    g_out = (sbuf){0}; g_log = (sbuf){0};
    g_exit_code = 0; g_guest_signal = 0;
    g_crumb_region = g_crumb_bias = g_crumb_lo = g_crumb_entry = 0;
    g_last_syscall_nr = -1; g_syscall_count = 0;
    g_repeat_nr = -1; g_repeat_count = 0; g_repeat_max = 0;
    g_last_a0 = g_last_a1 = g_last_a2 = 0;
    g_watchdog_fired = 0; g_watchdog_done = 1;
    g_phase = 0; g_run_start_mono = lp_mono_now();
    g_emulated_faults_fwd_decl = 0; g_last_fault_pc_fwd = 0;
    g_last_fault_pc = g_last_fault_lr = g_last_fault_sp = 0;
    g_last_fault_addr = 0; g_last_fault_instr = 0;
    g_emulated_faults = 0;
    snprintf(g_smoke_result, sizeof g_smoke_result, "smoke: not run");
    g_guest_tpidr = 0; g_tpidr_sites = 0; g_last_fault_tpidr_raw = 0;
    g_arena_off = 0; g_tramp_off = 0;
    g_patched_svc = 0; g_patched_tpidr = 0; g_patched_sysreg = 0;
    g_patched_cache = 0; g_patched_brk = 0;
    /* Unmap host anonymous mappings handed to the previous run so a
     * second command cannot observe stale guest memory or leak maps
     * until the tracking table fills. */
    for (int i = 0; i < g_host_maps_n; i++)
        munmap((void *)g_host_maps[i].addr, g_host_maps[i].len);
    g_host_maps_n = 0;
    g_guest_active = 0;
    lp_fds_reset();
    snprintf(g_cwd, sizeof g_cwd, "/");
    g_guest_exe[0] = 0;
}

/* Hand-written asm smoke guest at region offset smoke_off: proves
 * entry jump + RX execution + shim entry/return before real guest
 * startup confuses the diagnosis. Sets g_smoke_result; returns 1 on
 * PASS. Restores output/log/counters it polluted. */
static int lp_run_smoke(size_t smoke_off) {
    g_phase = 1; if (!g_run_start_mono) g_run_start_mono = lp_mono_now();
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
    unsigned char *smoke_rw = g_rw + smoke_off;
    uint64_t smoke_rx = (uint64_t)(uintptr_t)(g_rx + smoke_off);
    lp_region_write_begin();
    memset(smoke_rw, 0, PAGE_SZ);
    lp_build_smoke(smoke_rw, smoke_rx,
                   (uint64_t)(uintptr_t)&lp_shim_entry);
    lp_region_write_end((uintptr_t)smoke_rx, PAGE_SZ);
    unsigned char *sstack = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct sigaction olds[5];
    lp_install_guest_handlers(olds);
    g_emulated_faults = 0;
    g_last_fault_pc = g_last_fault_lr = g_last_fault_sp = 0;
    g_last_fault_addr = 0; g_last_fault_instr = 0;
    int sjump = sigsetjmp(g_exit_jmp, 1);
    if (sjump == 0) {
        g_guest_active = 1;
        lp_watchdog_start();
        lp_enter_guest((void *)(uintptr_t)smoke_rx, sstack + 65536);
        g_guest_active = 0;
        snprintf(g_smoke_result, sizeof g_smoke_result,
                 "smoke: FAIL returned without exit (entry=0x%lx)",
                 (unsigned long)smoke_rx);
    } else if (sjump == 2 && g_exit_code == 42 &&
               g_out.buf && strstr(g_out.buf, "smoke-ok")) {
        snprintf(g_smoke_result, sizeof g_smoke_result,
                 "smoke: PASS (write+exit via shim, entry=0x%lx)",
                 (unsigned long)smoke_rx);
    } else if (sjump == 2) {
        snprintf(g_smoke_result, sizeof g_smoke_result,
                 "smoke: FAIL exit=%d output=\"%s\"",
                 g_exit_code, g_out.buf ? g_out.buf : "");
    } else if (sjump == 4) {
        snprintf(g_smoke_result, sizeof g_smoke_result,
                 "smoke: FAIL timed out after %ds pc=0x%lx lr=0x%lx",
                 LP_WATCHDOG_SECONDS,
                 (unsigned long)g_last_fault_pc,
                 (unsigned long)g_last_fault_lr);
    } else {
        snprintf(g_smoke_result, sizeof g_smoke_result,
                 "smoke: FAIL signal %d pc=0x%lx lr=0x%lx sp=0x%lx "
                 "fault=0x%lx instr=0x%08x",
                 (int)g_guest_signal,
                 (unsigned long)g_last_fault_pc,
                 (unsigned long)g_last_fault_lr,
                 (unsigned long)g_last_fault_sp,
                 (unsigned long)g_last_fault_addr, g_last_fault_instr);
    }
    g_guest_active = 0;
    lp_watchdog_stop();
    lp_restore_handlers(olds);
    if (sstack != MAP_FAILED) munmap(sstack, 65536);
    free(g_out.buf); free(g_log.buf);
    g_out = (sbuf){0}; g_log = (sbuf){0};
    g_exit_code = 0; g_guest_signal = 0;
    g_last_syscall_nr = -1; g_syscall_count = 0; g_guest_tpidr = 0;
    g_repeat_nr = -1; g_repeat_count = 0; g_repeat_max = 0;
    g_emulated_faults = 0;
    lp_fds_reset();
    return strncmp(g_smoke_result, "smoke: PASS", 11) == 0;
#else
    (void)smoke_off;
    snprintf(g_smoke_result, sizeof g_smoke_result,
             "smoke: not run (host build)");
    return 0;
#endif
}

/* Shared heap (brk) setup: 64MB plain RW, reset per run. */
static int lp_heap_reset(char *err, size_t errlen) {
    static unsigned char *heap;
    if (!heap) heap = mmap(NULL, 64u << 20, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (heap == MAP_FAILED) {
        snprintf(err, errlen, "heap mmap failed: %s", strerror(errno));
        return -1;
    }
    /* Zero the whole heap every run: glibc malloc reads chunk headers
     * from brk memory, and a second command in the same launch must
     * not inherit the previous run's heap metadata (v0.2 second-run
     * crash suspect). */
    memset(heap, 0, 64u << 20);
    g_heap_base = (uintptr_t)heap;
    g_heap_end = g_heap_base + (64u << 20);
    g_brk = g_heap_base;
    return 0;
}

lp_result lp_run_guest(const char *elf_path) {
    lp_result r;
    memset(&r, 0, sizeof r);
    lp_reset_run_state();

    FILE *f = fopen(elf_path, "rb");
    if (!f) { snprintf(r.error, sizeof r.error, "cannot open guest ELF: %s", strerror(errno)); goto done; }
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *elf = malloc((size_t)fsz);
    if (fread(elf, 1, (size_t)fsz, f) != (size_t)fsz) {
        fclose(f); free(elf);
        snprintf(r.error, sizeof r.error, "short read on guest ELF");
        goto done;
    }
    fclose(f);

    if (fsz < 64 || memcmp(elf, "\x7f""ELF", 4) != 0 || elf[4] != 2 || elf[5] != 1) {
        free(elf);
        snprintf(r.error, sizeof r.error, "guest is not a 64-bit little-endian ELF");
        goto done;
    }
    uint16_t e_type = rd16(elf + 16), e_machine = rd16(elf + 18);
    uint64_t e_entry = rd64(elf + 24), e_phoff = rd64(elf + 32);
    uint16_t e_phentsize = rd16(elf + 54), e_phnum = rd16(elf + 56);
    if (e_type == 2 /* ET_EXEC */) {
        /* v0.1.1 root cause: a non-PIE guest's GOT/.data.rel.ro hold
         * absolute VAs (e.g. main at 0x2112b4). The loader maps the
         * image at an arbitrary RX base (bias), adrp/adr still work
         * (pc-relative), but the first GOT-loaded function pointer
         * jumps to the unrelocated VA and segfaults outside the
         * region. Guests must be PIE (ET_DYN) so they self-relocate
         * (musl static-pie rcrt1) or be relocated by the loader. */
        free(elf);
        snprintf(r.error, sizeof r.error,
                 "guest is ET_EXEC (non-PIE): its absolute pointers cannot "
                 "run at a loader-chosen base. Rebuild guest as static-pie.");
        goto done;
    }
    if (e_machine != 183 /* EM_AARCH64 */ || e_type != 3) {
        free(elf);
        snprintf(r.error, sizeof r.error, "guest is not an aarch64 executable (type=%u machine=%u)", e_type, e_machine);
        goto done;
    }

    /* Span of PT_LOAD segments. */
    uint64_t lo = UINT64_MAX, hi = 0;
    for (int i = 0; i < e_phnum; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1) continue;
        uint64_t va = rd64(ph + 16), memsz = rd64(ph + 40);
        if (va < lo) lo = va;
        if (va + memsz > hi) hi = va + memsz;
    }
    if (lo == UINT64_MAX) { free(elf); snprintf(r.error, sizeof r.error, "guest has no PT_LOAD segments"); goto done; }
    lo &= ~(uint64_t)(PAGE_SZ - 1);
    hi = (hi + PAGE_SZ - 1) & ~(uint64_t)(PAGE_SZ - 1);
    size_t image_sz = (size_t)(hi - lo);

    /* Count svc sites first so the trampoline area can be sized. */
    int svc_total = 0;
    for (int i = 0; i < e_phnum; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1 || !(rd32(ph + 4) & 1)) continue;
        svc_total += lp_scan_svc((const uint32_t *)(elf + rd64(ph + 8)),
                                 (size_t)rd64(ph + 32), rd64(ph + 16), NULL, 0);
    }
    r.svc_sites = svc_total;
    int tpidr_total = 0;
    for (int i = 0; i < e_phnum; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1 || !(rd32(ph + 4) & 1)) continue;
        const uint32_t *text = (const uint32_t *)(elf + rd64(ph + 8));
        uint64_t filesz = rd64(ph + 32);
        for (uint64_t j = 0; j + 4 <= filesz; j += 4)
            if (lp_is_tpidr(text[j / 4])) tpidr_total++;
    }
    g_tpidr_sites = tpidr_total;
    /* Extra trampolines after the tpidr area: dc zva emulation and
     * CTR_EL0 constants (64-byte slots for both). */
    int extra_total = 0;
    for (int i = 0; i < e_phnum; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1 || !(rd32(ph + 4) & 1)) continue;
        const uint32_t *text = (const uint32_t *)(elf + rd64(ph + 8));
        uint64_t filesz = rd64(ph + 32);
        for (uint64_t j = 0; j + 4 <= filesz; j += 4)
            if (lp_cache_op(text[j / 4]) == 2 || lp_is_ctr(text[j / 4]))
                extra_total++;
    }
    size_t tramp_sz = ((size_t)svc_total * TRAMP_SZ +
                       (size_t)tpidr_total * LP_TPIDR_TRAMP_SZ +
                       (size_t)extra_total * LP_ZVA_TRAMP_SZ +
                       PAGE_SZ - 1) & ~(size_t)(PAGE_SZ - 1);
    size_t region_sz = image_sz + tramp_sz + PAGE_SZ; /* + smoke page */

    if (lp_require_region(region_sz, r.error, sizeof r.error) != 0) {
        free(elf);
        goto done;
    }
    snprintf(r.method, sizeof r.method, "%s", lp_method_name(g_method));
    /* Guest executes/reads at RX addresses (bias); host writes the image
     * through the writable alias (rw_bias). Same pages on TXM path. */
    uintptr_t bias = (uintptr_t)g_rx - (uintptr_t)lo;
    uintptr_t rw_bias = (uintptr_t)g_rw - (uintptr_t)lo;
    g_crumb_region = (uintptr_t)g_rx;
    g_crumb_bias = bias;
    g_crumb_lo = (uintptr_t)lo;
    g_crumb_entry = (uintptr_t)(e_entry + bias);

    /* Smoke guest first, in the extra page after the trampolines:
     * proves entry jump + RX execution + shim entry/return before musl
     * startup gets a chance to confuse the diagnosis. */
    if (!lp_run_smoke(image_sz + tramp_sz)) {
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
        snprintf(r.error, sizeof r.error,
                 "smoke guest failed via %s, musl guest not attempted: %s. "
                 "If the method is not \"StikDebug TXM prepared region\", "
                 "re-request JIT with universal.js and run again.",
                 lp_method_name(g_method), g_smoke_result);
        free(elf);
        goto done;
#endif
    }
#ifdef __APPLE__
    if (g_method == LP_M_MAP_JIT) lp_jit_write_protect(0); /* writable */
    if (g_method == LP_M_MPROTECT)
        mprotect(g_rx, g_region_sz, PROT_READ | PROT_WRITE);
#endif
    memset(g_rw, 0, image_sz + tramp_sz); /* keep smoke page intact */

    for (int i = 0; i < e_phnum; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1) continue;
        uint64_t off = rd64(ph + 8), va = rd64(ph + 16);
        uint64_t filesz = rd64(ph + 32), memsz = rd64(ph + 40);
        unsigned char *dst = (unsigned char *)(uintptr_t)(va + rw_bias);
        memcpy(dst, elf + off, (size_t)filesz);
        if (memsz > filesz) memset(dst + filesz, 0, (size_t)(memsz - filesz));
    }

    /* Heap is plain RW memory, separate from the executable region. */
    if (lp_heap_reset(r.error, sizeof r.error) != 0) {
        free(elf);
        goto done;
    }

    /* Patch svc sites -> per-site trampolines.
     * Trampoline: ldr x17, ret_addr; ldr x16, shim_entry; br x16;
     *             .quad ret_addr; .quad shim_entry   (48 bytes w/ pad)
     * Absolute literals solve the +-128MB branch range to host code. */
    unsigned char *tramp = g_rw + image_sz;
    int tramp_idx = 0, tpidr_idx = 0, extra_idx = 0;
    bool patch_ok = true;
    for (int i = 0; i < e_phnum && patch_ok; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1 || !(rd32(ph + 4) & 1)) continue;
        uint64_t va = rd64(ph + 16), filesz = rd64(ph + 32);
        uint32_t *text = (uint32_t *)(uintptr_t)(va + rw_bias);
        for (uint64_t j = 0; j + 4 <= filesz; j += 4) {
            uint32_t sysreg_repl;
            int cache_op = lp_cache_op(text[j / 4]);
            if (lp_patch_sysreg(text[j / 4], &sysreg_repl)) {
                text[j / 4] = sysreg_repl;
                g_patched_sysreg++;
                continue;
            }
            if (cache_op == 1) {
                text[j / 4] = 0xd503201fu; /* nop maintenance */
                g_patched_cache++;
                continue;
            }
            if (cache_op == 2 || lp_is_ctr(text[j / 4])) {
                uint64_t site = va + bias + j;
                size_t slot = (size_t)svc_total * TRAMP_SZ +
                    (size_t)tpidr_total * LP_TPIDR_TRAMP_SZ +
                    (size_t)extra_idx * LP_ZVA_TRAMP_SZ;
                unsigned char *stub = tramp + slot;
                uint64_t stub_rx = (uint64_t)(uintptr_t)(g_rx + image_sz) +
                    (uint64_t)slot;
                int built = cache_op == 2
                    ? lp_build_zva_trampoline(stub, stub_rx, site + 4,
                                              text[j / 4])
                    : lp_build_const_trampoline(stub, stub_rx, site + 4,
                                                LP_CTR_EL0_VALUE,
                                                text[j / 4]);
                if (!built) { patch_ok = false; break; }
                uint32_t b = lp_encode_b(site, stub_rx);
                if (!b) { patch_ok = false; break; }
                text[j / 4] = b;
                if (cache_op == 2) g_patched_cache++;
                else g_patched_sysreg++;
                extra_idx++;
                continue;
            }
            if (lp_is_tpidr(text[j / 4])) {
                uint64_t site = va + bias + j;
                unsigned char *stub = tramp + (size_t)svc_total * TRAMP_SZ +
                    (size_t)tpidr_idx * LP_TPIDR_TRAMP_SZ;
                uint64_t stub_rx = (uint64_t)(uintptr_t)(g_rx + image_sz) +
                    (uint64_t)svc_total * TRAMP_SZ +
                    (uint64_t)tpidr_idx * LP_TPIDR_TRAMP_SZ;
                if (!lp_build_tpidr_trampoline(
                        stub, stub_rx, site + 4,
                        (uint64_t)(uintptr_t)&g_guest_tpidr, text[j / 4])) {
                    patch_ok = false; break;
                }
                uint32_t b = lp_encode_b(site, stub_rx);
                if (!b) { patch_ok = false; break; }
                text[j / 4] = b;
                tpidr_idx++;
                continue;
            }
            if (text[j / 4] != LP_SVC_ENCODING) continue;
            uint64_t site = va + bias + j;
            unsigned char *stub = tramp + (size_t)tramp_idx * TRAMP_SZ;
            uint64_t ret_addr = site + 4;
            uint64_t entry_addr = 0;
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
            entry_addr = (uint64_t)(uintptr_t)&lp_shim_entry;
#endif
            lp_build_trampoline(stub, ret_addr, entry_addr);
            uint64_t stub_rx = (uint64_t)(uintptr_t)(g_rx + image_sz) +
                               (uint64_t)tramp_idx * TRAMP_SZ;
            uint32_t b = lp_encode_b(site, stub_rx);
            if (!b) { patch_ok = false; break; }
            text[j / 4] = b;
            tramp_idx++;
        }
    }
    uint64_t phdr_va_capture = lo + e_phoff;
    for (int i = 0; i < e_phnum; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) == 6 /* PT_PHDR */) phdr_va_capture = rd64(ph + 16);
    }
    free(elf);
    if (!patch_ok) {
        snprintf(r.error, sizeof r.error, "svc trampoline out of branch range");
        goto done;
    }

    /* Guest stack with Linux entry layout. */
    unsigned char *stack = mmap(NULL, STACK_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        snprintf(r.error, sizeof r.error, "stack mmap failed: %s", strerror(errno));
        goto done;
    }
    uintptr_t sp = (uintptr_t)stack + STACK_SZ;
    /* Strings + random bytes at top of stack. */
    static const char prog_name[] = "guest.elf";
    sp -= sizeof prog_name;
    memcpy((void *)sp, prog_name, sizeof prog_name);
    uintptr_t name_addr = sp;
    sp -= 16;
    for (int i = 0; i < 16; i++) ((unsigned char *)sp)[i] = (unsigned char)(rand() & 0xff);
    uintptr_t random_addr = sp;
    sp &= ~(uintptr_t)15;
    /* auxv + envp + argv + argc, built downward as 64-bit words. */
    uint64_t words[64];
    int w = 0;
    words[w++] = 1;                    /* argc */
    words[w++] = name_addr;            /* argv[0] */
    words[w++] = 0;                    /* argv end */
    words[w++] = 0;                    /* envp end */
    /* AT_PHDR from the PT_PHDR segment when present (static-pie musl
     * rcrt1 self-relocates from _DYNAMIC, __init_tls scans phdrs). */
    words[w++] = 3;  words[w++] = phdr_va_capture + bias;          /* AT_PHDR */
    words[w++] = 7;  words[w++] = bias;                            /* AT_BASE */
    words[w++] = 4;  words[w++] = e_phentsize;                     /* AT_PHENT */
    words[w++] = 5;  words[w++] = e_phnum;                         /* AT_PHNUM */
    words[w++] = 6;  words[w++] = PAGE_SZ;                         /* AT_PAGESZ */
    words[w++] = 9;  words[w++] = e_entry + bias;                  /* AT_ENTRY */
    words[w++] = 11; words[w++] = 501;                             /* AT_UID */
    words[w++] = 12; words[w++] = 501;                             /* AT_EUID */
    words[w++] = 13; words[w++] = 501;                             /* AT_GID */
    words[w++] = 14; words[w++] = 501;                             /* AT_EGID */
    words[w++] = 16; words[w++] = 0x3f;                            /* AT_HWCAP: FP/ASIMD/etc basics */
    words[w++] = 23; words[w++] = 0;                               /* AT_SECURE */
    words[w++] = 25; words[w++] = random_addr;                     /* AT_RANDOM */
    words[w++] = 31; words[w++] = name_addr;                       /* AT_EXECFN */
    words[w++] = 0;  words[w++] = 0;                               /* AT_NULL */
    sp -= (uintptr_t)w * 8;
    sp &= ~(uintptr_t)15;
    memcpy((void *)sp, words, (size_t)w * 8);

#ifdef __APPLE__
    if (g_method == LP_M_MAP_JIT) lp_jit_write_protect(1);
    if (g_method == LP_M_MPROTECT)
        mprotect(g_rx, g_region_sz, PROT_READ | PROT_EXEC);
    sys_icache_invalidate(g_rx, region_sz);
#endif
    g_emulated_faults = 0;
    g_last_fault_addr = 0; g_last_fault_instr = 0; g_last_fault_pc = 0;

#if defined(__aarch64__) && !defined(LP_HOST_TEST)
    struct sigaction olds[5];
    lp_install_guest_handlers(olds);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int jump = sigsetjmp(g_exit_jmp, 1);
    if (jump == 0) {
        g_guest_active = 1;
        lp_watchdog_start();
        lp_enter_guest((void *)(uintptr_t)(e_entry + bias), (void *)sp);
        /* Guest should exit via shim; returning here is a failure. */
        g_guest_active = 0;
        snprintf(r.error, sizeof r.error, "guest returned without calling exit");
    } else if (jump == 2) {
        r.ok = 1;
        r.exit_code = g_exit_code;
    } else if (jump == 4) {
        snprintf(r.error, sizeof r.error,
                 "guest timed out after %ds (watchdog) at pc=0x%lx "
                 "lr=0x%lx sp=0x%lx instr=0x%08x after %d emulated "
                 "faults, %ld syscalls (last: %s/%ld a0=0x%lx a1=0x%lx "
                 "a2=0x%lx, max repeat %ld). Entry was 0x%lx.",
                 LP_WATCHDOG_SECONDS,
                 (unsigned long)g_last_fault_pc,
                 (unsigned long)g_last_fault_lr,
                 (unsigned long)g_last_fault_sp, g_last_fault_instr,
                 (int)g_emulated_faults, (long)g_syscall_count,
                 g_last_syscall_nr >= 0 ? sys_name(g_last_syscall_nr) : "none",
                 (long)g_last_syscall_nr,
                 (unsigned long)g_last_a0, (unsigned long)g_last_a1,
                 (unsigned long)g_last_a2, (long)g_repeat_max,
                 (unsigned long)g_crumb_entry);
    } else {
        snprintf(r.error, sizeof r.error,
                 "guest trapped with signal %d (%s) at pc=0x%lx "
                 "lr=0x%lx sp=0x%lx instr=0x%08x fault_addr=0x%lx "
                 "after %d emulated faults, %ld syscalls "
                 "(last: %s/%ld). Entry was 0x%lx, region 0x%lx. "
                 "Possible causes: TPIDR_EL0 access refused, unsupported "
                 "load/store form, bad guest pointer, or unpatched svc.",
                 (int)g_guest_signal, strsignal((int)g_guest_signal),
                 (unsigned long)g_last_fault_pc,
                 (unsigned long)g_last_fault_lr,
                 (unsigned long)g_last_fault_sp, g_last_fault_instr,
                 (unsigned long)g_last_fault_addr, (int)g_emulated_faults,
                 (long)g_syscall_count,
                 g_last_syscall_nr >= 0 ? sys_name(g_last_syscall_nr) : "none",
                 (long)g_last_syscall_nr,
                 (unsigned long)g_crumb_entry,
                 (unsigned long)g_crumb_region);
    }
    g_guest_active = 0;
    g_phase = 4;
    lp_watchdog_stop();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    r.seconds = (double)(t1.tv_sec - t0.tv_sec) +
                (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    lp_restore_handlers(olds);
#else
    snprintf(r.error, sizeof r.error, "guest entry only supported on arm64 host");
#endif

    munmap(stack, STACK_SZ);
    /* Executable region is cached for reuse; do not munmap. */
    r.emulated_faults = (int)g_emulated_faults;
done:
    snprintf(r.smoke, sizeof r.smoke, "%s", g_smoke_result);
    snprintf(r.breadcrumbs, sizeof r.breadcrumbs,
             "region=0x%lx size=%zu bias=0x%lx image_lo=0x%lx "
             "entry=0x%lx svc_sites=%d syscalls=%ld last_syscall=%s/%ld "
             "emulated_faults=%d fault_pc=0x%lx fault_lr=0x%lx "
             "fault_sp=0x%lx fault_addr=0x%lx fault_instr=0x%08x "
             "tpidr_sites=%d patched_cache=%d patched_brk=%d guest_tpidr=0x%lx raw_tpidr=0x%lx "
             "repeat_max=%ld last_args=0x%lx,0x%lx,0x%lx",
             (unsigned long)g_crumb_region, g_region_sz,
             (unsigned long)g_crumb_bias, (unsigned long)g_crumb_lo,
             (unsigned long)g_crumb_entry, r.svc_sites,
             (long)g_syscall_count,
             g_last_syscall_nr >= 0 ? sys_name(g_last_syscall_nr) : "none",
             (long)g_last_syscall_nr, (int)g_emulated_faults,
             (unsigned long)g_last_fault_pc,
             (unsigned long)g_last_fault_lr,
             (unsigned long)g_last_fault_sp,
             (unsigned long)g_last_fault_addr, g_last_fault_instr,
             g_tpidr_sites, g_patched_cache, g_patched_brk, (unsigned long)g_guest_tpidr,
             (unsigned long)g_last_fault_tpidr_raw, (long)g_repeat_max,
             (unsigned long)g_last_a0, (unsigned long)g_last_a1,
             (unsigned long)g_last_a2);
    r.output = g_out.buf ? g_out.buf : strdup("");
    r.syscall_log = g_log.buf ? g_log.buf : strdup("");
    return r;
}

/* ---------- Gate 2: dynamic glibc command runner ---------- */
typedef struct {
    unsigned char *elf;
    size_t elf_sz;
    uint64_t entry, phoff;
    uint16_t phentsize, phnum;
    uint64_t lo, hi;            /* PT_LOAD span, page-rounded */
    char interp[256];           /* PT_INTERP string, "" if none */
    uintptr_t bias;             /* rx_addr - lo */
    uintptr_t phdr_va;          /* guest VA of program headers */
} lp_image;

static int lp_image_read(const char *host_path, lp_image *img,
                         char *err, size_t errlen) {
    memset(img, 0, sizeof *img);
    FILE *f = fopen(host_path, "rb");
    if (!f) {
        snprintf(err, errlen, "cannot open %s: %s", host_path,
                 strerror(errno));
        return -1;
    }
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    fseek(f, 0, SEEK_SET);
    img->elf = malloc((size_t)fsz);
    img->elf_sz = (size_t)fsz;
    if (fread(img->elf, 1, (size_t)fsz, f) != (size_t)fsz) {
        fclose(f);
        snprintf(err, errlen, "short read on %s", host_path);
        return -1;
    }
    fclose(f);
    const unsigned char *elf = img->elf;
    if (fsz < 64 || memcmp(elf, "\x7f""ELF", 4) != 0 ||
        elf[4] != 2 || elf[5] != 1) {
        snprintf(err, errlen, "%s is not a 64-bit little-endian ELF",
                 host_path);
        return -1;
    }
    uint16_t e_type = rd16(elf + 16), e_machine = rd16(elf + 18);
    if (e_machine != 183 || e_type != 3) {
        snprintf(err, errlen,
                 "%s is not an aarch64 ET_DYN executable (type=%u "
                 "machine=%u)", host_path, e_type, e_machine);
        return -1;
    }
    img->entry = rd64(elf + 24);
    img->phoff = rd64(elf + 32);
    img->phentsize = rd16(elf + 54);
    img->phnum = rd16(elf + 56);
    uint64_t lo = UINT64_MAX, hi = 0;
    for (int i = 0; i < img->phnum; i++) {
        const unsigned char *ph = elf + img->phoff +
                                  (size_t)i * img->phentsize;
        uint32_t type = rd32(ph);
        if (type == 1) { /* PT_LOAD */
            uint64_t va = rd64(ph + 16), memsz = rd64(ph + 40);
            if (va < lo) lo = va;
            if (va + memsz > hi) hi = va + memsz;
        } else if (type == 3) { /* PT_INTERP */
            uint64_t off = rd64(ph + 8), filesz = rd64(ph + 32);
            size_t n = filesz < sizeof img->interp - 1
                           ? (size_t)filesz : sizeof img->interp - 1;
            memcpy(img->interp, elf + off, n);
            img->interp[n] = 0;
        }
    }
    if (lo == UINT64_MAX) {
        snprintf(err, errlen, "%s has no PT_LOAD segments", host_path);
        return -1;
    }
    img->lo = lo & ~(uint64_t)16383;
    img->hi = (hi + 16383) & ~(uint64_t)16383;
    return 0;
}

/* Load an image into the arena, copy segments, patch exec segments.
 * Returns 0 on success. */
static int lp_image_load(lp_image *img, const char *what,
                         char *err, size_t errlen) {
    size_t span = (size_t)(img->hi - img->lo);
    uintptr_t base = lp_arena_alloc(span, 65536);
    if (!base) {
        snprintf(err, errlen, "arena exhausted loading %s (%zu bytes)",
                 what, span);
        return -1;
    }
    img->bias = base - (uintptr_t)img->lo;
    unsigned char *rw_base = lp_rx_to_rw(base);
    lp_region_write_begin();
    memset(rw_base, 0, span);
    for (int i = 0; i < img->phnum; i++) {
        const unsigned char *ph = img->elf + img->phoff +
                                  (size_t)i * img->phentsize;
        if (rd32(ph) != 1) continue;
        uint64_t off = rd64(ph + 8), va = rd64(ph + 16);
        uint64_t filesz = rd64(ph + 32);
        unsigned char *dst = lp_rx_to_rw((uintptr_t)(va + img->bias));
        memcpy(dst, img->elf + off, (size_t)filesz);
    }
    /* Program header guest VA: PT_PHDR if present, else lo+phoff. */
    img->phdr_va = (uintptr_t)(img->lo + img->phoff + img->bias);
    for (int i = 0; i < img->phnum; i++) {
        const unsigned char *ph = img->elf + img->phoff +
                                  (size_t)i * img->phentsize;
        if (rd32(ph) == 6) /* PT_PHDR */
            img->phdr_va = (uintptr_t)(rd64(ph + 16) + img->bias);
    }
    for (int i = 0; i < img->phnum; i++) {
        const unsigned char *ph = img->elf + img->phoff +
                                  (size_t)i * img->phentsize;
        if (rd32(ph) != 1 || !(rd32(ph + 4) & 1)) continue;
        uint64_t va = rd64(ph + 16), filesz = rd64(ph + 32);
        uintptr_t rx = (uintptr_t)(va + img->bias);
        if (lp_patch_range(rx, lp_rx_to_rw(rx), (size_t)filesz) != 0) {
            lp_region_write_end(base, span);
            snprintf(err, errlen,
                     "svc/TPIDR patching failed for %s (trampoline area "
                     "exhausted or branch out of range)", what);
            return -1;
        }
    }
    lp_region_write_end(base, span);
    return 0;
}

lp_result lp_run_command(const char *rootfs_path, const char *guest_path,
                         const char *const *argv, int argc) {
    lp_result r;
    memset(&r, 0, sizeof r);
    lp_reset_run_state();
    lp_vfs_set_root(rootfs_path);
    snprintf(g_guest_exe, sizeof g_guest_exe, "%s", guest_path);

    char host_main[1200];
    if (lp_vfs_translate(guest_path, host_main, sizeof host_main) != 0) {
        snprintf(r.error, sizeof r.error, "bad guest path %s", guest_path);
        goto done;
    }
    lp_image main_img, interp_img;
    int have_interp = 0;
    if (lp_image_read(host_main, &main_img, r.error, sizeof r.error) != 0)
        goto done;
    if (!main_img.interp[0]) {
        snprintf(r.error, sizeof r.error,
                 "%s has no PT_INTERP (not a dynamic glibc binary)",
                 guest_path);
        free(main_img.elf);
        goto done;
    }
    char host_interp[1200];
    if (lp_vfs_translate(main_img.interp, host_interp,
                         sizeof host_interp) != 0 ||
        lp_image_read(host_interp, &interp_img, r.error,
                      sizeof r.error) != 0) {
        free(main_img.elf);
        goto done;
    }
    have_interp = 1;

    if (lp_require_region(LP_REGION_NEED, r.error, sizeof r.error) != 0) {
        free(main_img.elf); free(interp_img.elf);
        goto done;
    }
    snprintf(r.method, sizeof r.method, "%s", lp_method_name(g_method));
    g_crumb_region = (uintptr_t)g_rx;

    if (!lp_run_smoke(LP_ARENA_SZ + LP_TRAMP_AREA)) {
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
        snprintf(r.error, sizeof r.error,
                 "smoke guest failed via %s, command not attempted: %s. "
                 "If the method is not \"StikDebug TXM prepared region\", "
                 "re-request JIT with universal.js and run again.",
                 lp_method_name(g_method), g_smoke_result);
        free(main_img.elf); free(interp_img.elf);
        goto done;
#endif
    }

    g_phase = 2;
    if (lp_image_load(&main_img, guest_path, r.error, sizeof r.error) != 0 ||
        lp_image_load(&interp_img, main_img.interp, r.error,
                      sizeof r.error) != 0) {
        free(main_img.elf); free(interp_img.elf);
        goto done;
    }
    g_crumb_bias = main_img.bias;
    g_crumb_lo = (uintptr_t)main_img.lo;
    uintptr_t entry = (uintptr_t)(interp_img.entry + interp_img.bias);
    g_crumb_entry = entry;

    if (lp_heap_reset(r.error, sizeof r.error) != 0) {
        free(main_img.elf); free(interp_img.elf);
        goto done;
    }

    /* Guest stack: strings at top, then argc/argv/envp/auxv words. */
    unsigned char *stack = mmap(NULL, STACK_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        snprintf(r.error, sizeof r.error, "stack mmap failed: %s",
                 strerror(errno));
        free(main_img.elf); free(interp_img.elf);
        goto done;
    }
    static const char *envp[] = {
        "PATH=/usr/bin:/bin", "HOME=/home/user", "USER=user",
        "LOGNAME=user", "TERM=dumb", "LANG=C", "PWD=/",
        "SHELL=/bin/sh", NULL,
    };
    int envc = 0;
    while (envp[envc]) envc++;
    uintptr_t sp = (uintptr_t)stack + STACK_SZ;
    uintptr_t argv_addr[32], env_addr[16];
    if (argc > 32) argc = 32;
    for (int i = argc - 1; i >= 0; i--) {
        size_t l = strlen(argv[i]) + 1;
        sp -= l;
        memcpy((void *)sp, argv[i], l);
        argv_addr[i] = sp;
    }
    for (int i = envc - 1; i >= 0; i--) {
        size_t l = strlen(envp[i]) + 1;
        sp -= l;
        memcpy((void *)sp, envp[i], l);
        env_addr[i] = sp;
    }
    sp -= 16;
    for (int i = 0; i < 16; i++)
        ((unsigned char *)sp)[i] = (unsigned char)(rand() & 0xff);
    uintptr_t random_addr = sp;
    sp &= ~(uintptr_t)15;
    uint64_t words[96];
    int w = 0;
    words[w++] = (uint64_t)argc;
    for (int i = 0; i < argc; i++) words[w++] = argv_addr[i];
    words[w++] = 0;
    for (int i = 0; i < envc; i++) words[w++] = env_addr[i];
    words[w++] = 0;
    words[w++] = 3;  words[w++] = main_img.phdr_va;              /* AT_PHDR */
    words[w++] = 4;  words[w++] = main_img.phentsize;            /* AT_PHENT */
    words[w++] = 5;  words[w++] = main_img.phnum;                /* AT_PHNUM */
    words[w++] = 6;  words[w++] = 16384;                         /* AT_PAGESZ */
    words[w++] = 7;  words[w++] = interp_img.bias +
                                  (uintptr_t)interp_img.lo;      /* AT_BASE */
    words[w++] = 9;  words[w++] = main_img.entry + main_img.bias;/* AT_ENTRY */
    words[w++] = 11; words[w++] = 1000;                          /* AT_UID */
    words[w++] = 12; words[w++] = 1000;                          /* AT_EUID */
    words[w++] = 13; words[w++] = 1000;                          /* AT_GID */
    words[w++] = 14; words[w++] = 1000;                          /* AT_EGID */
    words[w++] = 17; words[w++] = 100;                           /* AT_CLKTCK */
    /* AT_HWCAP: FP|ASIMD|EVTSTRM|AES|PMULL|SHA1|SHA2|CRC32 only.
     * ATOMICS/SVE/MTE/BTI/PAC deliberately omitted: glibc IFUNCs then
     * pick LL/SC atomics (emulated) and plain NEON string routines,
     * no DC ZVA / SVE paths the fault emulator does not cover. */
    words[w++] = 16; words[w++] = 0xff;                          /* AT_HWCAP */
    words[w++] = 26; words[w++] = 0;                             /* AT_HWCAP2 */
    words[w++] = 23; words[w++] = 0;                             /* AT_SECURE */
    words[w++] = 25; words[w++] = random_addr;                   /* AT_RANDOM */
    words[w++] = 31; words[w++] = argv_addr[0];                  /* AT_EXECFN */
    words[w++] = 0;  words[w++] = 0;                             /* AT_NULL */
    sp -= (uintptr_t)w * 8;
    sp &= ~(uintptr_t)15;
    memcpy((void *)sp, words, (size_t)w * 8);

    free(main_img.elf);
    if (have_interp) free(interp_img.elf);
    g_emulated_faults = 0;
    g_last_fault_addr = 0; g_last_fault_instr = 0; g_last_fault_pc = 0;

#if defined(__aarch64__) && !defined(LP_HOST_TEST)
    struct sigaction olds[5];
    lp_install_guest_handlers(olds);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int jump = sigsetjmp(g_exit_jmp, 1);
    if (jump == 0) {
        g_guest_active = 1;
        g_phase = 3;
        lp_watchdog_start();
        lp_enter_guest((void *)entry, (void *)sp);
        g_guest_active = 0;
        snprintf(r.error, sizeof r.error,
                 "guest returned without calling exit");
    } else if (jump == 2) {
        r.ok = 1;
        r.exit_code = g_exit_code;
    } else if (jump == 4) {
        snprintf(r.error, sizeof r.error,
                 "command timed out after %ds (watchdog): %s at pc=0x%lx "
                 "lr=0x%lx sp=0x%lx instr=0x%08x after %d emulated "
                 "faults, %ld syscalls (last: %s/%ld a0=0x%lx a1=0x%lx "
                 "a2=0x%lx, max repeat %ld), arena used %zu bytes, "
                 "patched svc=%d tpidr=%d cache=%d.",
                 LP_WATCHDOG_SECONDS, guest_path,
                 (unsigned long)g_last_fault_pc,
                 (unsigned long)g_last_fault_lr,
                 (unsigned long)g_last_fault_sp, g_last_fault_instr,
                 (int)g_emulated_faults, (long)g_syscall_count,
                 g_last_syscall_nr >= 0 ? sys_name(g_last_syscall_nr) : "none",
                 (long)g_last_syscall_nr,
                 (unsigned long)g_last_a0, (unsigned long)g_last_a1,
                 (unsigned long)g_last_a2, (long)g_repeat_max,
                 g_arena_off, g_patched_svc, g_patched_tpidr,
                 g_patched_cache);
    } else {
        snprintf(r.error, sizeof r.error,
                 "guest trapped with signal %d (%s) at pc=0x%lx "
                 "lr=0x%lx sp=0x%lx instr=0x%08x fault_addr=0x%lx "
                 "after %d emulated faults, %ld syscalls "
                 "(last: %s/%ld). Entry (ld.so) was 0x%lx, region 0x%lx, "
                 "arena used %zu bytes, patched svc=%d tpidr=%d.",
                 (int)g_guest_signal, strsignal((int)g_guest_signal),
                 (unsigned long)g_last_fault_pc,
                 (unsigned long)g_last_fault_lr,
                 (unsigned long)g_last_fault_sp, g_last_fault_instr,
                 (unsigned long)g_last_fault_addr, (int)g_emulated_faults,
                 (long)g_syscall_count,
                 g_last_syscall_nr >= 0 ? sys_name(g_last_syscall_nr) : "none",
                 (long)g_last_syscall_nr,
                 (unsigned long)g_crumb_entry,
                 (unsigned long)g_crumb_region,
                 g_arena_off, g_patched_svc, g_patched_tpidr);
    }
    g_guest_active = 0;
    g_phase = 4;
    lp_watchdog_stop();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    r.seconds = (double)(t1.tv_sec - t0.tv_sec) +
                (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    lp_restore_handlers(olds);
#else
    snprintf(r.error, sizeof r.error,
             "guest entry only supported on arm64 host");
#endif
    munmap(stack, STACK_SZ);
    r.svc_sites = g_patched_svc;
    g_tpidr_sites = g_patched_tpidr;
    r.emulated_faults = (int)g_emulated_faults;
    lp_fds_reset();
done:
    snprintf(r.smoke, sizeof r.smoke, "%s", g_smoke_result);
    snprintf(r.breadcrumbs, sizeof r.breadcrumbs,
             "cmd=%s region=0x%lx size=%zu arena_used=%zu tramp_used=%zu "
             "entry_ldso=0x%lx patched_svc=%d patched_tpidr=%d patched_sysreg=%d "
             "patched_cache=%d patched_brk=%d "
             "syscalls=%ld last_syscall=%s/%ld emulated_faults=%d "
             "fault_pc=0x%lx fault_lr=0x%lx fault_sp=0x%lx "
             "fault_addr=0x%lx fault_instr=0x%08x guest_tpidr=0x%lx "
             "raw_tpidr=0x%lx repeat_max=%ld last_args=0x%lx,0x%lx,0x%lx cwd=%s",
             guest_path, (unsigned long)g_crumb_region, g_region_sz,
             g_arena_off, g_tramp_off,
             (unsigned long)g_crumb_entry, g_patched_svc, g_patched_tpidr,
             g_patched_sysreg, g_patched_cache, g_patched_brk,
             (long)g_syscall_count,
             g_last_syscall_nr >= 0 ? sys_name(g_last_syscall_nr) : "none",
             (long)g_last_syscall_nr, (int)g_emulated_faults,
             (unsigned long)g_last_fault_pc,
             (unsigned long)g_last_fault_lr,
             (unsigned long)g_last_fault_sp,
             (unsigned long)g_last_fault_addr, g_last_fault_instr,
             (unsigned long)g_guest_tpidr,
             (unsigned long)g_last_fault_tpidr_raw, (long)g_repeat_max,
             (unsigned long)g_last_a0, (unsigned long)g_last_a1,
             (unsigned long)g_last_a2, g_cwd);
    r.output = g_out.buf ? g_out.buf : strdup("");
    r.syscall_log = g_log.buf ? g_log.buf : strdup("");
    return r;
}
