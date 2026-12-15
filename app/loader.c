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
#include <sys/mman.h>

#ifdef __APPLE__
#include <dlfcn.h>
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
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
static uintptr_t g_last_fault_lr, g_last_fault_sp;
static char g_smoke_result[256];
/* Virtual guest TPIDR_EL0 (see loader.h). Host cell, reset per run. */
static volatile uint64_t g_guest_tpidr;
static int g_tpidr_sites;
static uintptr_t g_last_fault_tpidr_raw;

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
static int lp_entitlement_bool(const char *name) { (void)name; return -1; }
#endif

/* Cached executable region (one-shot per debugger attach; reused). */
enum lp_method { LP_M_NONE = 0, LP_M_MAP_JIT, LP_M_TXM_ALIAS, LP_M_MPROTECT };
static unsigned char *g_rx, *g_rw;
static size_t g_region_sz;
static enum lp_method g_method;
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
        "CS_GET_TASK_ALLOW: %s\n"
        "CS_ADHOC: %s  CS_RUNTIME: %s  CS_SIGNED: %s\n"
        "entitlement get-task-allow: %s\n"
        "entitlement allow-jit (macOS only): %s\n"
        "entitlement dynamic-codesigning: %s\n"
        "executable region: %s (%zu bytes)\n",
        (int)getpid(), cs,
        (cs & LP_CS_DEBUGGED) ? "YES (debugger attached)" : "no",
        (cs & LP_CS_GET_TASK_ALLOW) ? "yes" : "no",
        (cs & LP_CS_ADHOC) ? "yes" : "no",
        (cs & LP_CS_RUNTIME) ? "yes" : "no",
        (cs & LP_CS_SIGNED) ? "yes" : "no",
        gta < 0 ? "unknown" : gta ? "yes" : "NO",
        aj < 0 ? "unknown" : aj ? "yes" : "no",
        dc < 0 ? "unknown" : dc ? "yes" : "no",
        lp_method_name(g_method), g_region_sz);
}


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
 * 2 load sign-extend to 64, 3 load sign-extend to 32. fp: SIMD reg. */
static int lp_ls_single(lp_regs *r, int size_log2, int opc, int fp,
                        uint64_t addr, int rt,
                        uint64_t rx_base, uint64_t rx_size, int64_t delta) {
    int size = 1 << size_log2;
    if (fp) {
        if (opc > 1) return 0;
        if (size_log2 == 3) size = 16; /* Q register */
        unsigned char *vreg = (unsigned char *)&r->v[rt][0];
        if (addr < rx_base || addr + (uint64_t)size > rx_base + rx_size) return 0;
        unsigned char *p = (unsigned char *)(uintptr_t)(addr + (uint64_t)delta);
        if (opc == 1) { memset(vreg, 0, 16); memcpy(vreg, p, (size_t)size); }
        else memcpy(p, vreg, (size_t)size);
        return 1;
    }
    if (opc == 0) {
        uint64_t v = lp_reg(r, rt);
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

int lp_emulate_fault(uint32_t instr, lp_regs *r,
                     uint64_t rx_base, uint64_t rx_size, int64_t delta) {
    int rt = instr & 31;
    int rn = (instr >> 5) & 31;
    int size_log2 = (instr >> 30) & 3;
    int fp = (instr >> 26) & 1;
    int opc = (instr >> 22) & 3;

    /* LDR (literal): opc 011000 imm19 Rt; FP variant has bit26 set. */
    if ((instr & 0x3b000000u) == 0x18000000u) {
        int64_t imm = lp_sext((instr >> 5) & 0x7ffff, 19) * 4;
        uint64_t addr = (r->pc & ~3ull) + (uint64_t)imm;
        if (fp) return lp_ls_single(r, size_log2, 1, 1, addr, rt, rx_base, rx_size, delta);
        if (size_log2 == 0) return lp_ls_single(r, 2, 1, 0, addr, rt, rx_base, rx_size, delta);
        if (size_log2 == 1) return lp_ls_single(r, 3, 1, 0, addr, rt, rx_base, rx_size, delta);
        if (size_log2 == 2) return lp_ls_single(r, 2, 2, 0, addr, rt, rx_base, rx_size, delta);
        return 0;
    }
    /* Load/store unsigned immediate: size 111 fp 01 opc imm12 Rn Rt */
    if ((instr & 0x3b000000u) == 0x39000000u) {
        uint64_t imm = ((instr >> 10) & 0xfff) << size_log2;
        return lp_ls_single(r, size_log2, opc, fp, lp_reg(r, rn) + imm, rt,
                            rx_base, rx_size, delta);
    }
    /* Load/store unscaled / pre / post index:
     * size 111 fp 00 opc imm9 idx(2) Rn Rt; idx 00 unscaled, 01 post, 11 pre */
    if ((instr & 0x3b200000u) == 0x38000000u) {
        int idx = (instr >> 10) & 3;
        if (idx == 2) return 0;
        int64_t imm = lp_sext((instr >> 12) & 0x1ff, 9);
        uint64_t base = lp_reg(r, rn);
        uint64_t addr = (idx == 1) ? base : base + (uint64_t)imm;
        if (!lp_ls_single(r, size_log2, opc, fp, addr, rt, rx_base, rx_size, delta))
            return 0;
        if (idx != 0) lp_set_reg(r, rn, base + (uint64_t)imm);
        return 1;
    }
    /* Load/store register offset:
     * size 111 fp 00 opc Rm option S 10 Rn Rt */
    if ((instr & 0x3b200c00u) == 0x38200800u) {
        int rm = (instr >> 16) & 31;
        int option = (instr >> 13) & 7;
        int shift = ((instr >> 12) & 1) ? size_log2 : 0;
        uint64_t off;
        switch (option) {
        case 2: off = (uint64_t)(uint32_t)r->x[rm] << shift; break;      /* UXTW */
        case 3: off = r->x[rm] << shift; break;                          /* LSL/UXTX */
        case 6: off = (uint64_t)lp_sext(r->x[rm], 32) << shift; break;   /* SXTW */
        case 7: off = (uint64_t)((int64_t)r->x[rm] << shift); break;     /* SXTX */
        default: return 0;
        }
        return lp_ls_single(r, size_log2, opc, fp, lp_reg(r, rn) + off, rt,
                            rx_base, rx_size, delta);
    }
    /* Load/store pair: opc2 101 fp idx(2) load imm7 Rt2 Rn Rt
     * opc2: 00 = 32-bit, 10 = 64-bit (integer); FP: 00 S, 01 D, 10 Q.
     * idx: 01 post, 10 signed offset, 11 pre. */
    if (((instr >> 27) & 7) == 5 && ((instr >> 25) & 1) == 0) {
        int idx = (instr >> 23) & 3;
        if (idx == 0) return 0;
        int load = (instr >> 22) & 1;
        int rt2 = (instr >> 10) & 31;
        int pair_size_log2;
        if (fp) pair_size_log2 = size_log2 + 2;       /* S=2,D=3,Q=4 */
        else pair_size_log2 = (size_log2 == 2) ? 3 : (size_log2 == 0) ? 2 : -1;
        if (pair_size_log2 < 0) return 0;
        int64_t imm = lp_sext((instr >> 15) & 0x7f, 7) << pair_size_log2;
        uint64_t base = lp_reg(r, rn);
        uint64_t addr = (idx == 1) ? base : base + (uint64_t)imm;
        int esize = 1 << pair_size_log2;
        int single_log2 = fp ? size_log2 : (pair_size_log2 == 3 ? 3 : 2);
        if (!lp_ls_single(r, single_log2, load, fp, addr, rt, rx_base, rx_size, delta))
            return 0;
        if (!lp_ls_single(r, single_log2, load, fp, addr + (uint64_t)esize, rt2,
                          rx_base, rx_size, delta))
            return 0;
        if (idx != 2) lp_set_reg(r, rn, base + (uint64_t)imm);
        return 1;
    }
    return 0;
}

/* ---------- syscall shim ---------- */
/* Linux aarch64 syscall numbers used by static musl startup + Gate 1. */
enum {
    SYS_read = 63, SYS_write = 64, SYS_close = 57, SYS_fstat = 80,
    SYS_exit = 93, SYS_exit_group = 94, SYS_set_tid_address = 96,
    SYS_clock_gettime = 113, SYS_sched_getaffinity = 123,
    SYS_rt_sigaction = 134, SYS_rt_sigprocmask = 135,
    SYS_uname = 160, SYS_getpid = 172, SYS_gettid = 178,
    SYS_brk = 214, SYS_munmap = 215, SYS_mmap = 222, SYS_mprotect = 226,
    SYS_ioctl = 29, SYS_prlimit64 = 261, SYS_getrandom = 278,
    SYS_set_robust_list = 99, SYS_readlinkat = 78, SYS_openat = 56,
    SYS_readv = 65, SYS_writev = 66, SYS_madvise = 233, SYS_futex = 98,
};

static const char *sys_name(long nr) {
    switch (nr) {
    case SYS_read: return "read"; case SYS_write: return "write";
    case SYS_close: return "close"; case SYS_fstat: return "fstat";
    case SYS_exit: return "exit"; case SYS_exit_group: return "exit_group";
    case SYS_set_tid_address: return "set_tid_address";
    case SYS_clock_gettime: return "clock_gettime";
    case SYS_sched_getaffinity: return "sched_getaffinity";
    case SYS_rt_sigaction: return "rt_sigaction";
    case SYS_rt_sigprocmask: return "rt_sigprocmask";
    case SYS_uname: return "uname"; case SYS_getpid: return "getpid";
    case SYS_gettid: return "gettid"; case SYS_brk: return "brk";
    case SYS_munmap: return "munmap"; case SYS_mmap: return "mmap";
    case SYS_mprotect: return "mprotect"; case SYS_ioctl: return "ioctl";
    case SYS_prlimit64: return "prlimit64";
    case SYS_getrandom: return "getrandom";
    case SYS_set_robust_list: return "set_robust_list";
    case SYS_readlinkat: return "readlinkat";
    case SYS_openat: return "openat";
    case SYS_readv: return "readv"; case SYS_writev: return "writev";
    case SYS_madvise: return "madvise"; case SYS_futex: return "futex";
    default: return "?";
    }
}

long lp_shim(long a0, long a1, long a2, long a3, long a4, long a5, long nr) {
    (void)a3; (void)a4; (void)a5;
    g_last_syscall_nr = nr;
    g_syscall_count++;
    long ret;
    switch (nr) {
    case SYS_write:
        if (a0 == 1 || a0 == 2) {
            sb_put(&g_out, (const char *)(uintptr_t)a1, (size_t)a2);
            ret = a2;
        } else ret = -9; /* EBADF */
        break;
    case SYS_read:
        ret = 0; /* EOF */
        break;
    case SYS_writev: {
        /* struct iovec { void *iov_base; size_t iov_len; } */
        if (a0 != 1 && a0 != 2) { ret = -9; break; }
        long total = 0;
        for (long i = 0; i < a2; i++) {
            const unsigned char *iov =
                (const unsigned char *)(uintptr_t)a1 + i * 16;
            uintptr_t base; size_t len;
            memcpy(&base, iov, 8); memcpy(&len, iov + 8, 8);
            sb_put(&g_out, (const char *)base, len);
            total += (long)len;
        }
        ret = total;
        break;
    }
    case SYS_readv:
        ret = 0; /* EOF, like read */
        break;
    case SYS_madvise:
        ret = 0; /* hint only; musl mallocng uses it on free */
        break;
    case SYS_close:
        ret = 0;
        break;
    case SYS_exit:
    case SYS_exit_group:
        g_exit_code = (int)a0;
        sb_printf(&g_log, "%s(%ld) -> exit\n", sys_name(nr), a0);
        siglongjmp(g_exit_jmp, 2);
        ret = 0;
        break;
    case SYS_clock_gettime: {
        struct timespec ts;
        clockid_t clk = (a0 == 0) ? CLOCK_REALTIME : CLOCK_MONOTONIC;
        if (clock_gettime(clk, &ts) != 0) { ret = -22; break; }
        long *tp = (long *)(uintptr_t)a1;
        tp[0] = (long)ts.tv_sec;
        tp[1] = (long)ts.tv_nsec;
        ret = 0;
        break;
    }
    case SYS_brk: {
        uintptr_t want = (uintptr_t)a0;
        if (want >= g_heap_base && want <= g_heap_end) g_brk = want;
        ret = (long)g_brk;
        break;
    }
    case SYS_mmap: {
        size_t len = (size_t)a1;
        int prot = (int)a2;
        int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef __APPLE__
        if (prot & PROT_EXEC) flags |= MAP_JIT;
#endif
        void *p = mmap(NULL, len, prot, flags, -1, 0);
        ret = (p == MAP_FAILED) ? -12 /* ENOMEM */ : (long)(uintptr_t)p;
        break;
    }
    case SYS_munmap:
        ret = munmap((void *)(uintptr_t)a0, (size_t)a1) == 0 ? 0 : -22;
        break;
    case SYS_mprotect:
        /* Gate 1: musl uses
         * mprotect for RELRO/TLS guards. Report success, change nothing.
         * Documented simplification, revisited in Gate 2. */
        ret = 0;
        break;
    case SYS_set_tid_address:
        ret = 1;
        break;
    case SYS_set_robust_list:
    case SYS_rt_sigaction:
    case SYS_rt_sigprocmask:
        ret = 0;
        break;
    case SYS_getpid:
    case SYS_gettid:
        ret = 1;
        break;
    case SYS_ioctl:
        ret = -25; /* ENOTTY: stdout is captured, not a terminal */
        break;
    case SYS_fstat: {
        /* struct stat is 128 bytes on aarch64 Linux; zero it and set
         * st_mode (offset 16) to a character device. */
        unsigned char *st = (unsigned char *)(uintptr_t)a1;
        memset(st, 0, 128);
        uint32_t mode = 0020000 | 0600;
        memcpy(st + 16, &mode, 4);
        ret = 0;
        break;
    }
    case SYS_uname: {
        char *u = (char *)(uintptr_t)a0; /* 6 fields x 65 bytes */
        memset(u, 0, 6 * 65);
        strcpy(u + 0 * 65, "Linux");
        strcpy(u + 1 * 65, "linuxpad");
        strcpy(u + 2 * 65, "6.0.0-linuxpad-gate1");
        strcpy(u + 3 * 65, "#1");
        strcpy(u + 4 * 65, "aarch64");
        ret = 0;
        break;
    }
    case SYS_getrandom: {
        unsigned char *p = (unsigned char *)(uintptr_t)a0;
        for (long i = 0; i < a1; i++) p[i] = (unsigned char)(rand() & 0xff);
        ret = a1;
        break;
    }
    case SYS_sched_getaffinity: {
        unsigned char *mask = (unsigned char *)(uintptr_t)a2;
        memset(mask, 0, (size_t)a1);
        mask[0] = 0x0f; /* pretend 4 CPUs */
        ret = (long)a1;
        break;
    }
    case SYS_prlimit64:
        ret = 0;
        break;
    default:
        ret = -38; /* ENOSYS: logged below, never faked as success */
        break;
    }
    sb_printf(&g_log, "%s(%ld) = %ld\n", sys_name(nr), nr, ret);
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

int lp_is_tpidr(uint32_t instr) {
    if ((instr & ~31u) == LP_MRS_TPIDR_BASE) return 1;
    if ((instr & ~31u) == LP_MSR_TPIDR_BASE) return 2;
    return 0;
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

static void guest_signal_handler(int sig, siginfo_t *info, void *uctx) {
    if (!g_guest_active) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
#if defined(__APPLE__) && defined(__aarch64__) && !defined(LP_HOST_TEST)
    /* Record breadcrumbs for every guest trap first, wherever it hit. */
    if (info) g_last_fault_addr = (uintptr_t)info->si_addr;
    {
        ucontext_t *uc0 = (ucontext_t *)uctx;
        if (uc0) {
            g_last_fault_pc = (uintptr_t)uc0->uc_mcontext->__ss.__pc;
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
    if ((sig == SIGSEGV || sig == SIGBUS) && info && g_rx) {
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
                g_emulated_faults++;
                return;
            }
            g_last_fault_addr = addr;
            g_last_fault_instr = instr;
            g_last_fault_pc = (uintptr_t)regs.pc;
        }
    }
#else
    (void)info; (void)uctx;
#endif
    g_guest_signal = sig;
    siglongjmp(g_exit_jmp, 3);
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

static sigjmp_buf g_trap_jmp;
static volatile sig_atomic_t g_expecting_trap;
static void trap_guard_handler(int sig) {
    if (g_expecting_trap) {
        g_expecting_trap = 0;
        siglongjmp(g_trap_jmp, 1);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

/* Obtain (or reuse) an executable region of at least `need` bytes.
 * Sets g_rx (execute/read address), g_rw (writable alias), g_method.
 * Returns 0 on success; on failure returns -1 and fills err. */
static int lp_acquire_region(size_t need, char *err, size_t errlen) {
    if (g_rx && g_region_sz >= need) return 0; /* cached, one-shot */
    if (g_rx) {
        snprintf(err, errlen,
                 "cached executable region too small (%zu < %zu); "
                 "restart the app and re-enable JIT", g_region_sz, need);
        return -1;
    }
    size_t size = (need + 16383) & ~(size_t)16383;

    /* 1. MAP_JIT (macOS / dynamic-codesigning). EPERM on TXM iOS. */
#ifdef __APPLE__
    {
        void *p = mmap(NULL, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, -1, 0);
        if (p != MAP_FAILED) {
            g_rx = g_rw = (unsigned char *)p;
            g_region_sz = size;
            g_method = LP_M_MAP_JIT;
            return 0;
        }
    }
#endif

    uint32_t cs = lp_cs_status();
    if (!(cs & LP_CS_DEBUGGED)) {
        snprintf(err, errlen,
                 "JIT executable mapping refused (MAP_JIT: %s) and no debugger "
                 "is attached (csops=0x%08x, CS_DEBUGGED clear). Tap "
                 "\"Request JIT from StikDebug\", approve the request, then "
                 "run again — or launch LinuxPad from StikDebug's JIT tab "
                 "with the universal.js script.",
                 strerror(errno), cs);
        return -1;
    }

    /* 2. StikDebug TXM protocol: ask the attached debugger's universal
     * script to prepare an RX region (brk #0xf00d, x16=1, NULL address
     * selects fresh allocation), then alias it writable with vm_remap. */
#if defined(__APPLE__) && defined(__aarch64__) && !defined(LP_HOST_TEST)
    {
        struct sigaction sa, old_trap;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = trap_guard_handler;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTRAP, &sa, &old_trap);
        void *rx = NULL;
        g_expecting_trap = 1;
        if (sigsetjmp(g_trap_jmp, 1) == 0) {
            rx = lp_jit26_prepare(NULL, size);
        }
        g_expecting_trap = 0;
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
            if (kr == KERN_SUCCESS) {
                g_rx = (unsigned char *)rx;
                g_rw = (unsigned char *)(uintptr_t)rw;
                g_region_sz = size;
                g_method = LP_M_TXM_ALIAS;
                /* Detach: region stays executable, guest runs debugger-free. */
                g_expecting_trap = 1;
                if (sigsetjmp(g_trap_jmp, 1) == 0) lp_jit26_detach();
                g_expecting_trap = 0;
                sigaction(SIGTRAP, &old_trap, NULL);
                return 0;
            }
            snprintf(err, errlen,
                     "StikDebug prepared an RX region at %p but vm_remap/"
                     "vm_protect for the writable alias failed (kr=%d)",
                     rx, (int)kr);
            sigaction(SIGTRAP, &old_trap, NULL);
            return -1;
        }
        sigaction(SIGTRAP, &old_trap, NULL);
        /* Fall through to mprotect path (pre-TXM debugged). */
    }
#endif

    /* 3. Pre-TXM debugged: mmap RW now, mprotect RX after writing. */
    {
        void *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p != MAP_FAILED) {
            g_rx = g_rw = (unsigned char *)p;
            g_region_sz = size;
            g_method = LP_M_MPROTECT;
            return 0;
        }
    }
    snprintf(err, errlen,
             "could not obtain executable memory by any method "
             "(csops=0x%08x). If StikDebug launched the app, make sure the "
             "universal.js script is selected for LinuxPad.", cs);
    return -1;
}

lp_result lp_run_guest(const char *elf_path) {
    lp_result r;
    memset(&r, 0, sizeof r);
    g_out = (sbuf){0}; g_log = (sbuf){0};
    g_exit_code = 0; g_guest_signal = 0;
    g_crumb_region = g_crumb_bias = g_crumb_lo = g_crumb_entry = 0;
    g_last_syscall_nr = -1; g_syscall_count = 0;
    g_last_fault_pc = g_last_fault_lr = g_last_fault_sp = 0;
    g_last_fault_addr = 0; g_last_fault_instr = 0;
    snprintf(g_smoke_result, sizeof g_smoke_result, "smoke: not run");
    g_guest_tpidr = 0; g_tpidr_sites = 0; g_last_fault_tpidr_raw = 0;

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
    size_t tramp_sz = ((size_t)svc_total * TRAMP_SZ +
                       (size_t)tpidr_total * LP_TPIDR_TRAMP_SZ +
                       PAGE_SZ - 1) & ~(size_t)(PAGE_SZ - 1);
    size_t region_sz = image_sz + tramp_sz + PAGE_SZ; /* + smoke page */

    if (lp_acquire_region(region_sz, r.error, sizeof r.error) != 0) {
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
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
    {
        size_t smoke_off = image_sz + tramp_sz;
        unsigned char *smoke_rw = g_rw + smoke_off;
        uint64_t smoke_rx = (uint64_t)(uintptr_t)(g_rx + smoke_off);
#ifdef __APPLE__
        if (g_method == LP_M_MAP_JIT) lp_jit_write_protect(0);
        if (g_method == LP_M_MPROTECT)
            mprotect(g_rx, g_region_sz, PROT_READ | PROT_WRITE);
#endif
        memset(smoke_rw, 0, PAGE_SZ);
        lp_build_smoke(smoke_rw, smoke_rx,
                       (uint64_t)(uintptr_t)&lp_shim_entry);
#ifdef __APPLE__
        if (g_method == LP_M_MAP_JIT) lp_jit_write_protect(1);
        if (g_method == LP_M_MPROTECT)
            mprotect(g_rx, g_region_sz, PROT_READ | PROT_EXEC);
        sys_icache_invalidate(g_rx + smoke_off, PAGE_SZ);
#endif
        unsigned char *sstack = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        struct sigaction ssa, sold_ill, sold_segv, sold_bus;
        memset(&ssa, 0, sizeof ssa);
        ssa.sa_sigaction = guest_signal_handler;
        ssa.sa_flags = SA_SIGINFO;
        sigemptyset(&ssa.sa_mask);
        sigaction(SIGILL, &ssa, &sold_ill);
        sigaction(SIGSEGV, &ssa, &sold_segv);
        sigaction(SIGBUS, &ssa, &sold_bus);
        g_emulated_faults = 0;
        g_last_fault_pc = g_last_fault_lr = g_last_fault_sp = 0;
        g_last_fault_addr = 0; g_last_fault_instr = 0;
        int sjump = sigsetjmp(g_exit_jmp, 1);
        if (sjump == 0) {
            g_guest_active = 1;
            lp_enter_guest((void *)(uintptr_t)smoke_rx,
                           sstack + 65536);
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
        sigaction(SIGILL, &sold_ill, NULL);
        sigaction(SIGSEGV, &sold_segv, NULL);
        sigaction(SIGBUS, &sold_bus, NULL);
        if (sstack != MAP_FAILED) munmap(sstack, 65536);
        /* Smoke output/log/syscall counts must not pollute the guest's. */
        free(g_out.buf); free(g_log.buf);
        g_out = (sbuf){0}; g_log = (sbuf){0};
        g_exit_code = 0; g_guest_signal = 0;
        g_last_syscall_nr = -1; g_syscall_count = 0; g_guest_tpidr = 0;
        if (strncmp(g_smoke_result, "smoke: PASS", 11) != 0) {
            snprintf(r.error, sizeof r.error,
                     "smoke guest failed, musl guest not attempted: %s",
                     g_smoke_result);
            free(elf);
            goto done;
        }
    }
#else
    snprintf(g_smoke_result, sizeof g_smoke_result,
             "smoke: not run (host build)");
#endif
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
    static unsigned char *heap;
    if (!heap) heap = mmap(NULL, HEAP_SZ, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (heap == MAP_FAILED) {
        snprintf(r.error, sizeof r.error, "heap mmap failed: %s", strerror(errno));
        free(elf);
        goto done;
    }
    g_heap_base = (uintptr_t)heap;
    g_heap_end = g_heap_base + HEAP_SZ;
    g_brk = g_heap_base;

    /* Patch svc sites -> per-site trampolines.
     * Trampoline: ldr x17, ret_addr; ldr x16, shim_entry; br x16;
     *             .quad ret_addr; .quad shim_entry   (48 bytes w/ pad)
     * Absolute literals solve the +-128MB branch range to host code. */
    unsigned char *tramp = g_rw + image_sz;
    int tramp_idx = 0, tpidr_idx = 0;
    bool patch_ok = true;
    for (int i = 0; i < e_phnum && patch_ok; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1 || !(rd32(ph + 4) & 1)) continue;
        uint64_t va = rd64(ph + 16), filesz = rd64(ph + 32);
        uint32_t *text = (uint32_t *)(uintptr_t)(va + rw_bias);
        for (uint64_t j = 0; j + 4 <= filesz; j += 4) {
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
    struct sigaction sa, old_ill, old_segv, old_bus;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = guest_signal_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGILL, &sa, &old_ill);
    sigaction(SIGSEGV, &sa, &old_segv);
    sigaction(SIGBUS, &sa, &old_bus);

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int jump = sigsetjmp(g_exit_jmp, 1);
    if (jump == 0) {
        g_guest_active = 1;
        lp_enter_guest((void *)(uintptr_t)(e_entry + bias), (void *)sp);
        /* Guest should exit via shim; returning here is a failure. */
        g_guest_active = 0;
        snprintf(r.error, sizeof r.error, "guest returned without calling exit");
    } else if (jump == 2) {
        r.ok = 1;
        r.exit_code = g_exit_code;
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
    clock_gettime(CLOCK_MONOTONIC, &t1);
    r.seconds = (double)(t1.tv_sec - t0.tv_sec) +
                (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    sigaction(SIGILL, &old_ill, NULL);
    sigaction(SIGSEGV, &old_segv, NULL);
    sigaction(SIGBUS, &old_bus, NULL);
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
             "tpidr_sites=%d guest_tpidr=0x%lx raw_tpidr=0x%lx",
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
             g_tpidr_sites, (unsigned long)g_guest_tpidr,
             (unsigned long)g_last_fault_tpidr_raw);
    r.output = g_out.buf ? g_out.buf : strdup("");
    r.syscall_log = g_log.buf ? g_log.buf : strdup("");
    return r;
}
