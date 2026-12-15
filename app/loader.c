#include "loader.h"
#include "../guest/bench.h"

#include <errno.h>
#include <setjmp.h>
#include <signal.h>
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

uint64_t lp_native_bench(void) { return lp_bench_run(); }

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
    default: return "?";
    }
}

long lp_shim(long a0, long a1, long a2, long a3, long a4, long a5, long nr) {
    (void)a3; (void)a4; (void)a5;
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
        /* Gate 1: guest region is already RWX under MAP_JIT; musl uses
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

/* ---------- ELF loading ---------- */
typedef struct {
    uint32_t p_type, p_flags;
    uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} Elf64_Phdr;

static uint16_t rd16(const unsigned char *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const unsigned char *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static void guest_signal_handler(int sig) {
    if (g_guest_active) {
        g_guest_signal = sig;
        siglongjmp(g_exit_jmp, 3);
    }
    signal(sig, SIG_DFL);
    raise(sig);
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
#define TRAMP_SZ 48u

lp_result lp_run_guest(const char *elf_path) {
    lp_result r;
    memset(&r, 0, sizeof r);
    g_out = (sbuf){0}; g_log = (sbuf){0};
    g_exit_code = 0; g_guest_signal = 0;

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
    if (e_machine != 183 /* EM_AARCH64 */ || (e_type != 2 && e_type != 3)) {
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
    size_t tramp_sz = ((size_t)svc_total * TRAMP_SZ + PAGE_SZ - 1) & ~(size_t)(PAGE_SZ - 1);
    size_t region_sz = image_sz + tramp_sz + HEAP_SZ;

    int map_flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef __APPLE__
    map_flags |= MAP_JIT;
#endif
    unsigned char *region = mmap(NULL, region_sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                                 map_flags, -1, 0);
    if (region == MAP_FAILED) {
        snprintf(r.error, sizeof r.error,
                 "JIT executable mapping refused (%s). Enable JIT for LinuxPad "
                 "(StikDebug) and try again; without JIT the guest cannot run natively.",
                 strerror(errno));
        free(elf);
        goto done;
    }
#ifdef __APPLE__
    lp_jit_write_protect(0); /* writable */
#endif
    uintptr_t bias = (uintptr_t)region - (uintptr_t)lo;

    for (int i = 0; i < e_phnum; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1) continue;
        uint64_t off = rd64(ph + 8), va = rd64(ph + 16);
        uint64_t filesz = rd64(ph + 32), memsz = rd64(ph + 40);
        unsigned char *dst = (unsigned char *)(uintptr_t)(va + bias);
        memcpy(dst, elf + off, (size_t)filesz);
        if (memsz > filesz) memset(dst + filesz, 0, (size_t)(memsz - filesz));
    }

    g_heap_base = (uintptr_t)region + image_sz + tramp_sz;
    g_heap_end = g_heap_base + HEAP_SZ;
    g_brk = g_heap_base;

    /* Patch svc sites -> per-site trampolines.
     * Trampoline: ldr x17, ret_addr; ldr x16, shim_entry; br x16;
     *             .quad ret_addr; .quad shim_entry   (48 bytes w/ pad)
     * Absolute literals solve the +-128MB branch range to host code. */
    unsigned char *tramp = region + image_sz;
    int tramp_idx = 0;
    bool patch_ok = true;
    for (int i = 0; i < e_phnum && patch_ok; i++) {
        const unsigned char *ph = elf + e_phoff + (size_t)i * e_phentsize;
        if (rd32(ph) != 1 || !(rd32(ph + 4) & 1)) continue;
        uint64_t va = rd64(ph + 16), filesz = rd64(ph + 32);
        uint32_t *text = (uint32_t *)(uintptr_t)(va + bias);
        for (uint64_t j = 0; j + 4 <= filesz; j += 4) {
            if (text[j / 4] != LP_SVC_ENCODING) continue;
            uint64_t site = va + bias + j;
            unsigned char *stub = tramp + (size_t)tramp_idx * TRAMP_SZ;
            uint32_t *sw = (uint32_t *)stub;
            sw[0] = 0x58000071u; /* ldr x17, [pc, #12] -> ret_addr literal */
            sw[1] = 0x58000090u; /* ldr x16, [pc, #16] -> shim_entry literal */
            sw[2] = 0xd61f0200u; /* br x16 */
            uint64_t ret_addr = site + 4;
            uint64_t entry_addr = 0;
#if defined(__aarch64__) && !defined(LP_HOST_TEST)
            entry_addr = (uint64_t)(uintptr_t)&lp_shim_entry;
#endif
            memcpy(stub + 12, &ret_addr, 8);
            memcpy(stub + 20, &entry_addr, 8);
            memset(stub + 28, 0, TRAMP_SZ - 28);
            uint32_t b = lp_encode_b(site, (uint64_t)(uintptr_t)stub);
            if (!b) { patch_ok = false; break; }
            text[j / 4] = b;
            tramp_idx++;
        }
    }
    free(elf);
    if (!patch_ok) {
        snprintf(r.error, sizeof r.error, "svc trampoline out of branch range");
        munmap(region, region_sz);
        goto done;
    }

    /* Guest stack with Linux entry layout. */
    unsigned char *stack = mmap(NULL, STACK_SZ, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        snprintf(r.error, sizeof r.error, "stack mmap failed: %s", strerror(errno));
        munmap(region, region_sz);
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
    /* AT_PHDR: phdrs are inside first PT_LOAD at e_phoff from image lo. */
    words[w++] = 3;  words[w++] = (uint64_t)(lo + bias + e_phoff); /* AT_PHDR */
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
    lp_jit_write_protect(1); /* executable, not writable */
    sys_icache_invalidate(region, region_sz);
#endif

#if defined(__aarch64__) && !defined(LP_HOST_TEST)
    struct sigaction sa, old_ill, old_segv, old_bus;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = guest_signal_handler;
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
                 "guest trapped with signal %d (%s). Possible causes: TPIDR_EL0 "
                 "access refused, bad guest pointer, or unpatched svc.",
                 (int)g_guest_signal, strsignal((int)g_guest_signal));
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
    munmap(region, region_sz);
done:
    r.output = g_out.buf ? g_out.buf : strdup("");
    r.syscall_log = g_log.buf ? g_log.buf : strdup("");
    return r;
}
