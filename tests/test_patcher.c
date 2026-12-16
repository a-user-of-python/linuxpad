/* Host unit tests for Gate 1+2 patcher, shim dispatch, VFS, decoder.
 * Runs on any host (x86_64 Linux CI/dev): does NOT enter guest code.
 * Usage: test_patcher path/to/guest.elf */
#include "../app/loader.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures = 0;
#define CHECK(cond, msg) do { \
    if (cond) { printf("ok: %s\n", msg); } \
    else { printf("FAIL: %s\n", msg); failures++; } \
} while (0)

int main(int argc, char **argv) {
    /* Branch encoding */
    CHECK(lp_encode_b(0x1000, 0x1000) == 0x14000000u, "b +0 encoding");
    CHECK(lp_encode_b(0x1000, 0x1004) == 0x14000001u, "b +4 encoding");
    CHECK(lp_encode_b(0x1004, 0x1000) == 0x17ffffffu, "b -4 encoding");
    CHECK(lp_encode_b(0, 0x10000000) == 0, "b out of range rejected");
    CHECK(lp_encode_b(0x1000, 0x1002) == 0, "b unaligned rejected");

    /* svc scan on synthetic buffer */
    uint32_t buf[8] = {0xd65f03c0, LP_SVC_ENCODING, 0x91000000, LP_SVC_ENCODING,
                       0xd4000002 /* svc #1: must NOT match */, 0, 0, LP_SVC_ENCODING};
    uint64_t hits[8];
    int n = lp_scan_svc(buf, sizeof buf, 0x400000, hits, 8);
    CHECK(n == 3, "scan finds exactly svc #0 sites");
    CHECK(hits[0] == 0x400004 && hits[1] == 0x40000c && hits[2] == 0x40001c,
          "scan reports correct VAs");

    /* Shim dispatch: write/clock/unknown/exit-adjacent paths.
     * (exit longjmps, tested implicitly by not calling it here.) */
    const char *msg = "shim-write-test";
    long w = lp_shim(1, (long)(uintptr_t)msg, (long)strlen(msg), 0, 0, 0, 64);
    CHECK(w == (long)strlen(msg), "shim write returns byte count");
    long bad = lp_shim(9, (long)(uintptr_t)msg, 1, 0, 0, 0, 64);
    CHECK(bad == -9, "shim write bad fd -> -EBADF");
    long ts[2] = {0, 0};
    long c = lp_shim(1, (long)(uintptr_t)ts, 0, 0, 0, 0, 113);
    CHECK(c == 0 && ts[0] > 0, "shim clock_gettime fills timespec");
    long unk = lp_shim(0, 0, 0, 0, 0, 0, 9999);
    CHECK(unk == -38, "shim unknown syscall -> -ENOSYS (not faked)");
    long pid = lp_shim(0, 0, 0, 0, 0, 0, 172);
    CHECK(pid == 1, "shim getpid");

    /* Real guest ELF: static, aarch64, svc sites present, no x18 claim
     * is verified separately by disassembly in CI. */
    if (argc > 1) {
        FILE *f = fopen(argv[1], "rb");
        CHECK(f != NULL, "guest ELF opens");
        if (f) {
            fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
            unsigned char *elf = malloc((size_t)sz);
            CHECK(fread(elf, 1, (size_t)sz, f) == (size_t)sz, "guest ELF reads");
            fclose(f);
            CHECK(memcmp(elf, "\x7f""ELF", 4) == 0 && elf[4] == 2, "guest ELF64");
            uint16_t machine; memcpy(&machine, elf + 18, 2);
            CHECK(machine == 183, "guest machine is aarch64");
            uint16_t etype; memcpy(&etype, elf + 16, 2);
            CHECK(etype == 3, "guest is ET_DYN/PIE (ET_EXEC segfaulted on device in v0.1.1)");
            uint64_t phoff; memcpy(&phoff, elf + 32, 8);
            uint16_t phentsize, phnum;
            memcpy(&phentsize, elf + 54, 2); memcpy(&phnum, elf + 56, 2);
            int interp = 0, svc = 0;
            for (int i = 0; i < phnum; i++) {
                const unsigned char *ph = elf + phoff + (size_t)i * phentsize;
                uint32_t type, flags; memcpy(&type, ph, 4); memcpy(&flags, ph + 4, 4);
                if (type == 3) interp = 1; /* PT_INTERP */
                if (type == 1 && (flags & 1)) {
                    uint64_t off, va, filesz;
                    memcpy(&off, ph + 8, 8); memcpy(&va, ph + 16, 8);
                    memcpy(&filesz, ph + 32, 8);
                    svc += lp_scan_svc((const uint32_t *)(elf + off),
                                       (size_t)filesz, va, NULL, 0);
                }
            }
            CHECK(interp == 0, "guest has no PT_INTERP (static)");
            printf("info: guest svc sites = %d\n", svc);
            CHECK(svc > 0 && svc < 200, "guest svc site count sane");
            free(elf);
        }
    }

    /* Fault-emulation decoder: fake RX region backed by a RW buffer at a
     * different address (alias_delta), like the TXM split mapping. */
    {
        static unsigned char backing[4096];
        uint64_t rx = 0x100000000ull;
        int64_t delta = (int64_t)((uintptr_t)backing - (uintptr_t)rx);
        lp_regs r; memset(&r, 0, sizeof r);
        r.pc = rx + 0x100;
        /* str x1, [x2, #16] : size=3,opc=0,imm12=2 (16/8),Rn=2,Rt=1 */
        r.x[1] = 0x1122334455667788ull; r.x[2] = rx + 0x200;
        uint32_t strx = 0xf9000000u | (2u << 10) | (2u << 5) | 1u;
        CHECK(lp_emulate_fault(strx, &r, rx, sizeof backing, delta) == 1,
              "emulate str x1,[x2,#16]");
        uint64_t stored; memcpy(&stored, backing + 0x210, 8);
        CHECK(stored == 0x1122334455667788ull, "str wrote through alias");
        /* ldr x3, [x2, #16] */
        uint32_t ldrx = 0xf9400000u | (2u << 10) | (2u << 5) | 3u;
        r.x[3] = 0;
        CHECK(lp_emulate_fault(ldrx, &r, rx, sizeof backing, delta) == 1 &&
              r.x[3] == 0x1122334455667788ull, "emulate ldr x3,[x2,#16]");
        /* strb w4, [x2, #0x20]; ldrb w5, [x2, #0x20] */
        r.x[4] = 0xab;
        uint32_t strb = 0x39000000u | (0x20u << 10) | (2u << 5) | 4u;
        uint32_t ldrb = 0x39400000u | (0x20u << 10) | (2u << 5) | 5u;
        CHECK(lp_emulate_fault(strb, &r, rx, sizeof backing, delta) == 1 &&
              lp_emulate_fault(ldrb, &r, rx, sizeof backing, delta) == 1 &&
              r.x[5] == 0xab, "emulate strb/ldrb");
        /* stur x6, [x2, #-8] (unscaled, idx=00) */
        r.x[6] = 0xdeadbeefull;
        uint32_t stur = 0xf8000000u | ((uint32_t)(-8 & 0x1ff) << 12) | (2u << 5) | 6u;
        CHECK(lp_emulate_fault(stur, &r, rx, sizeof backing, delta) == 1,
              "emulate stur x6,[x2,#-8]");
        memcpy(&stored, backing + 0x1f8, 8);
        CHECK(stored == 0xdeadbeefull, "stur wrote through alias");
        /* stp x7, x8, [x2, #0x30] signed offset; ldp x9, x10, [x2, #0x30] */
        r.x[7] = 111; r.x[8] = 222;
        uint32_t stp = 0xa9000000u | ((0x30u / 8) << 15) | (8u << 10) | (2u << 5) | 7u;
        uint32_t ldp = 0xa9400000u | ((0x30u / 8) << 15) | (10u << 10) | (2u << 5) | 9u;
        CHECK(lp_emulate_fault(stp, &r, rx, sizeof backing, delta) == 1 &&
              lp_emulate_fault(ldp, &r, rx, sizeof backing, delta) == 1 &&
              r.x[9] == 111 && r.x[10] == 222, "emulate stp/ldp pair");
        /* str x1, [x2, x11] register offset */
        r.x[11] = 0x40;
        uint32_t strreg = 0xf8206800u | (11u << 16) | (2u << 5) | 1u;
        memset(backing + 0x240, 0, 8);
        CHECK(lp_emulate_fault(strreg, &r, rx, sizeof backing, delta) == 1,
              "emulate str register offset");
        memcpy(&stored, backing + 0x240, 8);
        CHECK(stored == 0x1122334455667788ull,
              "str register offset (odd Rm) wrote value, not LSE RMW");
        /* v0.2.1 regression: Rt=31 is xzr/wzr (zero), NOT sp. ld.so
         * zeroes rtld/malloc globals with str/stp xzr; the emulator
         * wrote the guest stack pointer instead, corrupting state. */
        r.sp = 0x11508f9b0ull; r.x[2] = rx + 0x200;
        memset(backing + 0x210, 0xff, 32);
        uint32_t str_xzr = 0xf9000000u | (2u << 10) | (2u << 5) | 31u;
        CHECK(lp_emulate_fault(str_xzr, &r, rx, sizeof backing, delta) == 1,
              "emulate str xzr,[x2,#16]");
        memcpy(&stored, backing + 0x210, 8);
        CHECK(stored == 0, "str xzr wrote zero, not sp");
        uint32_t str_wzr = 0xb9000000u | (4u << 10) | (2u << 5) | 31u;
        CHECK(lp_emulate_fault(str_wzr, &r, rx, sizeof backing, delta) == 1,
              "emulate str wzr,[x2,#16]");
        memcpy(&stored, backing + 0x210, 8);
        CHECK((stored & 0xffffffffull) == 0, "str wzr wrote zero, not sp");
        memset(backing + 0x230, 0xff, 16);
        uint32_t stp_xzr = 0xa9000000u | ((0x30u / 8) << 15) | (31u << 10) | (2u << 5) | 31u;
        CHECK(lp_emulate_fault(stp_xzr, &r, rx, sizeof backing, delta) == 1,
              "emulate stp xzr,xzr,[x2,#0x30]");
        uint64_t pair0, pair1;
        memcpy(&pair0, backing + 0x230, 8); memcpy(&pair1, backing + 0x238, 8);
        CHECK(pair0 == 0 && pair1 == 0, "stp xzr,xzr wrote zeros, not sp");
        /* register offset Rm=31 is xzr: str x1,[x2,xzr] -> [x2] */
        memset(backing + 0x200, 0, 8);
        uint32_t str_reg_xzr = 0xf8206800u | (31u << 16) | (2u << 5) | 1u;
        CHECK(lp_emulate_fault(str_reg_xzr, &r, rx, sizeof backing, delta) == 1,
              "emulate str x1,[x2,xzr]");
        memcpy(&stored, backing + 0x200, 8);
        CHECK(stored == 0x1122334455667788ull,
              "register-offset xzr added zero, not sp");
        /* stxr w12, xzr, [x2] : size=3,exclusive store,Rs=12,Rn=2,Rt=31 */
        memset(backing + 0x200, 0xff, 8);
        uint32_t stxr_xzr = 0xc8007c00u | (12u << 16) | (2u << 5) | 31u;
        CHECK(lp_emulate_fault(stxr_xzr, &r, rx, sizeof backing, delta) == 1 &&
              r.x[12] == 0, "emulate stxr w12,xzr,[x2] succeeds");
        memcpy(&stored, backing + 0x200, 8);
        CHECK(stored == 0, "stxr xzr wrote zero, not sp");
        /* out-of-region and unsupported forms are refused, not faked */
        r.x[2] = rx + 0x8000;
        CHECK(lp_emulate_fault(strx, &r, rx, sizeof backing, delta) == 0,
              "emulate refuses out-of-region address");
        CHECK(lp_emulate_fault(0xd65f03c0u /* ret */, &r, rx,
                               sizeof backing, delta) == 0,
              "emulate refuses non-load/store instruction");
        /* diagnostics string renders */
        char diag[1024];
        lp_jit_diagnostics(diag, sizeof diag);
        CHECK(strstr(diag, "csops status:") != NULL &&
              strstr(diag, "CS_DEBUGGED:") != NULL,
              "jit diagnostics renders csops + CS_DEBUGGED");
    }

    /* Trampoline builder: aligned literals, correct encodings. */
    {
        unsigned char stub[LP_TRAMP_SZ];
        int used = lp_build_trampoline(stub, 0x1122334455667788ull,
                                       0x99aabbccddeeff00ull);
        uint32_t w0, w1, w2;
        memcpy(&w0, stub, 4); memcpy(&w1, stub + 4, 4); memcpy(&w2, stub + 8, 4);
        uint64_t lit_ret, lit_shim;
        memcpy(&lit_ret, stub + 16, 8); memcpy(&lit_shim, stub + 24, 8);
        CHECK(used == 32 && w0 == 0x58000091u && w1 == 0x580000b0u &&
              w2 == 0xd61f0200u, "trampoline encodings (ldr/ldr/br)");
        CHECK(lit_ret == 0x1122334455667788ull &&
              lit_shim == 0x99aabbccddeeff00ull,
              "trampoline literals at 8-aligned +16/+24");
    }
    /* Smoke builder: encodings + literal targets + message. */
    {
        unsigned char smoke[256];
        memset(smoke, 0, sizeof smoke);
        size_t used = lp_build_smoke(smoke, 0x100000000ull, 0x200000000ull);
        uint32_t first, svc_free = 1;
        memcpy(&first, smoke, 4);
        for (size_t i = 0; i + 4 <= 0x38; i += 4) {
            uint32_t w; memcpy(&w, smoke + i, 4);
            if (w == LP_SVC_ENCODING) svc_free = 0;
        }
        uint64_t ret1, shim, ret2;
        memcpy(&ret1, smoke + 0x48, 8);
        memcpy(&shim, smoke + 0x50, 8);
        memcpy(&ret2, smoke + 0x58, 8);
        CHECK(used == 0x60 && first == 0xd2800020u && svc_free,
              "smoke guest encodings, no svc (shim via literal)");
        CHECK(ret1 == 0x10000001cull && ret2 == 0x100000030ull &&
              shim == 0x200000000ull &&
              memcmp(smoke + 0x38, "smoke-ok\n", 9) == 0,
              "smoke literals point at ret1/ret2/shim, message present");
    }

    /* TPIDR virtualization trampolines (v0.1.3 device fault). */
    {
        unsigned char stub[LP_TPIDR_TRAMP_SZ];
        uint32_t w[12]; uint64_t lit;
        int used = lp_build_tpidr_trampoline(stub, 0x100000, 0x100100,
                                             0x200000, 0xd53bd041u /* mrs x1 */);
        memcpy(w, stub, sizeof w); memcpy(&lit, stub + 32, 8);
        CHECK(used == 48 && w[0] == 0x58000101u && w[1] == 0xf9400021u &&
              w[2] == lp_encode_b(0x100008, 0x100100) && lit == 0x200000,
              "mrs tpidr trampoline encodings + cell literal");
        used = lp_build_tpidr_trampoline(stub, 0x100000, 0x100100,
                                         0x200000, 0xd51bd040u /* msr x0 */);
        memcpy(w, stub, sizeof w); memcpy(&lit, stub + 32, 8);
        CHECK(used == 48 && w[0] == 0xf81f0ff0u && w[1] == 0x580000f0u &&
              w[2] == 0xf9000200u && w[3] == 0xf84107f0u &&
              w[4] == lp_encode_b(0x100010, 0x100100) && lit == 0x200000,
              "msr tpidr trampoline encodings + cell literal");
        CHECK(lp_is_tpidr(0xd53bd040u) == 1 && lp_is_tpidr(0xd51bd05fu) == 2 &&
              lp_is_tpidr(0xd53bd060u) == 0 && lp_is_tpidr(0xd65f03c0u) == 0,
              "tpidr site classifier exact");
        /* writev shim: two iovecs appended, total returned */
        struct { const char *base; size_t len; } iov[2] =
            {{"ab", 2}, {"cde", 3}};
        long wv = lp_shim(1, (long)(uintptr_t)iov, 2, 0, 0, 0, 66);
        CHECK(wv == 5, "shim writev returns total bytes");
        long ma = lp_shim(0, 0, 0, 0, 0, 0, 233);
        CHECK(ma == 0, "shim madvise returns 0");
    }

    /* Gate 2: VFS translation + normalization (rootfs passed as argv[2],
     * or a synthetic root when absent). */
    {
        const char *root = argc > 2 ? argv[2] : "rootfs";
        lp_vfs_set_root(root);
        char out[1200], norm[1024];
        CHECK(lp_vfs_normalize("/usr/../etc/os-release", norm, sizeof norm) == 0 &&
              strcmp(norm, "/etc/os-release") == 0,
              "vfs normalize resolves .. lexically");
        CHECK(lp_vfs_normalize("/../../etc/passwd", norm, sizeof norm) == 0 &&
              strcmp(norm, "/etc/passwd") == 0,
              "vfs normalize cannot escape root");
        CHECK(lp_vfs_normalize("hello.txt", norm, sizeof norm) == 0 &&
              strcmp(norm, "/hello.txt") == 0,
              "vfs normalize relative against cwd /");
        CHECK(lp_vfs_translate("/usr/bin/ls", out, sizeof out) == 0 &&
              strstr(out, "/usr/bin/ls") != NULL,
              "vfs translate /usr/bin/ls");
        if (argc > 2) {
            FILE *f = fopen(out, "rb");
            CHECK(f != NULL, "vfs translated ls exists in rootfs");
            if (f) fclose(f);
            CHECK(lp_vfs_translate("/lib64/libc.so.6", out, sizeof out) == 0 &&
                  strstr(out, "/usr/lib64/libc.so.6") != NULL,
                  "vfs /lib64 falls back to /usr/lib64");
            CHECK(lp_vfs_translate("/lib/ld-linux-aarch64.so.1", out,
                                   sizeof out) == 0 &&
                  strstr(out, "/lib/ld-linux-aarch64.so.1") != NULL,
                  "vfs ld.so found at /lib");
            CHECK(lp_vfs_translate("/bin/echo", out, sizeof out) == 0 &&
                  strstr(out, "/usr/bin/echo") != NULL,
                  "vfs /bin falls back to /usr/bin");
            /* Rootfs binaries: dynamic glibc aarch64 with PT_INTERP. */
            const char *bins[] = {"ls", "cat", "echo", "uname", "env",
                                  "id", "wc", "head", "sort", "pwd", "true"};
            for (size_t bi = 0; bi < sizeof bins / sizeof bins[0]; bi++) {
                char path[1200];
                snprintf(path, sizeof path, "%s/usr/bin/%s", root, bins[bi]);
                FILE *bf = fopen(path, "rb");
                if (!bf) { CHECK(0, "rootfs binary exists"); continue; }
                unsigned char hdr[64];
                size_t rd = fread(hdr, 1, sizeof hdr, bf);
                fclose(bf);
                uint16_t machine, etype;
                memcpy(&machine, hdr + 18, 2);
                memcpy(&etype, hdr + 16, 2);
                if (!(rd == sizeof hdr && memcmp(hdr, "\x7f" "ELF", 4) == 0 &&
                      machine == 183 && etype == 3)) {
                    printf("FAIL: rootfs %s is aarch64 ET_DYN\n", bins[bi]);
                    failures++;
                }
            }
            printf("ok: rootfs coreutils are aarch64 ET_DYN (11 binaries)\n");
            /* libc svc/TPIDR site counts sane for trampoline sizing. */
            char path[1200];
            snprintf(path, sizeof path, "%s/usr/lib64/libc.so.6", root);
            FILE *lf = fopen(path, "rb");
            CHECK(lf != NULL, "rootfs libc opens");
            if (lf) {
                fseek(lf, 0, SEEK_END); long sz = ftell(lf);
                fseek(lf, 0, SEEK_SET);
                unsigned char *elf = malloc((size_t)sz);
                if (fread(elf, 1, (size_t)sz, lf) == (size_t)sz) {
                    uint64_t phoff; memcpy(&phoff, elf + 32, 8);
                    uint16_t phentsize, phnum;
                    memcpy(&phentsize, elf + 54, 2);
                    memcpy(&phnum, elf + 56, 2);
                    int svc = 0, tpidr = 0;
                    for (int i = 0; i < phnum; i++) {
                        const unsigned char *ph =
                            elf + phoff + (size_t)i * phentsize;
                        uint32_t type, flags;
                        memcpy(&type, ph, 4); memcpy(&flags, ph + 4, 4);
                        if (type == 1 && (flags & 1)) {
                            uint64_t off, va, filesz;
                            memcpy(&off, ph + 8, 8);
                            memcpy(&va, ph + 16, 8);
                            memcpy(&filesz, ph + 32, 8);
                            svc += lp_scan_svc(
                                (const uint32_t *)(elf + off),
                                (size_t)filesz, va, NULL, 0);
                            const uint32_t *text =
                                (const uint32_t *)(elf + off);
                            for (uint64_t j = 0; j + 4 <= filesz; j += 4)
                                if (lp_is_tpidr(text[j / 4])) tpidr++;
                        }
                    }
                    printf("info: libc svc sites = %d, tpidr sites = %d\n",
                           svc, tpidr);
                    CHECK(svc > 100 && svc < 2000, "libc svc count sane");
                    CHECK(tpidr > 100 && tpidr < 5000,
                          "libc tpidr count sane");
                }
                free(elf);
                fclose(lf);
            }
        }
        /* dirent64 encoding */
        unsigned char dbuf[64];
        size_t rl = lp_encode_dirent64(dbuf, sizeof dbuf, 42, 7, 8, "ls");
        uint64_t ino, off; uint16_t reclen;
        memcpy(&ino, dbuf, 8); memcpy(&off, dbuf + 8, 8);
        memcpy(&reclen, dbuf + 16, 2);
        CHECK(rl == 24 && reclen == 24 && ino == 42 && off == 7 &&
              dbuf[18] == 8 && strcmp((char *)dbuf + 19, "ls") == 0,
              "dirent64 record encoding");
        CHECK(lp_encode_dirent64(dbuf, 16, 1, 1, 8, "longname") == 0,
              "dirent64 refuses too-small buffer");
    }

    /* Gate 2: atomic + FP fault emulation (encodings from
     * clang -march=armv8-a+lse / llvm-objdump). */
    {
        static unsigned char backing[4096];
        uint64_t rx = 0x100000000ull;
        int64_t delta = (int64_t)((uintptr_t)backing - (uintptr_t)rx);
        lp_regs r; memset(&r, 0, sizeof r);
        r.pc = rx + 0x100;
        uint64_t stored;
        /* ldxr x0,[x1] / stxr w2,x0,[x1] */
        memset(backing, 0, sizeof backing);
        uint64_t init = 0x1122334455667788ull;
        memcpy(backing + 0x200, &init, 8);
        r.x[1] = rx + 0x200; r.x[0] = 0; r.x[2] = 99;
        CHECK(lp_emulate_fault(0xc85f7c20u, &r, rx, sizeof backing, delta) == 1 &&
              r.x[0] == init, "emulate ldxr");
        r.x[0] = 0xdeadbeefull;
        CHECK(lp_emulate_fault(0xc8027c20u, &r, rx, sizeof backing, delta) == 1 &&
              r.x[2] == 0, "emulate stxr succeeds (single-threaded)");
        memcpy(&stored, backing + 0x200, 8);
        CHECK(stored == 0xdeadbeefull, "stxr wrote through alias");
        /* ldar x0,[x1] / stlr x0,[x1] */
        r.x[0] = 0;
        CHECK(lp_emulate_fault(0xc8dffc20u, &r, rx, sizeof backing, delta) == 1 &&
              r.x[0] == 0xdeadbeefull, "emulate ldar");
        r.x[0] = 0xcafeull;
        CHECK(lp_emulate_fault(0xc89ffc20u, &r, rx, sizeof backing, delta) == 1,
              "emulate stlr");
        memcpy(&stored, backing + 0x200, 8);
        CHECK(stored == 0xcafeull, "stlr wrote through alias");
        /* cas x0,x2,[x1]: expected in x0, new in x2, old returned in x0 */
        r.x[0] = 0xcafeull; r.x[2] = 0x1234ull;
        CHECK(lp_emulate_fault(0xc8a07c22u, &r, rx, sizeof backing, delta) == 1 &&
              r.x[0] == 0xcafeull, "emulate cas match returns old");
        memcpy(&stored, backing + 0x200, 8);
        CHECK(stored == 0x1234ull, "cas stored new value");
        r.x[0] = 0x9999ull; r.x[2] = 0x5555ull;
        CHECK(lp_emulate_fault(0xc8a07c22u, &r, rx, sizeof backing, delta) == 1 &&
              r.x[0] == 0x1234ull, "emulate cas mismatch returns current");
        memcpy(&stored, backing + 0x200, 8);
        CHECK(stored == 0x1234ull, "cas mismatch did not store");
        /* ldadd x0,x2,[x1]: old -> x2, mem += x0 */
        r.x[0] = 0x10ull; r.x[2] = 0;
        CHECK(lp_emulate_fault(0xf8200022u, &r, rx, sizeof backing, delta) == 1 &&
              r.x[2] == 0x1234ull, "emulate ldadd returns old");
        memcpy(&stored, backing + 0x200, 8);
        CHECK(stored == 0x1244ull, "ldadd updated memory");
        /* swp x0,x2,[x1] */
        r.x[0] = 0x7777ull;
        CHECK(lp_emulate_fault(0xf8208022u, &r, rx, sizeof backing, delta) == 1 &&
              r.x[2] == 0x1244ull, "emulate swp");
        /* prfm pldl1keep,[x1,#64] is a nop in-region */
        CHECK(lp_emulate_fault(0xf9802020u, &r, rx, sizeof backing, delta) == 1,
              "emulate prfm as nop");
        /* FP: str q0,[x1,#16] / ldr q0,[x1] (16 bytes, opc>=2 form) */
        memset(backing, 0, sizeof backing);
        r.v[0][0] = 0x0123456789abcdefull;
        r.v[0][1] = 0xfedcba9876543210ull;
        CHECK(lp_emulate_fault(0x3d800420u, &r, rx, sizeof backing, delta) == 1,
              "emulate str q0");
        memcpy(&stored, backing + 0x210, 8);
        CHECK(stored == 0x0123456789abcdefull, "str q wrote low half");
        memcpy(&stored, backing + 0x218, 8);
        CHECK(stored == 0xfedcba9876543210ull, "str q wrote high half");
        r.v[0][0] = r.v[0][1] = 0;
        r.x[1] = rx + 0x210;
        CHECK(lp_emulate_fault(0x3dc00020u, &r, rx, sizeof backing, delta) == 1 &&
              r.v[0][0] == 0x0123456789abcdefull &&
              r.v[0][1] == 0xfedcba9876543210ull, "emulate ldr q0");
        /* ldp q0,q1,[x1,#32] / stp q0,q1,[x1,#32] pair sizes */
        r.x[1] = rx + 0x200;
        r.v[0][0] = 11; r.v[0][1] = 12; r.v[1][0] = 21; r.v[1][1] = 22;
        CHECK(lp_emulate_fault(0xad010420u, &r, rx, sizeof backing, delta) == 1,
              "emulate stp q pair");
        r.v[0][0] = r.v[0][1] = r.v[1][0] = r.v[1][1] = 0;
        CHECK(lp_emulate_fault(0xad410420u, &r, rx, sizeof backing, delta) == 1 &&
              r.v[0][0] == 11 && r.v[0][1] == 12 &&
              r.v[1][0] == 21 && r.v[1][1] == 22, "emulate ldp q pair");
        /* shim: getuid/getcwd/clone ENOSYS/futex mismatch */
        uint32_t repl = 0;
        CHECK(lp_patch_sysreg(0xd5380000u, &repl) == 1 && repl == 0xd2800000u,
              "patch mrs MIDR_EL1 -> mov x0,#0");
        CHECK(lp_patch_sysreg(0xd53b2522u, &repl) == 1 && repl == 0xd2800002u,
              "patch mrs GCSPR_EL0 -> mov x2,#0");
        CHECK(lp_patch_sysreg(0xd51ba282u, &repl) == 1 && repl == 0xd503201fu,
              "patch msr POR_EL0 -> nop");
        CHECK(lp_patch_sysreg(0xd53bd040u, &repl) == 0,
              "tpidr site not sysreg-patched");
        /* v0.2.2: dc zva in ld.so memset SIGBUSed on the TXM RX
         * region. Encodings verified vs clang/llvm-objdump
         * (armv9-a+memtag). */
        CHECK(lp_patch_sysreg(0xd53b00e5u, &repl) == 1 &&
              repl == 0xd2800285u,
              "patch mrs DCZID_EL0,x5 -> mov x5,#0x14 (DZP=1)");
        CHECK(lp_patch_sysreg(0xd53bd0aeu, &repl) == 1 &&
              repl == 0xd280000eu,
              "patch mrs TPIDR2_EL0 -> mov x14,#0");
        CHECK(lp_patch_sysreg(0xd51bd0bfu, &repl) == 1 &&
              repl == 0xd503201fu,
              "patch msr TPIDR2_EL0 -> nop");
        CHECK(lp_is_ctr(0xd53b0021u) == 1 && lp_is_ctr(0xd53b00e0u) == 0,
              "classify mrs CTR_EL0 only");
        CHECK(lp_cache_op(0xd50b7423u) == 2, "dc zva,x3 -> emulate");
        CHECK(lp_cache_op(0xd50b7482u) == 2, "dc gzva,x2 -> emulate");
        CHECK(lp_cache_op(0xd50b7b22u) == 1, "dc cvau,x2 -> nop");
        CHECK(lp_cache_op(0xd50b7520u) == 1, "ic ivau,x0 -> nop");
        CHECK(lp_cache_op(0xd50b7a22u) == 1, "dc cvac -> nop");
        CHECK(lp_cache_op(0xd50b7e22u) == 1, "dc civac -> nop");
        CHECK(lp_cache_op(0xd5087622u) == 1, "dc ivac -> nop");
        CHECK(lp_cache_op(0xd50b7462u) == 1, "dc gva (tags) -> nop");
        CHECK(lp_cache_op(0xd508751fu) == 1, "ic iallu -> nop");
        CHECK(lp_cache_op(0xd5033b9fu) == 0, "dsb ish NOT cache-patched");
        CHECK(lp_cache_op(0xd5033fdfu) == 0, "isb NOT cache-patched");
        CHECK(lp_cache_op(0xd53bd040u) == 0, "mrs tpidr NOT cache op");
        CHECK(lp_cache_op(0xd4000001u) == 0, "svc NOT cache op");
        {
            unsigned char stub[LP_ZVA_TRAMP_SZ];
            uint32_t *sw = (uint32_t *)stub;
            uint64_t stub_rx = 0x100000000ull, ret = stub_rx + 0x10000;
            CHECK(lp_build_zva_trampoline(stub, stub_rx, ret,
                                          0xd50b7423u) ==
                  (int)LP_ZVA_TRAMP_SZ, "build zva trampoline");
            CHECK(sw[0] == 0xa9bf47f0u, "zva tramp stp x16,x17,[sp,#-16]!");
            CHECK(sw[1] == 0xaa0303f0u, "zva tramp mov x16,x3");
            CHECK(sw[2] == 0x927ae610u, "zva tramp and x16,#~63");
            CHECK(sw[3] == 0xa9007e1fu && sw[6] == 0xa9037e1fu,
                  "zva tramp stp xzr block stores");
            CHECK(sw[7] == 0xa8c147f0u, "zva tramp ldp x16,x17,[sp],#16");
            CHECK(sw[8] == lp_encode_b(stub_rx + 32, ret),
                  "zva tramp branch back");
            CHECK(lp_build_zva_trampoline(stub, stub_rx, ret,
                                          0xd50b7b22u) == 0,
                  "zva builder refuses dc cvau");
            unsigned char cstub[LP_CONST_TRAMP_SZ];
            uint32_t *cw = (uint32_t *)cstub;
            uint64_t lit = 0;
            CHECK(lp_build_const_trampoline(cstub, stub_rx, ret,
                                            LP_CTR_EL0_VALUE,
                                            0xd53b0021u) ==
                  (int)LP_CONST_TRAMP_SZ, "build CTR const trampoline");
            CHECK(cw[0] == 0x58000101u, "CTR tramp ldr x1,[pc,#32]");
            memcpy(&lit, cstub + 32, 8);
            CHECK(lit == 0x30040004u, "CTR literal IDC/DIC + 64B lines");
        }
        CHECK(lp_shim(0, 0, 0, 0, 0, 0, 174) == 1000, "shim getuid 1000");
        {
            char diag[4096];
            lp_jit_diagnostics(diag, sizeof diag);
            CHECK(strstr(diag, "region acquisition:") != NULL,
                  "diagnostics include region acquisition log");
            CHECK(strstr(diag, "executable region:") != NULL,
                  "diagnostics include executable region method");
            CHECK(strstr(diag, "P_TRACED") != NULL,
                  "diagnostics include live P_TRACED attachment");
            CHECK(lp_jit_traced() >= -1 && lp_jit_traced() <= 1,
                  "lp_jit_traced returns -1/0/1");
            CHECK(strstr(diag, "region ready:") != NULL,
                  "diagnostics include region ready yes/no");
            CHECK(strstr(diag, "acquisition count:") != NULL,
                  "diagnostics include acquisition count");
        }
        char cwd[64];
        long cw = lp_shim((long)(uintptr_t)cwd, sizeof cwd, 0, 0, 0, 0, 17);
        CHECK(cw == 2 && strcmp(cwd, "/") == 0, "shim getcwd /");
        CHECK(lp_shim(0, 0, 0, 0, 0, 0, 220) == -38,
              "shim clone -> -ENOSYS (Gate 3)");
        static uint32_t futex_word = 5;
        CHECK(lp_shim((long)(uintptr_t)&futex_word, 0, 7, 0, 0, 0, 98) == -11,
              "shim futex WAIT mismatch -> -EAGAIN");
        CHECK(lp_shim((long)(uintptr_t)&futex_word, 1, 1, 0, 0, 0, 98) == 0,
              "shim futex WAKE -> 0");
        /* v0.2.4 hang-semantics regressions */
        CHECK(lp_shim((long)(uintptr_t)&futex_word, 9, 5, 0, 0, 0, 98) == -110,
              "shim futex WAIT_BITSET match -> -ETIMEDOUT (not ENOSYS/hang)");
        CHECK(lp_shim((long)(uintptr_t)&futex_word, 10, 1, 0, 0, 0, 98) == 0,
              "shim futex WAKE_BITSET -> 0");
        CHECK(lp_watchdog_seconds() == 10, "watchdog is 10s per command");
        for (int i = 0; i < 50; i++) lp_shim(0, 0, 0, 0, 0, 0, 124);
        CHECK(lp_syscall_repeat_max() >= 50,
              "spin detection counts repeated sched_yield");
        {
            /* clock_nanosleep TIMER_ABSTIME in the past must return
             * immediately, not sleep for epoch seconds. */
            long req[2] = { 1, 0 }; /* 1970 + 1s, absolute */
            struct timespec t0, t1;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            long r = lp_shim(0, 1, (long)(uintptr_t)req, 0, 0, 0, 115);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            double dt = (t1.tv_sec - t0.tv_sec) +
                        (t1.tv_nsec - t0.tv_nsec) / 1e9;
            CHECK(r == 0 && dt < 1.0,
                  "clock_nanosleep abstime past returns immediately");
        }
        {
            /* nanosleep huge request is capped, remainder reported. */
            long req[2] = { 3600, 0 }, rem[2] = { 0, 0 };
            struct timespec t0, t1;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            long r = lp_shim((long)(uintptr_t)req, (long)(uintptr_t)rem,
                             0, 0, 0, 0, 101);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            double dt = (t1.tv_sec - t0.tv_sec) +
                        (t1.tv_nsec - t0.tv_nsec) / 1e9;
            CHECK(r == 0 && dt < 3.0 && rem[0] > 3000,
                  "nanosleep capped at 2s with honest remainder");
        }
        {
            /* ppoll on stdin: EOF readable + HUP, returns at once;
             * ppoll with no fds and NULL timeout must not hang. */
            unsigned char pfd[8] = {0};
            int fd0 = 0; short ev = 1;
            memcpy(pfd, &fd0, 4); memcpy(pfd + 4, &ev, 2);
            long r = lp_shim((long)(uintptr_t)pfd, 1, 0, 0, 0, 0, 73);
            short rev; memcpy(&rev, pfd + 6, 2);
            CHECK(r == 1 && (rev & 0x11) == 0x11,
                  "ppoll stdin -> POLLIN|POLLHUP immediately");
            CHECK(lp_shim(0, 0, 0, 0, 0, 0, 73) == 0,
                  "ppoll no fds NULL timeout -> 0, no hang");
            CHECK(lp_shim(0, 0, 0, 0, 0, 0, 72) == 0,
                  "pselect6 NULL timeout -> 0, no hang");
        }
        {
            unsigned char mask[128] = {0};
            long r = lp_shim(0, sizeof mask, (long)(uintptr_t)mask,
                             0, 0, 0, 123);
            CHECK(r == (long)sizeof mask && mask[0] == 0x01,
                  "sched_getaffinity reports 1 CPU (single-threaded)");
        }
        {
            /* getdents64 with a too-small buffer -> -EINVAL, not 0. */
            const char *root_path = "/";
            long dfd = lp_shim(-100, (long)(uintptr_t)root_path,
                               0, 0, 0, 0, 56);
            CHECK(dfd >= 3, "openat / for getdents test");
            if (dfd >= 3) {
                unsigned char tiny[8];
                CHECK(lp_shim(dfd, (long)(uintptr_t)tiny, sizeof tiny,
                              0, 0, 0, 61) == -22,
                      "getdents64 tiny buffer -> -EINVAL (not 0/hang)");
                unsigned char big[8192];
                long n = lp_shim(dfd, (long)(uintptr_t)big, sizeof big,
                                 0, 0, 0, 61);
                CHECK(n > 0, "getdents64 / returns entries");
                lp_shim(dfd, 0, 0, 0, 0, 0, 57);
            }
        }
        {
            char one = 0;
            CHECK(lp_shim(0, (long)(uintptr_t)&one, 1, 0, 0, 0, 63) == 0,
                  "read stdin -> EOF immediately");
        }
    }
    /* v0.2.8: guest brk patching + spin guard + live status. */
    CHECK(lp_is_brk(0xd4200000u), "brk #0 detected");
    CHECK(lp_is_brk(0xd4200020u), "brk #1 detected");
    CHECK(lp_is_brk(0xd43f0000u), "brk #0xf00d detected");
    CHECK(!lp_is_brk(LP_SVC_ENCODING), "svc is not brk");
    CHECK(!lp_is_brk(0xd65f03c0u), "ret is not brk");
    CHECK(!lp_is_brk(0x91000000u), "add is not brk");
    {
        unsigned char stub[64]; memset(stub, 0, sizeof stub);
        int used = lp_build_trap_trampoline(stub, 0x1122334455667788ull,
                                            0x99aabbccddeeff00ull);
        uint32_t w0, w3; uint64_t site, shim;
        memcpy(&w0, stub, 4); memcpy(&w3, stub + 12, 4);
        memcpy(&site, stub + 24, 8); memcpy(&shim, stub + 32, 8);
        CHECK(used == (int)LP_TRAP_TRAMP_SZ, "trap trampoline size");
        CHECK(w0 == (0xd2820008u | (9998u << 5)), "trap trampoline mov x8,#9998");
        CHECK(w3 == 0xd61f0200u, "trap trampoline br x16");
        CHECK(site == 0x1122334455667788ull && shim == 0x99aabbccddeeff00ull,
              "trap trampoline literals");
    }
    CHECK(!lp_run_timed_out(1.0, 100, 100), "spin guard: normal run ok");
    CHECK(lp_run_timed_out(11.0, 0, 0), "spin guard: wall time");
    CHECK(lp_run_timed_out(1.0, 5000000L, 0), "spin guard: syscall loop");
    CHECK(lp_run_timed_out(1.0, 0, 30000000L), "spin guard: fault loop");
    {
        char st[512]; lp_guest_status(st, sizeof st);
        CHECK(strstr(st, "phase=") && strstr(st, "syscalls="),
              "live guest status string");
    }
    printf(failures ? "FAILURES: %d\n" : "ALL PASS\n", failures);
    return failures ? 1 : 0;
}
