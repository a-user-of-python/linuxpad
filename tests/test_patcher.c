/* Host unit tests for Gate 1 patcher + shim dispatch.
 * Runs on any host (x86_64 Linux CI/dev): does NOT enter guest code.
 * Usage: test_patcher path/to/guest.elf */
#include "../app/loader.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
        CHECK(lp_emulate_fault(strreg, &r, rx, sizeof backing, delta) == 1,
              "emulate str register offset");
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
    printf(failures ? "FAILURES: %d\n" : "ALL PASS\n", failures);
    return failures ? 1 : 0;
}
