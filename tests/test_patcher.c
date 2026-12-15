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
    printf(failures ? "FAILURES: %d\n" : "ALL PASS\n", failures);
    return failures ? 1 : 0;
}
