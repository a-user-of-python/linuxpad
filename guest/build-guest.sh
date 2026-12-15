#!/bin/sh
# Build the Gate 1 guest: static musl aarch64 ELF.
# Uses clang+lld against a musl sysroot from the musl.cc cross toolchain
# (aarch64-linux-musl-cross.tgz from https://musl.cc). Set MUSL_CROSS to
# the extracted toolchain directory. A prebuilt guest.elf is committed so
# CI does not need the toolchain; rebuild only when guest sources change.
# -static-pie is REQUIRED: the loader maps the guest at an arbitrary RX
# base; a non-PIE (ET_EXEC) guest's GOT holds absolute VAs and jumps to
# unrelocated addresses (v0.1.1 device segfault). Static-pie musl
# self-relocates in rcrt1 before main.
# -ffixed-x18: x18 is reserved by Apple's arm64 ABI; guest code must never
# allocate it, so the host's x18 survives guest execution untouched.
set -eu
cd "$(dirname "$0")"
CROSS="${MUSL_CROSS:-/tmp/aarch64-linux-musl-cross}"
GCCDIR="$(echo "$CROSS"/lib/gcc/aarch64-linux-musl/*)"
clang --target=aarch64-linux-musl \
    --sysroot="$CROSS/aarch64-linux-musl" \
    -fuse-ld=lld -O2 -static-pie -ffixed-x18 \
    -B"$GCCDIR" -L"$GCCDIR" \
    -o guest.elf guest_main.c bench.c
echo "built guest.elf"
file guest.elf || true
