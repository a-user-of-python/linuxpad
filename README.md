# LinuxPad

A really fast Linux userspace for iPad, without a jailbreak — built on one
observation: Fedora aarch64 code is already native Apple-silicon
instructions. There is nothing to recompile and nothing to emulate. The
work is making Linux-ABI code survive inside an iOS process:

1. **Executable mapping** — guest code mapped into JIT memory
   (`MAP_JIT`, W^X toggling). Needs JIT enabled (StikDebug); without it
   the app says so plainly instead of falling back to an interpreter.
2. **Syscalls** — every Linux `svc #0` site is patched ahead of time to
   branch (via a per-site trampoline with absolute-address literals) into
   a syscall shim. No signal trapping on the hot path.
3. **x18** — reserved by Apple's arm64 ABI. Guests are built
   `-ffixed-x18`; the host also saves/restores x18 around guest entry.
4. **No real processes** — iOS apps cannot fork/exec. Later gates fake
   processes as threads in one address space (the iSH model), with the
   limits that implies.

Graphics, later: a paravirtual bridge — guest Vulkan ICD serializes
command buffers, host replays them through MoltenVK/Metal
(Venus/gfxstream pattern). Not in Gate 1.

## Gates (kill criteria included)

- **Gate 1 (this release, v0.1)** — static musl hello + compute loop,
  svc-patched, JIT-mapped, measured vs the identical compute compiled
  into the app, median of 3, same session. Pass: guest within ~15% of
  native on compute, clean exit, checksums match. Kill/pause: JIT
  mapping refused, patching corrupts the binary, or compute is nowhere
  near native.
- **Gate 2** — dynamic glibc coreutils: Fedora's ld.so + libc + one
  coreutil. Tests TLS (TPIDR_EL0), stack canary, HWCAP, relocations,
  IFUNCs.
- **Gate 3** — bash + fork/pipelines: tests the fake-process model where
  it is weakest. Only after Gate 3 does "Fedora userspace" mean
  anything, and only then compare against LinuxRunner with JIT on the
  same workload. If LinuxPad cannot beat it clearly, use LinuxRunner.

## What Gate 1 does not prove

- Syscall-heavy speed (the bench loop makes no syscalls; shim cost per
  call is unmeasured until Gate 2/3 workloads).
- glibc, dynamic loading, threading/futex, signals, fork.
- Graphics of any kind.
- That TPIDR_EL0 behaves on iPadOS the way musl expects — Gate 1
  exercises it (musl TLS init + stack canary) and reports traps plainly
  instead of crashing, but the device verdict is the verdict.

Known Gate 1 simplifications, stated plainly: `mprotect` reports success
without changing protections (guest region is already RWX under MAP_JIT);
unknown syscalls return `-ENOSYS` and are logged, never faked;
`getpid`/`gettid` return 1; stdout/stderr are captured to the screen.

## Layout

- `guest/` — guest source (`guest_main.c`, shared `bench.c`), build
  script, and the committed prebuilt `guest.elf` (static musl aarch64,
  `-ffixed-x18`) so CI needs no cross toolchain.
- `app/` — SwiftUI shell, ELF loader + syscall shim (`loader.c`), asm
  shim/guest entry (`shim_asm.S`), Info.plist, entitlements
  (allow-jit, increased-memory-limit).
- `tests/` — host unit tests for the svc scanner, branch encoder, shim
  dispatch, and guest ELF shape. Host tests are not device verification.

## Build

GitHub Actions (`macos-26`, standard free runner) builds an unsigned IPA:
host tests → guest ELF verification → arm64 app build → ad-hoc sign with
entitlements → `LinuxPad v0.1.ipa` artifact. Sideload it, enable JIT via
StikDebug, tap **Run Gate 1 test**.

## Licensing

LinuxPad's own code: all rights reserved, viewing only, no use without
written permission. The guest binary statically links musl libc (MIT
license; see `THIRD-PARTY.md`).
