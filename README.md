# LinuxPad

A really fast Linux userspace for iPad, without a jailbreak — built on one
observation: Fedora aarch64 code is already native Apple-silicon
instructions. There is nothing to recompile and nothing to emulate. The
work is making Linux-ABI code survive inside an iOS process:

1. **Executable mapping** — on TXM/SPTM iOS devices (iPad M3, iOS 26/27)
   `MAP_JIT` always returns EPERM for sideloaded apps (`allow-jit` is a
   macOS Hardened Runtime entitlement; it does not grant MAP_JIT on
   iOS). v0.1 failed on device for exactly this reason. v0.1.1 uses the
   StikDebug TXM protocol: the app asks the attached debugger
   (universal.js, via `brk #0xf00d`) to prepare an RX region, writes
   the guest through a writable `vm_remap` alias, executes through the
   RX address, detaches, and caches the region across runs. Guest
   loads/stores faulting on the RX region (`.data`/`.bss`) are emulated
   through the alias. MAP_JIT and pre-TXM mprotect paths remain as
   fallbacks. The app shows csops/entitlement diagnostics on screen and
   can request JIT from StikDebug via its URL scheme. Without JIT it
   says so plainly instead of falling back to an interpreter.
2. **Syscalls** — every Linux `svc #0` site is patched ahead of time to
   branch (via a per-site trampoline with absolute-address literals) into
   a syscall shim. No signal trapping on the hot path.
3. **TPIDR_EL0** — XNU does not preserve it for EL0 code (Darwin TLS
   uses TPIDRRO_EL0). v0.1.2 device evidence: musl startup, printf and
   the bench ran, then `__libc_free` segfaulted dereferencing
   `__errno_location` = 0xf63, i.e. TPIDR_EL0 had been clobbered to
   0x1007. v0.1.3 patches every `mrs`/`msr TPIDR_EL0` site to a
   trampoline backed by a host cell, same as svc patching.
4. **x18** — reserved by Apple's arm64 ABI. Guests are built
   `-ffixed-x18`; the host also saves/restores x18 around guest entry.
5. **No real processes** — iOS apps cannot fork/exec. Later gates fake
   processes as threads in one address space (the iSH model), with the
   limits that implies.

Graphics, later: a paravirtual bridge — guest Vulkan ICD serializes
command buffers, host replays them through MoltenVK/Metal
(Venus/gfxstream pattern). Not in Gate 1.

## Gates (kill criteria included)

- **Gate 1 (v0.1.3; v0.1 failed on device: MAP_JIT EPERM under TXM;
  v0.1.1 acquired the TXM region then segfaulted)** — static musl hello + compute loop,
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

v0.1.1 device failure, root-caused: the guest was built `-static`
(ET_EXEC, non-PIE). Its GOT held absolute VAs (main at 0x2112b4); the
loader maps the image at an arbitrary RX base, so the first GOT-loaded
function pointer jumped to the unrelocated VA and segfaulted outside
the region — and the fault reporter only recorded traps inside the
region, printing pc=0x0. v0.1.2: guest rebuilt `-static-pie` (ET_DYN,
musl rcrt1 self-relocates; loader refuses ET_EXEC plainly), trampoline
literals 8-aligned, a hand-written asm smoke guest (write+exit via the
shim) runs before musl, and every trap records pc/lr/sp/fault/instr
plus region/entry/last-syscall breadcrumbs on screen.

## What Gate 1 does not prove

- Syscall-heavy speed (the bench loop makes no syscalls; shim cost per
  call is unmeasured until Gate 2/3 workloads).
- glibc, dynamic loading, threading/futex, signals, fork.
- Graphics of any kind.
- That TPIDR_EL0 behaves on iPadOS the way musl expects — Gate 1
  exercises it (musl TLS init + stack canary) and reports traps plainly
  instead of crashing, but the device verdict is the verdict.

Known Gate 1 simplifications, stated plainly: guest `mprotect` reports
success without changing protections;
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
entitlements → `LinuxPad v0.1.3.ipa` artifact. Sideload it, tap **Request JIT
from StikDebug** (approve there) or launch it from StikDebug's JIT tab
with universal.js, confirm CS_DEBUGGED in the diagnostics, then tap
**Run Gate 1 test**.

## Licensing

LinuxPad's own code: all rights reserved, viewing only, no use without
written permission. The guest binary statically links musl libc (MIT
license; see `THIRD-PARTY.md`).
