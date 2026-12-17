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
- **Gate 1 PASSED on device (2026-12-15, v0.1.3)**: guest median
  0.127s vs native 0.245s (different compiler flags; the point is no
  emulation tax), checksums matched, clean exit.
- **Gate 2 (v0.2.9, awaiting device verdict)** — audit-fix release,
  see the v0.2.9 notes at the end of this file. The protocol is now
  attach -> auto-prepare -> **detach** -> run: commands refuse to
  run while a debugger is still attached (P_TRACED = yes), because
  any guest `brk` would stop the whole process under the debugger.
- **Gate 2 (v0.2.7)** — v0.2.6 audit: acquisition gated on live P_TRACED attachment (CS_DEBUGGED is sticky and stays set after detach, so the old gate could issue the TXM brk with no script listening and stop the whole process); no debugger now = plain error, no brk. Region shrunk 14MB -> ~6.5MB (script touches one byte per 16KB page while the process is stopped). Diagnostics refresh live (1s + on return from StikDebug) instead of a stale pre-attach snapshot.
- **Gate 2 (v0.2.5)** — v0.2.1 got ld.so
  through 11 syscalls and ~1MB of arena (libraries loading), then
  SIGBUSed at `dc zva, x3` in ld.so `memset` (VA 0x1eee4): the real
  DCZID_EL0 advertises cache-line zeroing allowed, but executing
  `dc zva` against the TXM RX region traps. Fix: `mrs DCZID_EL0`
  patched to `mov Xt,#0x14` (DZP=1, ZVA prohibited) so glibc/musl
  memset takes the store path; unconditional `dc zva`/`dc gzva`
  sites (a data operation — never NOPed) branch to a trampoline
  that zeroes the 64-byte block with ordinary stores, which
  fault-emulate through the RW alias; pure maintenance ops
  (`dc cvau/cvac/cvap/cvadp/civac/ivac/isw/csw/cisw/gva`,
  `ic ivau/iallu/ialluis`, exact-encoding match only) are NOPed —
  safe because the host invalidates icache after patching and the
  alias is the same physical pages. `mrs CTR_EL0` is patched via
  constant trampoline to 0x30040004 (64B I/D lines, IDC+DIC set);
  `mrs/msr TPIDR2_EL0` to 0/nop. Audit of shipped rootfs+guest:
  only dc zva/gzva/gva/cvau, ic ivau, CTR/DCZID/TPIDR2 present;
  no ID_AA64* reads (glibc uses AT_HWCAP), no AT/TLBI sites.
  Breadcrumbs gain `patched_cache=`.
  v0.2.2 on device then regressed differently: the StikDebug TXM
  prepare did not happen that launch (script not attached / wrong
  script / one-shot consumed — exact sequence unknown) and the
  loader silently fell back to the pre-TXM mprotect path, caching a
  region TXM never made executable; smoke SIGBUSed at its first
  instruction. v0.2.3: every acquisition attempt is logged in
  diagnostics, the TXM prepare is retried 3x (script-injection
  race), no region is cached until a probe `ret` proves it
  executes, and the mprotect fallback is discarded with a plain
  error naming the TXM failure if its probe faults — re-requesting
  JIT can then still fix the launch instead of being poisoned by a
  cached dead region.
  v0.2.4 then froze INSTANTLY on Run-all on device: buttons still
  blue, no Running state, watchdog never fired. That fits the
  debugger stopping the whole process at the TXM prepare
  `brk #0xf00d` before universal.js reached its dispatch loop
  (CS_DEBUGGED appears at attach; the script loop starts later) --
  a stopped process runs no UI, watchdog, or retry logic, and the
  background thread reached the brk before SwiftUI's first render
  of the running state. v0.2.5: UI renders Running + a 1s heartbeat
  (alive vs stopped is visible) and a plain freeze warning BEFORE
  any acquisition work (0.35s render-first delay), acquisition log
  lines are timestamped, and TXM prepare is a single attempt after
  a 750ms settle delay for the script loop (in-process retries
  cannot run in a stopped process; a plain error + re-tap can).
  v0.2.3 then froze during Run-all on device (which command is
  unknown, no screenshot): a guest hang looked identical to an app
  freeze. v0.2.4 adds a per-command 10s watchdog (watchdog thread
  SIGALRMs the guest thread; handler records pc/lr/sp and longjmps
  out with a plain timeout report + breadcrumbs incl. last syscall,
  args, and max consecutive-repeat spin count; SIGALRM handler is
  never restored so an in-flight signal cannot kill the app), UI
  shows the running command with buttons disabled, and hang-prone
  shims were audited: clock_nanosleep TIMER_ABSTIME was treated as
  relative (epoch-length sleep), nanosleep is capped at 2s with an
  honest remainder, futex WAIT_BITSET/WAKE_BITSET implemented (was
  ENOSYS), ppoll/pselect6 report EOF-readiness / capped timeout
  instead of blocking, getdents64 too-small buffer returns -EINVAL
  instead of 0, sched_getaffinity reports 1 CPU (guest is
  single-threaded; claiming 4 sized glibc arenas for impossible
  threads). Atomic emulation re-audited: stxr always succeeds,
  CAS/LSE semantics unchanged.
  v0.2 died in ld.so
  (`_dl_add_to_namespace_list`, NULL map, 1 brk syscall): the fault
  emulator stored the guest stack pointer for `str/stp xzr` (Rt=31 is
  xzr, not sp; only Rn=31 is sp), corrupting rtld/malloc globals it
  was zeroing, and misdecoded register-offset stores with odd Rm as
  LSE atomics. Both fixed with host regression tests; heap is zeroed
  and host mappings unmapped per run, signal handler runs on an
  altstack with a re-entry guard (second `ls /` crashed the app).
  Original Gate 2: — dynamic glibc
  coreutils: real Fedora 44 aarch64 ls/cat/echo/uname/env/id/wc/head/
  sort/pwd/true from an embedded rootfs slice (`rootfs/`, provenance
  in `rootfs/README.md`). The loader loads the main image + ld.so
  (PT_INTERP) into a 6MB arena inside the ~6.5MB executable region
  (shrunk from 14MB in v0.2.6); ld.so
  loads libraries itself through the shim, and every file-backed
  PROT_EXEC mapping is svc/TPIDR-patched before the shim returns.
  Guest file I/O is a read-only virtual FS over the slice
  (openat/read/getdents64/newfstatat/statx/...). Fedora code
  allocates x18 freely, so shim/signal entry swaps x18 host<->guest;
  mrs MIDR_EL1/GCSPR_EL0/POR_EL0 sites (trap at EL0 on iOS) are
  patched to `mov Xt,#0`. AT_HWCAP advertises only FP/ASIMD/AES/SHA/
  CRC32 so glibc IFUNCs pick LL/SC atomics (fault-emulated) and plain
  NEON string routines. Known simplifications: clone/clone3 ENOSYS
  (sort runs --parallel=1), futex single-threaded semantics, mprotect
  on arena pages is a no-op (RELRO), guest munmap of arena memory is
  a no-op reclaimed per command, no signal delivery (fatal
  self-signals exit 128+sig), rootfs read-only (writes EROFS).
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
- `rootfs/` — Gate 2 Fedora 44 aarch64 slice (see `rootfs/README.md`).
- `tests/` — host unit tests for the svc scanner, branch encoder, shim
  dispatch, and guest ELF shape. Host tests are not device verification.

## Build

GitHub Actions (`macos-26`, standard free runner) builds an unsigned IPA:
version check against `app/Info.plist` → host tests (`-Werror`) →
guest/rootfs ELF + DT_NEEDED-closure verification → arm64 app build
(`-Werror`) → ad-hoc sign with entitlements, `codesign --verify
--deep --strict`, entitlement values parsed as a plist → `LinuxPad
v0.2.9.ipa` artifact (+ `.sha256`). The executable region is ~6.5MB
(6MB arena + 512KB trampolines + smoke page), sized for Gate 2 and
prepared once per launch; Gate 1 and Gate 2 share it.

## Device retest protocol (v0.2.9)

1. Sideload `LinuxPad v0.2.9.ipa` and launch it fresh. The pinned
   header must read **v0.2.9 (build 14)** — include it in every
   screenshot, so a stale install can never be mistaken for this
   build.
2. Tap **Request JIT from StikDebug** and approve universal.js
   there. The status line must flip to **P_TRACED: yes** (live
   debugger attachment — CS_DEBUGGED is sticky and proves nothing)
   and the region then prepares automatically while attached.
3. Wait for **region: ready**, then **detach in StikDebug**. The
   status line must read **P_TRACED: no • region: ready** before
   running anything; the app refuses to run commands while still
   attached.
4. Tap `ls /` first, then **Run all Gate 2 commands** (or **Run
   Gate 1 test** for the bench). Screenshot the result with the
   version header and status line visible.
5. If anything freezes: screenshot immediately, header included.
   Heartbeat clock + guest counters still moving = guest spinning
   (watchdog will report a timeout); both frozen = whole process
   stopped. Note which step and whether P_TRACED said yes or no.

## Licensing

LinuxPad's own code: all rights reserved, viewing only, no use without
written permission. The guest binary statically links musl libc (MIT
license; see `THIRD-PARTY.md`). The `rootfs/` slice is unmodified
Fedora binaries under their own licenses (coreutils GPL-3.0-or-later,
glibc LGPL, etc.; see `rootfs/README.md`).

- v0.2.7: Run-all freeze audit. Auto-prepare was edge-triggered and the
  attach transition could be consumed while a run was active; run
  buttons stayed enabled during prepare, allowing a second concurrent
  acquisition (two TXM brk, racing detach). Now: level-triggered
  auto-prepare, buttons disabled while preparing, acquisition
  serialized by mutex with an on-screen count, and commands never
  acquire/brk at tap time -- region not ready is a plain error.
- v0.2.8: step-3 freeze audit (ls froze after region ready). Guest
  runs on a GCD worker thread that may have SIGALRM blocked, so the
  watchdog could pend forever; signals are now explicitly unblocked
  on the guest thread and the watchdog re-sends once. Guest brk
  sites (25 in libc+ld.so) are patched to a trap trampoline so a
  glibc trap cannot stop the whole process via an attached
  debugger. In-shim and in-fault-handler spin guards abort a
  looping guest with a timeout report even if SIGALRM is lost.
  Live guest status line (phase/elapsed/syscalls/last/faults/
  watchdog) polls once a second in the UI. Host tests 156/156;
  device verdict owed.
- v0.2.9: audit-fix release (host-verified only; device verdict
  owed — use the retest protocol above). Bugs found by audit and
  fixed, each with a host regression test asserting the correct
  Linux/ABI semantics independently of the implementation:
  - Trap trampoline encoding: the `mov x8,#9998` word actually
    decoded to imm16=14094 (so the shim never saw the trap number),
    the `ldr x0` literal load targeted +20 instead of the site
    literal, and x17 (the shim entry's return register) was never
    loaded. The old host test rebuilt the expected word with the
    builder's own formula and ratified both bugs; the test now
    decodes imm16, every ldr-literal target, and the branch
    register from the emitted stub.
  - `statx(dirfd, "", AT_EMPTY_PATH)` returned -EBADF for
    directory fds (only regular files were handled) — `ls` stats
    its operand this way.
  - dirfd-relative paths (`openat`/`newfstatat`/`statx`/
    `faccessat` under a real directory fd) returned -ENOSYS;
    bad dirfds now return -EBADF and file dirfds -ENOTDIR.
  - `dup`/`dup3` refcounting: a closed fd stayed usable,
    double-close succeeded, and `dup3(fd,fd)` inflated the count.
    Duplicates share the file offset; closing one side leaves the
    other working; a closed fd is -EBADF.
  - `prlimit64` read the pid argument as the resource, so every
    query reported unlimited; NOFILE now reports 1024/4096 and
    STACK 8MB, invalid resources -EINVAL.
  - futex: a matching WAIT returned instantly, turning glibc
    retry loops into a hot spin; it now sleeps boundedly (slices,
    word rechecked, capped) before reporting -EAGAIN/-ETIMEDOUT.
    FUTEX_PRIVATE/CLOCK flag variants, CMP_REQUEUE
    compare-mismatch (-EAGAIN), and a NULL futex word (-EFAULT,
    previously a host crash) are covered too.
  - `struct statx` layout: mtime is at offset 112 (80 is btime,
    96 is ctime); timestamps are now written to the right fields.
  - Test harness: missing guest/rootfs arguments silently skipped
    those checks and still printed ALL PASS; it now fails loudly.
    Exact executable-segment `brk` counts are asserted per shipped
    binary (libc 13, ld.so 4, other libs/coreutils 0, guest 27).
  - CI: `-Werror` for host and app C compiles, version derived
    from Info.plist and checked against the workflow (mismatch
    fails the build), DT_NEEDED closure of the rootfs slice,
    exactly two `brk #0xf00d` sites in the app binary,
    `codesign --verify --deep --strict`, entitlement values parsed
    (not grepped), `THIRD-PARTY.md` shipped in the bundle, IPA
    sha256 published, missing artifact is an error.
  - UI/protocol: version+build pinned in the header, live
    P_TRACED/region status, auto-prepare while attached, and
    running while still attached is refused (detach first).
