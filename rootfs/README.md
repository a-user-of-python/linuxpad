# LinuxPad rootfs slice (Gate 2)

A minimal Fedora 44 aarch64 userspace slice, extracted unmodified from
official Fedora RPMs. Binaries are byte-identical to the RPM payloads;
nothing here is recompiled or patched on disk (svc/TPIDR patching
happens in memory at load time, in the app).

## Provenance

Downloaded 2026-12-15 from
https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/aarch64/os/Packages/

| RPM | SHA-256 |
|---|---|
| coreutils-9.10-3.fc44.aarch64.rpm | 69cc15cf3591a756a00adc4d066475dc4415842b20c6f79a2189cf164bbd95ab |
| glibc-2.43-2.fc44.aarch64.rpm | da11fcb4a16d008b4cf66955fc48e5bf6a7f436e8347d8f443f8193709c98098 |
| libselinux-3.10-1.fc44.aarch64.rpm | dd8edf067b8d2b905b90ad9952479561325f6b77a1016f353e6d970401f12b9a |
| libcap-2.77-2.fc44.aarch64.rpm | e8056d4083de91d649856ec92fb17b17f6c5d40a95e051e9f24d245c87534507 |
| pcre2-10.47-1.fc44.1.aarch64.rpm | 2ff9f27267103f5369367518898fcfb5460765e7e832db64ecf3e8edb38bc2fb |

## Contents

- `usr/bin/` — coreutils: ls, cat, echo, uname, env, id, wc, head,
  sort, pwd, true (ls needs libselinux+libcap, id needs libselinux;
  the rest need only libc)
- `lib/ld-linux-aarch64.so.1` — glibc dynamic loader (PT_INTERP target)
- `usr/lib64/libc.so.6`, `libnss_files.so.2` — glibc (+ NSS files
  backend so `id` can resolve uid 1000 from /etc/passwd)
- `usr/lib64/libselinux.so.1`, `libcap.so.2`, `libpcre2-8.so.0` —
  ls/id dependency chain (libselinux -> libpcre2-8)
- `etc/os-release` — identifies as LinuxPad (Fedora 44 userspace),
  written for this project, not Fedora's file
- `etc/passwd`, `etc/group`, `etc/nsswitch.conf` — single user (1000)
- `usr/share/linuxpad/hello.txt`, `home/user/hello.txt` — sort/wc fodder
- `usr/share/licenses/` — license texts from the RPMs (glibc, libcap,
  libselinux) and PCRE2's LICENCE.md (10.47 tag). GNU coreutils is
  GPL-3.0-or-later; the GPLv3 text is in
  `usr/share/licenses/glibc/COPYINGv3`.

Licenses: coreutils GPL-3.0-or-later, glibc LGPL-2.1-or-later (parts
GPL), libselinux public domain (see its LICENSE), libcap BSD/GPL
(see its License), PCRE2 BSD-3-Clause with exception. Corresponding
source is available from Fedora (src RPMs) and the upstream projects.
This slice is for personal experimentation; see ../THIRD-PARTY.md.
