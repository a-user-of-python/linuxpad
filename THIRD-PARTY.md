# Third-party components

## musl libc

The guest binary (`guest/guest.elf`) statically links musl libc,
used under the MIT license:

> Copyright © 2005-2020 Rich Felker, et al.
>
> Permission is hereby granted, free of charge, to any person obtaining
> a copy of this software and associated documentation files (the
> "Software"), to deal in the Software without restriction, including
> without limitation the rights to use, copy, modify, merge, publish,
> distribute, sublicense, and/or sell copies of the Software, and to
> permit persons to whom the Software is furnished to do so, subject to
> the following conditions:
>
> The above copyright notice and this permission notice shall be
> included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
> EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
> MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
> IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
> CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
> TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
> SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Source: https://musl.libc.org

## Fedora 44 userspace slice (Gate 2, `rootfs/`)

Unmodified aarch64 binaries extracted from official Fedora 44 RPMs
(coreutils 9.10, glibc 2.43, libselinux 3.10, libcap 2.77,
pcre2 10.47). Provenance, RPM hashes, and per-package licenses are in
`rootfs/README.md`; license texts ship in
`rootfs/usr/share/licenses/`. In short: GNU coreutils is
GPL-3.0-or-later, glibc is LGPL-2.1-or-later (with GPL parts),
libselinux is public domain, libcap is BSD/GPL dual, PCRE2 is
BSD-3-Clause with exception. Corresponding source: Fedora source
RPMs and the upstream projects. These binaries are not covered by
LinuxPad's own all-rights-reserved license.
