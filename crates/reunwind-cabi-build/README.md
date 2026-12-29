<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-cabi-build

Cargo build-script support for the architecture-specific reunwind C libraries.
The helper sets the ELF SONAME and links the generic library against a temporary
interface for `libunwind.so.11`. At runtime the dynamic loader resolves that
dependency to the installed local library. A foreign-architecture unwinder also
records this dependency when it is built on x86-64.

Use this crate as a build dependency of a `cdylib`. For example, the AArch64
generic library uses this `build.rs` on both AArch64 and x86-64 hosts.

```no_run
use reunwind_cabi_build::{Architecture, link_generic_library};

fn main() {
    link_generic_library(Architecture::Aarch64);
}
```

On 32-bit Arm Linux with glibc (`target_env = "gnu"`), `link_generic_library`
and `link_companion_library` also link `libgcc_s.so.1`. It resolves the EHABI
personality routines that Rust's `core` unwind tables reference. A `cdylib`
that uses neither helper, such as the local library, calls
`link_arm_personality_routines` directly. The self-contained musl build links
with LLD and skips `-lgcc_s`.

On Linux the build script needs a C compiler driver for Cargo's compilation
target. It looks up `CC_<target>` (with hyphens replaced by underscores), then
Cargo's `RUSTC_LINKER`, then `CC`, and finally `cc`. It skips a `RUSTC_LINKER`
that is a bare linker, such as `ld.lld`. The value can have arguments, and
quotes around a path or argument with spaces. The compiler needs no C
library or libgcc for the target. A musl target that links the C library
statically has no shared libraries, so it needs no C compiler at all.
