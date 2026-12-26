// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_cabi_build::{Architecture, link_generic_library};

#[expect(clippy::panic, reason = "Fail the build on unsupported targets")]
fn main() {
    // The crate root is cfg-gated to "s390x" or "x86_64" Linux targets; fail loudly
    // elsewhere instead of silently building an empty library.
    let target = std::env::var("TARGET").unwrap_or_default();
    let supported = target.contains("linux")
        && (target.starts_with("arm")
            || target.starts_with("s390x")
            || target.starts_with("x86_64"));
    if !supported {
        panic!("libunwind-cabi-s390x supports only Linux arm/s390x and x86_64 hosts, got {target}");
    }
    link_generic_library(Architecture::S390x);
}
