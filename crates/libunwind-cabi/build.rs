// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use std::env;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if matches!(target_os.as_str(), "linux" | "freebsd") {
        // rustc automatically generates a version script for cdylib exporting all
        // `#[no_mangle]` symbols and hiding internal symbols. Do not pass a second
        // anonymous `--version-script`, which GNU ld.bfd rejects.
        reunwind_cabi_build::linker_args(&[
            "-soname=libunwind.so.11",
            "--no-undefined",
            "-z",
            "now",
        ]);
        println!("cargo::rustc-cdylib-link-arg=-lc");
        reunwind_cabi_build::link_arm_personality_routines();
    }
}
