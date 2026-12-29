// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_cabi_build::{Architecture, link_generic_library};

fn main() {
    link_generic_library(Architecture::X86_64);
    // local_name calls _ULx86_64_get_proc_name_by_ip directly from its GOT slot;
    // enforce eager binding even if an external flag requests lazy PLT binding.
    println!("cargo::rustc-cdylib-link-arg=-Wl,-z,now");
}
