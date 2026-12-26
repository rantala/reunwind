// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use reunwind_cabi_build::{Architecture, link_generic_library};

fn main() {
    link_generic_library(Architecture::LoongArch64);
}
