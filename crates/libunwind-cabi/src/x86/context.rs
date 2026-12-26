// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! GNU/Linux i386 ucontext accessors and kernel signal return.

pub(super) use context::{access_fpreg, access_reg};
use core::ffi::{c_int, c_void};
use reunwind_common_x86::{UnwAddrSpacePtr, UnwCursor, remote::context};

// SAFETY: The caller requests transfer to a live local frame in this thread.
pub(super) unsafe extern "C" fn resume(
    _: UnwAddrSpacePtr,
    cursor: *mut UnwCursor,
    _: *mut c_void,
) -> c_int {
    // SAFETY: The caller owns the live continuation and the local library supplies setcontext.
    unsafe { context::resume_local(cursor, super::machine::_Ux86_setcontext) }
}
