// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

use core::arch::naked_asm;
use core::ffi::{c_int, c_void};
use reunwind_arch_s390x::linux::{FPC, FPRS, GPRS, MCONTEXT, PSW_ADDR};

// SAFETY: The caller provides a writable Linux s390x ucontext_t. The zSeries
// ELF ABI §1.2.1 passes the context in r2, link in r14, and result in r2.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Us390x_getcontext(_context: *mut c_void) -> c_int {
    naked_asm!(
        "ltgr %r2,%r2",
        "jz 2f",
        "stmg %r0,%r15,{gprs}(%r2)",
        "stg %r14,{ip}(%r2)",
        "xc {r2}(8,%r2),{r2}(%r2)",
        "stam %a0,%a15,{acrs}(%r2)",
        "stfpc {fpc}(%r2)",
        ".irp f,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        r"std %f\f,{fprs}+8*\f(%r2)",
        ".endr",
        "lghi %r2,0",
        "br %r14",
        "2: lghi %r2,-1",
        "br %r14",
        gprs=const MCONTEXT+GPRS, ip=const MCONTEXT+PSW_ADDR,
        r2=const MCONTEXT+GPRS+16, acrs=const MCONTEXT+GPRS+16*8,
        fpc=const MCONTEXT+FPC, fprs=const MCONTEXT+FPRS,
    )
}

// SAFETY: The context holds a valid continuation on the calling thread.
#[unsafe(naked)]
#[unsafe(no_mangle)]
/// # Safety
/// All remaining pointers must satisfy the corresponding `libunwind` man-page contract for this entry point.
pub unsafe extern "C" fn _Us390x_setcontext(_context: *const c_void) -> c_int {
    naked_asm!(
        "ltgr %r2,%r2",
        "jz 2f",
        "la %r2,{mc}(%r2)",
        "jg {restore}",
        "2: lghi %r2,-1",
        "br %r14",
        mc=const MCONTEXT,restore=sym restore,
    )
}

/// Linux arch/s390/include/uapi/asm/sigcontext.h, _sigregs.
#[derive(Default)]
#[repr(C)]
pub(super) struct Registers {
    pub(super) mask: u64,
    pub(super) ip: u64,
    pub(super) gprs: [u64; 16],
    pub(super) acrs: [u32; 16],
    pub(super) fpc: u32,
    pub(super) pad: u32,
    pub(super) fprs: [u64; 16],
}

// SAFETY: The mcontext image describes a live continuation in this thread.
// The SysV branch target uses the volatile scratch register r1. Kernel signal
// resume instead restores the entire interrupted machine state atomically.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn restore(_regs: *const Registers) -> ! {
    naked_asm!(
        "lfpc {fpc}(%r2)",
        ".irp f,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        r"ld %f\f,{fprs}+8*\f(%r2)",
        ".endr",
        "lg %r0,{gprs}(%r2)",
        "lg %r1,{ip}(%r2)",
        "lmg %r2,%r15,{gprs}+16(%r2)",
        "br %r1",
        ip=const PSW_ADDR, gprs=const GPRS, fpc=const FPC, fprs=const FPRS,
    )
}
