// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com>

//! `libunwind`-compatible error codes (`unw_error_t`) and diagnostic strings.

use core::ffi::{CStr, c_char, c_int};

/// Error codes defined by the `libunwind` C API (`unw_error_t`, `libunwind(3)` / `unw_strerror(3)`).
///
/// C API functions return `0` (`UNW_ESUCCESS`) or a positive value on success,
/// and the **negated** enum value (e.g. `-UNW_EBADREG`) on failure.
#[repr(i32)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum UnwindError {
    /// No error (`UNW_ESUCCESS = 0`, `libunwind(3)`).
    Success = 0,
    /// Unspecified (general) error (`UNW_EUNSPEC = 1`, `libunwind(3)`).
    Unspecified = 1,
    /// Out of memory (`UNW_ENOMEM = 2`, `libunwind(3)`).
    NoMem = 2,
    /// Bad register number (`UNW_EBADREG = 3`, `libunwind(3)`).
    BadReg = 3,
    /// Attempt to write a read-only register (`UNW_EREADONLYREG = 4`, `libunwind(3)`).
    ReadOnlyReg = 4,
    /// Stop unwinding (`UNW_ESTOPUNWIND = 5`, `libunwind(3)`).
    StopUnwind = 5,
    /// Invalid instruction pointer (`UNW_EINVALIDIP = 6`, `libunwind(3)`).
    InvalidIp = 6,
    /// Bad frame (`UNW_EBADFRAME = 7`, `libunwind(3)`).
    BadFrame = 7,
    /// Unsupported operation or bad value (`UNW_EINVAL = 8`, `libunwind(3)`).
    Invalid = 8,
    /// Unwind info has unsupported version (`UNW_EBADVERSION = 9`, `libunwind(3)`).
    BadVersion = 9,
    /// No unwind info found (`UNW_ENOINFO = 10`, `libunwind(3)`).
    NoInfo = 10,
    /// A callback has no data for an address, which is how Linux perf reports one outside the
    /// recorded stack and mappings. It ends a walk without an error. The C API has no code for
    /// it and gets `UNW_EUNSPEC`.
    OutsideSample = 11,
    /// A client without floating-point registers refused to read one that a register rule names.
    /// It ends a walk without an error. The C API gets `UNW_EINVAL`, the status that Linux perf's
    /// callback returned.
    NoFpRegisters = 12,
    /// `access_reg` has no value for a register, which is how Linux perf reports one that the
    /// recording lacks. It ends a walk without an error. The C API gets `UNW_EBADREG`.
    RegisterNotSampled = 13,
}

impl UnwindError {
    /// Convert this error into the negated C return code expected by `libunwind` callers.
    #[inline]
    pub const fn to_c_return(self) -> c_int {
        match self {
            Self::OutsideSample => Self::Unspecified.to_c_return(),
            Self::NoFpRegisters => Self::Invalid.to_c_return(),
            Self::RegisterNotSampled => Self::BadReg.to_c_return(),
            error => -(error as c_int),
        }
    }

    /// Decode a `libunwind` C API return value (`0` or negated error code `-1..-10`)
    /// into an `UnwindError` (`unw_strerror(3)`).
    ///
    /// Positive non-zero values are not valid `libunwind` error return codes and yield `None`.
    #[inline]
    pub const fn from_c_return(code: c_int) -> Option<Self> {
        if code > 0 {
            return None;
        }
        let abs = match code.checked_neg() {
            Some(v) => v,
            None => return None,
        };
        match abs {
            0 => Some(Self::Success),
            1 => Some(Self::Unspecified),
            2 => Some(Self::NoMem),
            3 => Some(Self::BadReg),
            4 => Some(Self::ReadOnlyReg),
            5 => Some(Self::StopUnwind),
            6 => Some(Self::InvalidIp),
            7 => Some(Self::BadFrame),
            8 => Some(Self::Invalid),
            9 => Some(Self::BadVersion),
            10 => Some(Self::NoInfo),
            _ => None,
        }
    }

    /// Decode either a positive enum code or a negated return code into an `UnwindError`.
    #[inline]
    pub const fn from_c_code(code: c_int) -> Option<Self> {
        if code > 0 {
            match code.checked_neg() {
                Some(neg) => Self::from_c_return(neg),
                None => None,
            }
        } else {
            Self::from_c_return(code)
        }
    }

    /// Human-readable diagnostic string matching `unw_strerror(3)`.
    #[inline]
    pub const fn as_cstr(self) -> &'static CStr {
        match self {
            Self::Success => c"no error",
            Self::Unspecified | Self::OutsideSample => c"unspecified (general) error",
            Self::NoMem => c"out of memory",
            Self::BadReg | Self::RegisterNotSampled => c"bad register number",
            Self::ReadOnlyReg => c"attempt to write read-only register",
            Self::StopUnwind => c"stop unwinding",
            Self::InvalidIp => c"invalid IP",
            Self::BadFrame => c"bad frame",
            Self::Invalid | Self::NoFpRegisters => c"unsupported operation or bad value",
            Self::BadVersion => c"unwind info has unsupported version",
            Self::NoInfo => c"no unwind info found",
        }
    }
}

/// Convert a `libunwind` return code (`0` or negative error code) to a static NUL-terminated string
/// (`unw_strerror(3)`). Positive values return `"invalid error code"`.
#[inline]
pub const fn strerror_cstr(err_code: c_int) -> &'static CStr {
    match UnwindError::from_c_return(err_code) {
        Some(err) => err.as_cstr(),
        None => c"invalid error code",
    }
}

/// Convenience pointer helper for FFI `unw_strerror`.
#[inline]
pub const fn strerror_ptr(err_code: c_int) -> *const c_char {
    strerror_cstr(err_code).as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_c_codes() {
        let all = [
            UnwindError::Success,
            UnwindError::Unspecified,
            UnwindError::NoMem,
            UnwindError::BadReg,
            UnwindError::ReadOnlyReg,
            UnwindError::StopUnwind,
            UnwindError::InvalidIp,
            UnwindError::BadFrame,
            UnwindError::Invalid,
            UnwindError::BadVersion,
            UnwindError::NoInfo,
        ];
        for err in all {
            assert_eq!(UnwindError::from_c_code(err as i32), Some(err));
            assert_eq!(UnwindError::from_c_code(err.to_c_return()), Some(err));
            assert_eq!(UnwindError::from_c_return(err.to_c_return()), Some(err));
            assert!(!err.as_cstr().to_bytes().is_empty());
        }
        assert_eq!(strerror_cstr(0), c"no error");
        assert_eq!(strerror_cstr(-1), c"unspecified (general) error");
        assert_eq!(strerror_cstr(-2), c"out of memory");
        assert_eq!(strerror_cstr(-3), c"bad register number");
        assert_eq!(strerror_cstr(-4), c"attempt to write read-only register");
        assert_eq!(strerror_cstr(-5), c"stop unwinding");
        assert_eq!(strerror_cstr(-6), c"invalid IP");
        assert_eq!(strerror_cstr(-7), c"bad frame");
        assert_eq!(strerror_cstr(-8), c"unsupported operation or bad value");
        assert_eq!(strerror_cstr(-9), c"unwind info has unsupported version");
        assert_eq!(strerror_cstr(-10), c"no unwind info found");
        // The pointer helper yields the same NUL-terminated string.
        assert_eq!(
            // SAFETY: `strerror_ptr` returns a static C string.
            unsafe { core::ffi::CStr::from_ptr(strerror_ptr(-3)) },
            c"bad register number"
        );
        assert_eq!(
            // SAFETY: `strerror_ptr` returns a static C string.
            unsafe { core::ffi::CStr::from_ptr(strerror_ptr(1)) },
            c"invalid error code"
        );
        assert_eq!(strerror_cstr(3), c"invalid error code");
        assert_eq!(strerror_cstr(1), c"invalid error code");
        assert_eq!(strerror_cstr(-11), c"invalid error code");
        assert_eq!(UnwindError::from_c_code(999), None);
        assert_eq!(UnwindError::from_c_code(i32::MIN), None);
        assert_eq!(strerror_cstr(999), c"invalid error code");
        assert_eq!(strerror_cstr(i32::MIN), c"invalid error code");
    }
}
