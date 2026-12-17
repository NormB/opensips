//! Pseudo-variable (PV) read/write access.
//!
//! Provides safe wrappers around OpenSIPS's pv_parse_format, pv_printf,
//! pv_get_spec_value, and pv_set_value.

use crate::error::{PvError, Error};
use crate::msg::SipMessage;
use crate::sys;
use std::ffi::{c_char, c_int};
use std::ptr;

extern "C" {
    fn opensips_rs_pv_is_writable(sp: *mut sys::_pv_spec) -> c_int;
    fn opensips_rs_pv_spec_release(sp: *mut sys::_pv_spec);
}

// PV value flags, taken from pvar.h through bindgen.
/// Value is null/undefined.
const PV_VAL_NULL: c_int = sys::PV_VAL_NULL as c_int;
/// Value contains a string.
const PV_VAL_STR: c_int = sys::PV_VAL_STR as c_int;
/// Value contains an integer.
const PV_VAL_INT: c_int = sys::PV_VAL_INT as c_int;
/// The integer is the value's type (not just a by-product of a string).
const PV_TYPE_INT: c_int = sys::PV_TYPE_INT as c_int;
/// Value is a boolean (held in `ri`).
const PV_VAL_BOOL: c_int = sys::PV_VAL_BOOL as c_int;
/// Flags for setting an integer value: the core (e.g. the `$avp` setter)
/// tells integers from strings by `PV_TYPE_INT`.
const INT_FLAGS: c_int = PV_VAL_INT | PV_TYPE_INT;

/// A `pv_spec` parsed into Rust-owned storage; releases what the parse
/// and later reads attached to it when dropped.
struct ParsedSpec(sys::_pv_spec);

impl Drop for ParsedSpec {
    fn drop(&mut self) {
        unsafe { opensips_rs_pv_spec_release(&mut self.0) }
    }
}

/// Decode a core `pv_value` into a [`PvValue`], following the core's own
/// rules (`pvv_is_int()` / `pvv_is_str()` in pvar.h): booleans first,
/// then integers whose type is integer, then strings.
fn decode_pv_value(flags: c_int, ri: c_int, rs: Option<&[u8]>) -> PvValue {
    if flags & PV_VAL_NULL != 0 {
        return PvValue::Null;
    }
    if flags & PV_VAL_BOOL != 0 {
        return PvValue::Bool(ri != 0);
    }
    let is_int = flags & (PV_VAL_INT | PV_TYPE_INT) != 0
        && (flags & PV_TYPE_INT != 0 || flags & PV_VAL_STR == 0);
    if is_int {
        return PvValue::Int(ri);
    }
    if flags & PV_VAL_STR != 0 {
        return PvValue::Str(String::from_utf8_lossy(rs.unwrap_or_default()).into_owned());
    }
    PvValue::Null
}

/// RAII guard that calls `pv_elem_free_all` on drop.
///
/// Ensures the parsed pv_elem list is freed even if a panic occurs
/// between `pv_parse_format` and the manual `pv_elem_free_all` call
/// (e.g., if `pv_printf` triggers a panic caught by `catch_unwind`).
struct PvElemGuard {
    elem: *mut sys::_pv_elem,
}

impl Drop for PvElemGuard {
    fn drop(&mut self) {
        if !self.elem.is_null() {
            unsafe { sys::pv_elem_free_all(self.elem); }
        }
    }
}

/// The result of reading a PV value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PvValue {
    Int(i32),
    Str(String),
    /// A boolean value (`PV_VAL_BOOL`), e.g. a `true`/`false` `$var`.
    Bool(bool),
    Null,
}

impl SipMessage<'_> {
    /// Read a PV format string (e.g., "$ru", "$ci - $fu") and return the formatted result.
    ///
    /// This uses pv_parse_format + pv_printf for complex expressions.
    /// The parsed pv_elem is wrapped in an RAII guard so it's freed even
    /// if a panic occurs during pv_printf (caught by catch_unwind above).
    pub fn pv(&self, spec: &str) -> Option<String> {
        unsafe {
            // Build an OpenSIPS str from the spec
            let spec_bytes = spec.as_bytes();
            let osips_str = sys::__str {
                s: spec_bytes.as_ptr() as *mut c_char,
                len: spec_bytes.len() as c_int,
            };

            // Parse the format string
            let mut elem: *mut sys::_pv_elem = ptr::null_mut();
            let rc = sys::pv_parse_format(&osips_str as *const sys::__str, &mut elem);
            if rc < 0 || elem.is_null() {
                return None;
            }

            // RAII guard ensures pv_elem_free_all is called even on panic
            let _guard = PvElemGuard { elem };

            // Format into a stack buffer
            let mut buf = [0u8; 4096];
            let mut buf_len: c_int = buf.len() as c_int;

            let rc = sys::pv_printf(
                self.raw,
                elem,
                buf.as_mut_ptr() as *mut c_char,
                &mut buf_len,
            );

            if rc < 0 || buf_len <= 0 {
                return None;
            }

            let result = std::str::from_utf8(&buf[..buf_len as usize])
                .ok()?
                .to_string();
            Some(result)
        }
    }

    /// Set a PV value (e.g., "$var(result)" = "value").
    ///
    /// The spec must be a single writable PV (not a format string).
    pub fn set_pv(&mut self, spec: &str, value: &str) -> Result<(), Error> {
        unsafe {
            // Parse the PV spec
            let spec_bytes = spec.as_bytes();
            let osips_str = sys::__str {
                s: spec_bytes.as_ptr() as *mut c_char,
                len: spec_bytes.len() as c_int,
            };

            let mut spec = ParsedSpec(std::mem::zeroed());
            let result = sys::pv_parse_spec(
                &osips_str as *const sys::__str,
                &mut spec.0,
            );
            let pv_spec = &mut spec.0;
            if result.is_null() {
                return Err(PvError::ParseFailed.into());
            }

            // Check if writable
            if opensips_rs_pv_is_writable(pv_spec) == 0 {
                return Err(PvError::NotWritable.into());
            }

            // Build the PV value
            let value_bytes = value.as_bytes();
            let mut pv_val: sys::_pv_value = std::mem::zeroed();
            pv_val.flags = PV_VAL_STR;
            pv_val.rs.s = value_bytes.as_ptr() as *mut c_char;
            pv_val.rs.len = value_bytes.len() as c_int;

            let rc = sys::pv_set_value(
                self.raw,
                pv_spec,
                0, // op = assign
                &mut pv_val,
            );

            if rc < 0 {
                return Err(PvError::SetFailed(rc as i32).into());
            }

            Ok(())
        }
    }

    /// Set a PV to an integer value (e.g., "$shv(counter)" = 42).
    ///
    /// Uses PV_VAL_INT internally. Needed for shared variables ($shv)
    /// declared as integer type, and for any PV where integer semantics
    /// matter (e.g., atomic operations in shared memory).
    pub fn set_pv_int(&mut self, spec: &str, value: i32) -> Result<(), Error> {
        unsafe {
            let spec_bytes = spec.as_bytes();
            let osips_str = sys::__str {
                s: spec_bytes.as_ptr() as *mut c_char,
                len: spec_bytes.len() as c_int,
            };

            let mut spec = ParsedSpec(std::mem::zeroed());
            let result = sys::pv_parse_spec(
                &osips_str as *const sys::__str,
                &mut spec.0,
            );
            let pv_spec = &mut spec.0;
            if result.is_null() {
                return Err(PvError::ParseFailed.into());
            }

            if opensips_rs_pv_is_writable(pv_spec) == 0 {
                return Err(PvError::NotWritable.into());
            }

            let mut pv_val: sys::_pv_value = std::mem::zeroed();
            pv_val.flags = INT_FLAGS;
            pv_val.ri = value;

            let rc = sys::pv_set_value(
                self.raw,
                pv_spec,
                0, // op = assign
                &mut pv_val,
            );

            if rc < 0 {
                return Err(PvError::SetFailed(rc as i32).into());
            }

            Ok(())
        }
    }

    /// Get the raw value of a single PV spec (returns Int or Str).
    pub fn pv_get(&self, spec: &str) -> Option<PvValue> {
        unsafe {
            let spec_bytes = spec.as_bytes();
            let osips_str = sys::__str {
                s: spec_bytes.as_ptr() as *mut c_char,
                len: spec_bytes.len() as c_int,
            };

            let mut spec = ParsedSpec(std::mem::zeroed());
            let result = sys::pv_parse_spec(
                &osips_str as *const sys::__str,
                &mut spec.0,
            );
            let pv_spec = &mut spec.0;
            if result.is_null() {
                return None;
            }

            let mut pv_val: sys::_pv_value = std::mem::zeroed();
            let rc = sys::pv_get_spec_value(
                self.raw,
                pv_spec as *mut sys::_pv_spec,
                &mut pv_val,
            );
            if rc < 0 {
                return None;
            }

            let rs = (!pv_val.rs.s.is_null() && pv_val.rs.len > 0).then(|| {
                std::slice::from_raw_parts(pv_val.rs.s as *const u8, pv_val.rs.len as usize)
            });
            // decode (copying out) before `spec` drops: a $shv string
            // lives in the shm buffer the drop frees
            Some(decode_pv_value(pv_val.flags, pv_val.ri, rs))
        }
    }
}

#[cfg(test)]
mod decode_tests {
    use super::*;

    const NULL: c_int = PV_VAL_NULL;
    const STR: c_int = PV_VAL_STR;
    const INT: c_int = PV_VAL_INT;
    const TINT: c_int = PV_TYPE_INT;
    const BOOL: c_int = PV_VAL_BOOL;

    #[test]
    fn flag_values_match_core() {
        assert_eq!(PV_VAL_NULL as u32, sys::PV_VAL_NULL);
        assert_eq!(PV_VAL_STR as u32, sys::PV_VAL_STR);
        assert_eq!(PV_VAL_INT as u32, sys::PV_VAL_INT);
        assert_eq!(PV_TYPE_INT as u32, sys::PV_TYPE_INT);
        assert_eq!(PV_VAL_BOOL as u32, sys::PV_VAL_BOOL);
        assert_eq!(INT_FLAGS, (sys::PV_VAL_INT | sys::PV_TYPE_INT) as c_int);
    }

    #[test]
    fn null_wins() {
        assert_eq!(decode_pv_value(NULL | STR, 5, Some(b"x")), PvValue::Null);
    }

    #[test]
    fn pure_int() {
        assert_eq!(decode_pv_value(INT | TINT, -42, None), PvValue::Int(-42));
        assert_eq!(decode_pv_value(INT, 7, None), PvValue::Int(7));
    }

    #[test]
    fn int_typed_value_with_string_form_is_int() {
        // e.g. $rs or an integer $var: STR|INT|TYPE_INT
        assert_eq!(decode_pv_value(STR | INT | TINT, 200, Some(b"200")), PvValue::Int(200));
    }

    #[test]
    fn string_with_incidental_int_is_str() {
        // VAL_INT without TYPE_INT next to a string means "string first"
        assert_eq!(decode_pv_value(STR | INT, 5, Some(b"5060")), PvValue::Str("5060".into()));
    }

    #[test]
    fn bool_from_var_shv_avp_and_dlg_val_agree() {
        // $var/$shv/{s.bool}: BOOL|STR|INT; $avp: BOOL plus its type
        // bits; $dlg_val: BOOL|STR|INT|TYPE_INT -- all must read as Bool
        assert_eq!(decode_pv_value(BOOL | STR | INT, 1, Some(b"true")), PvValue::Bool(true));
        assert_eq!(decode_pv_value(BOOL, 0, Some(b"false")), PvValue::Bool(false));
        assert_eq!(decode_pv_value(BOOL | STR | INT | TINT, 1, Some(b"true")), PvValue::Bool(true));
        assert_eq!(decode_pv_value(BOOL | INT | TINT, 0, None), PvValue::Bool(false));
    }

    #[test]
    fn empty_and_missing_strings() {
        assert_eq!(decode_pv_value(STR, 0, Some(b"")), PvValue::Str(String::new()));
        assert_eq!(decode_pv_value(STR, 0, None), PvValue::Str(String::new()));
    }

    #[test]
    fn adversarial_strings_survive() {
        // embedded NUL, backslashes and quotes are data, not terminators
        assert_eq!(
            decode_pv_value(STR, 0, Some(b"a\0b\\c\"d")),
            PvValue::Str("a\0b\\c\"d".into())
        );
        // invalid UTF-8 is kept (lossily) instead of turning into ""
        assert_eq!(
            decode_pv_value(STR, 0, Some(b"ok\xff")),
            PvValue::Str("ok\u{FFFD}".into())
        );
    }

    #[test]
    fn no_flags_is_null() {
        assert_eq!(decode_pv_value(0, 0, None), PvValue::Null);
    }
}
