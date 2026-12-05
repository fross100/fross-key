//! Minimal PAM FFI, deliberately kept in one file so the unsafe surface is
//! auditable at a glance.

use core::ffi::{c_char, c_int, c_void};

pub type PamHandle = *mut c_void;

pub const PAM_SUCCESS: c_int = 0;
pub const PAM_AUTH_ERR: c_int = 7;
pub const PAM_AUTHINFO_UNAVAIL: c_int = 9;
pub const PAM_IGNORE: c_int = 25;

pub const PAM_SERVICE: c_int = 1;
pub const PAM_TTY: c_int = 3;

pub const PAM_TEXT_INFO: c_int = 4;

unsafe extern "C" {
    /// # Safety
    /// `pamh` must be a valid handle supplied by libpam.
    pub fn pam_get_user(pamh: PamHandle, user: *mut *const c_char, prompt: *const c_char) -> c_int;

    /// # Safety
    /// `pamh` must be a valid handle; `item` must point to a writable pointer.
    pub fn pam_get_item(pamh: PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;

    /// # Safety
    /// Variadic: `fmt` must be a valid NUL-terminated format string whose
    /// conversions match the arguments passed.
    pub fn pam_prompt(
        pamh: PamHandle,
        style: c_int,
        response: *mut *mut c_char,
        fmt: *const c_char,
        ...
    ) -> c_int;
}
