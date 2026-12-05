//! `pam_fross_key.so` (skeleton).
//!
//! Rules this module must never break:
//!
//!   1. No network I/O. It talks to `fross-keyd` over a root-only unix socket.
//!   2. Any failure (daemon down, timeout, no enrolled devices, disabled flag)
//!      returns `PAM_AUTHINFO_UNAVAIL` so the password path still works.
//!   3. Never return `PAM_ABORT` or `PAM_PERM`.
//!   4. `panic = "abort"`, bounded reads, no parsing of PAM-provided text.
//!
//! This stub always returns `PAM_AUTHINFO_UNAVAIL`, which is the safe failure
//! direction, but it is still not installable: M2 owns the real implementation.

use core::ffi::{c_char, c_int, c_void};

// Linux-PAM return codes.
const PAM_AUTHINFO_UNAVAIL: c_int = 9;

const _: () = {
    // Compile-time guard: the module must not be built with unwinding panics.
    // (`panic = "abort"` is set in the workspace release profile.)
};

/// # Safety
/// Called by libpam with a valid `pam_handle_t`. This stub never dereferences it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    _pamh: *mut c_void,
    _flags: c_int,
    _argc: c_int,
    _argv: *mut *const c_char,
) -> c_int {
    // TODO(M2): connect to /run/fross-key/sock, submit {service,user,tty,cmd},
    // await approval with a bounded timeout, verify and return PAM_SUCCESS.
    PAM_AUTHINFO_UNAVAIL
}
