//! KyaniteAuth: a minimal `login` and `su` (and, later, `sudo`) for Kyanite.
//!
//! Design rules (see SECURITY.md):
//! * The only dependency is `libc`.
//! * No PAM. Accounts live in `/etc/passwd`, `/etc/group` and `/etc/shadow`.
//! * Setuid programs never trust their environment, file descriptors or signals.
//! * Anything unsupported or unexpected fails closed.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod accargs;
pub mod accounts;
pub mod auth;
pub mod cmdpath;
pub mod creds;
pub mod db;
pub mod env;
pub mod log;
pub mod sudoargs;
pub mod sudoers;
pub mod suargs;
pub mod sys;
pub mod term;
pub mod timestamp;

use std::io::Write;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Shell used when an account has an empty shell field. Kyanite's `/bin/sh` is its init,
/// so the fallback must be Brush.
pub const DEFAULT_SHELL: &str = "/bin/brush";

/// Shells accepted for unprivileged callers when `/etc/shells` is missing.
pub const BUILTIN_SHELLS: &[&str] = &["/bin/brush", "/bin/bash"];

/// Print one line to stderr. Write errors are ignored: a closed stderr must not abort a
/// setuid program half-way through.
pub fn say(msg: &str) {
    let mut e = std::io::stderr();
    let _ = e.write_all(msg.as_bytes());
    let _ = e.write_all(b"\n");
}

/// Print one line to stdout, ignoring write errors (a closed pipe must not abort).
pub fn out(msg: &str) {
    let mut o = std::io::stdout();
    let _ = o.write_all(msg.as_bytes());
    let _ = o.write_all(b"\n");
}
