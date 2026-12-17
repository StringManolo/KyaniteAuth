//! Authentication logging. Uses syslog when a syslog socket exists, otherwise appends to
//! `/var/log/auth.log` (mode 0600). Every message is sanitized first, so control
//! characters typed by an attacker cannot forge log lines or escape sequences.

use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::raw::c_char;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::sys;

#[derive(Clone, Copy)]
pub enum Level {
    Info,
    Warning,
}

const LOG_FILE: &str = "/var/log/auth.log";
const MAX_MSG: usize = 400;

/// Replace control characters and cap the length.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(MAX_MSG)
        .collect()
}

/// Civil date from days since 1970-01-01 (proleptic Gregorian calendar).
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn fmt_utc(secs: i64) -> String {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Record one event. Never fails visibly: logging problems must not block a login.
pub fn event(ident: &str, level: Level, msg: &str) {
    let clean = sanitize(msg);
    if Path::new("/dev/log").exists() {
        if let Ok(c) = CString::new(clean.clone()) {
            let prio = match level {
                Level::Info => libc::LOG_INFO,
                Level::Warning => libc::LOG_WARNING,
            };
            // SAFETY: the format string is a constant "%s" and the argument is a valid
            // NUL-terminated string; a null ident makes syslog use the program name.
            unsafe {
                libc::openlog(std::ptr::null(), libc::LOG_PID, libc::LOG_AUTHPRIV);
                libc::syslog(prio, b"%s\0".as_ptr() as *const c_char, c.as_ptr());
                libc::closelog();
            }
            return;
        }
    }
    let line = format!(
        "{} {} {}[{}]: {}\n",
        fmt_utc(sys::now_secs()),
        sys::hostname(),
        ident,
        std::process::id(),
        clean
    );
    if let Ok(mut f) = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(LOG_FILE)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_controls() {
        assert_eq!(sanitize("a\nb\x1b[31mc"), "a?b?[31mc");
        assert_eq!(sanitize(&"x".repeat(1000)).len(), MAX_MSG);
    }

    #[test]
    fn dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19000), (2022, 1, 8));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(fmt_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(fmt_utc(86400 + 3661), "1970-01-02T01:01:01Z");
    }
}
