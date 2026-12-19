//! Password verification and account state.
//!
//! Hashes are verified with the C library's `crypt()` (musl: SHA-512, SHA-256, bcrypt).
//! Anything else (empty, locked, DES, MD5, yescrypt, ...) is refused: no weak scheme is
//! ever accepted and no unknown scheme is ever treated as a match.

use std::ffi::CString;
use std::fmt;
use std::io;
use std::os::raw::c_char;
use std::time::Duration;

use crate::db::{Db, Shadow};
use crate::sys;

#[cfg_attr(all(target_os = "linux", target_env = "gnu"), link(name = "crypt"))]
extern "C" {
    fn crypt(key: *const c_char, setting: *const c_char) -> *mut c_char;
}

#[derive(Debug)]
pub enum AuthError {
    NoSuchUser,
    Locked,
    EmptyPassword,
    UnsupportedHash,
    BadPassword,
    AccountExpired,
    PasswordExpired,
    MustChangePassword,
    Io(io::Error),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::NoSuchUser => write!(f, "no such user"),
            AuthError::Locked => write!(f, "account is locked"),
            AuthError::EmptyPassword => write!(f, "empty password"),
            AuthError::UnsupportedHash => write!(f, "unsupported password hash scheme"),
            AuthError::BadPassword => write!(f, "wrong password"),
            AuthError::AccountExpired => write!(f, "account has expired"),
            AuthError::PasswordExpired => write!(f, "password has expired"),
            AuthError::MustChangePassword => write!(f, "password must be changed"),
            AuthError::Io(e) => write!(f, "cannot read account database: {e}"),
        }
    }
}

impl From<io::Error> for AuthError {
    fn from(e: io::Error) -> Self {
        AuthError::Io(e)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Scheme {
    Sha512,
    Sha256,
    Bcrypt,
    Locked,
    Empty,
    Unsupported,
}

pub fn scheme_of(hash: &str) -> Scheme {
    if hash.is_empty() {
        Scheme::Empty
    } else if hash.starts_with('!') || hash.starts_with('*') {
        Scheme::Locked
    } else if hash.starts_with("$6$") {
        Scheme::Sha512
    } else if hash.starts_with("$5$") {
        Scheme::Sha256
    } else if hash.starts_with("$2a$") || hash.starts_with("$2b$") || hash.starts_with("$2y$") {
        Scheme::Bcrypt
    } else {
        Scheme::Unsupported
    }
}

/// Run crypt(3). Returns None on any failure (including failure markers such as "*0").
pub(crate) fn crypt_raw(password: &[u8], setting: &str) -> Option<Vec<u8>> {
    if password.contains(&0) {
        return None;
    }
    let salt = CString::new(setting).ok()?;
    let mut key = Vec::with_capacity(password.len() + 1);
    key.extend_from_slice(password);
    key.push(0);
    // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call.
    // crypt(3) returns a pointer into a process-wide static buffer. Production binaries
    // (su, login) are single-threaded, so nothing can overwrite it between crypt()
    // returning and the copy below. The test harness is NOT single-threaded by default;
    // see CRYPT_LOCK in the test module.
    let p = unsafe { crypt(key.as_ptr() as *const c_char, salt.as_ptr()) };
    sys::wipe(&mut key);
    if p.is_null() {
        return None;
    }
    // SAFETY: crypt returned a non-null pointer to a NUL-terminated string.
    let out = unsafe { std::ffi::CStr::from_ptr(p) }.to_bytes().to_vec();
    if out.first() == Some(&b'*') {
        return None;
    }
    Some(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y));
    diff == 0
}

/// True only if `hash` uses a supported scheme and `password` matches it.
pub fn verify_hash(password: &[u8], hash: &str) -> bool {
    match scheme_of(hash) {
        Scheme::Sha512 | Scheme::Sha256 | Scheme::Bcrypt => {}
        _ => return false,
    }
    match crypt_raw(password, hash) {
        Some(out) => ct_eq(&out, hash.as_bytes()),
        None => false,
    }
}

/// Spend roughly the same time as a real verification, so that unknown or locked accounts
/// are not distinguishable by timing.
fn burn(password: &[u8]) {
    let _ = crypt_raw(password, "$6$kyaniteauth$");
}

/// Verify `password` for `username` against /etc/shadow.
pub fn authenticate(db: &Db, username: &str, password: &[u8]) -> Result<(), AuthError> {
    let sp = match db.shadow_for(username)? {
        Some(s) => s,
        None => {
            burn(password);
            return Err(AuthError::NoSuchUser);
        }
    };
    match scheme_of(&sp.hash) {
        Scheme::Locked => {
            burn(password);
            Err(AuthError::Locked)
        }
        Scheme::Empty => {
            burn(password);
            Err(AuthError::EmptyPassword)
        }
        Scheme::Unsupported => {
            burn(password);
            Err(AuthError::UnsupportedHash)
        }
        _ => {
            if verify_hash(password, &sp.hash) {
                Ok(())
            } else {
                Err(AuthError::BadPassword)
            }
        }
    }
}

/// Pure account-aging check (days since epoch).
///
/// Kyanite has no "change password now" dialog in `su`/`login`, so an expired or
/// must-change password is refused; fix it as root with `passwd`/`chage`.
pub fn account_status(sp: &Shadow, today: i64) -> Result<(), AuthError> {
    if sp.expire >= 0 && today >= sp.expire {
        return Err(AuthError::AccountExpired);
    }
    if sp.lastchg == 0 {
        return Err(AuthError::MustChangePassword);
    }
    if sp.lastchg > 0 && sp.max >= 0 && sp.max < 99999 {
        let due = sp.lastchg + sp.max;
        if today > due {
            if sp.inact >= 0 && today > due + sp.inact {
                return Err(AuthError::AccountExpired);
            }
            return Err(AuthError::PasswordExpired);
        }
    }
    Ok(())
}

/// Look up the shadow entry and apply [`account_status`] with today's date.
pub fn account_check(db: &Db, username: &str) -> Result<(), AuthError> {
    match db.shadow_for(username)? {
        Some(sp) => account_status(&sp, sys::today_days()),
        None => Err(AuthError::NoSuchUser),
    }
}

/// Delay after a failed attempt (slows down online guessing).
pub fn failure_delay() {
    std::thread::sleep(Duration::from_secs(2));
}

#[cfg(test)]
mod tests {
    use super::*;

    // crypt(3) devuelve un puntero a un buffer estatico de proceso. Los
    // binarios de produccion son monohilo, pero el harness de tests corre
    // en un thread pool. Serializa todo test que llegue a crypt_raw().
    use std::sync::Mutex;
    static CRYPT_LOCK: Mutex<()> = Mutex::new(());

    fn sp(lastchg: i64, max: i64, inact: i64, expire: i64) -> Shadow {
        Shadow {
            name: "u".into(),
            hash: "$6$x$y".into(),
            lastchg,
            min: 0,
            max,
            warn: 7,
            inact,
            expire,
        }
    }

    #[test]
    fn scheme_detection() {
        assert_eq!(scheme_of(""), Scheme::Empty);
        assert_eq!(scheme_of("!"), Scheme::Locked);
        assert_eq!(scheme_of("!$6$a$b"), Scheme::Locked);
        assert_eq!(scheme_of("*"), Scheme::Locked);
        assert_eq!(scheme_of("$6$a$b"), Scheme::Sha512);
        assert_eq!(scheme_of("$5$a$b"), Scheme::Sha256);
        assert_eq!(scheme_of("$2b$12$abc"), Scheme::Bcrypt);
        assert_eq!(scheme_of("$1$a$b"), Scheme::Unsupported);
        assert_eq!(scheme_of("$y$j9T$a$b"), Scheme::Unsupported);
        assert_eq!(scheme_of("abJnggxhB/yWI"), Scheme::Unsupported);
    }

    #[test]
    fn sha512_reference_vector() {
        let _g = CRYPT_LOCK.lock().unwrap();
        // Test vector from Ulrich Drepper's SHA-crypt specification.
        let out = crypt_raw(b"Hello world!", "$6$saltstring").expect("crypt failed");
        assert_eq!(
            out,
            b"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1".to_vec()
        );
    }

    #[test]
    fn verify_roundtrip() {
        let _g = CRYPT_LOCK.lock().unwrap();
        let hash = String::from_utf8(crypt_raw(b"correct horse", "$6$somesalt").unwrap()).unwrap();
        assert!(verify_hash(b"correct horse", &hash));
        assert!(!verify_hash(b"correct horsf", &hash));
        assert!(!verify_hash(b"", &hash));
    }

    #[test]
    fn weak_or_unknown_schemes_never_match() {
        assert!(!verify_hash(b"x", ""));
        assert!(!verify_hash(b"x", "!"));
        assert!(!verify_hash(b"x", "*"));
        assert!(!verify_hash(b"x", "$1$salt$hash"));
        assert!(!verify_hash(b"x", "abJnggxhB/yWI"));
    }

    #[test]
    fn password_with_nul_never_matches() {
        let _g = CRYPT_LOCK.lock().unwrap();
        let hash = String::from_utf8(crypt_raw(b"abc", "$6$somesalt").unwrap()).unwrap();
        assert!(!verify_hash(b"abc\0def", &hash));
    }

    #[test]
    fn ct_eq_basic() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn aging_rules() {
        // never expires
        assert!(account_status(&sp(19000, 99999, -1, -1), 30000).is_ok());
        // account expiry date reached
        assert!(matches!(
            account_status(&sp(19000, 99999, -1, 20000), 20000),
            Err(AuthError::AccountExpired)
        ));
        // forced change (chage -d 0)
        assert!(matches!(
            account_status(&sp(0, 99999, -1, -1), 20000),
            Err(AuthError::MustChangePassword)
        ));
        // password older than max
        assert!(matches!(
            account_status(&sp(19000, 90, -1, -1), 19200),
            Err(AuthError::PasswordExpired)
        ));
        // still inside max
        assert!(account_status(&sp(19000, 90, -1, -1), 19050).is_ok());
        // past the inactivity window
        assert!(matches!(
            account_status(&sp(19000, 90, 10, -1), 19200),
            Err(AuthError::AccountExpired)
        ));
        // empty lastchg disables aging
        assert!(account_status(&sp(-1, 90, -1, -1), 30000).is_ok());
    }
}
