//! Thin, audited wrappers around libc that every program in this crate uses.

use std::ffi::CStr;
use std::os::unix::io::RawFd;
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Overwrite `buf` with zeros in a way the optimizer cannot remove.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference to one byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A password buffer. The storage is allocated once with its final size (so it is never
/// reallocated, which would leave copies behind) and zeroed on drop.
pub struct Secret {
    buf: Vec<u8>,
    len: usize,
}

impl Secret {
    pub const MAX: usize = 1024;

    pub fn new() -> Secret {
        Secret {
            buf: vec![0u8; Secret::MAX],
            len: 0,
        }
    }

    /// Append a byte. Returns false (and stores nothing) when the buffer is full.
    pub fn push(&mut self, b: u8) -> bool {
        if self.len >= Secret::MAX {
            return false;
        }
        self.buf[self.len] = b;
        self.len += 1;
        true
    }

    /// Remove the last UTF-8 character.
    pub fn pop_char(&mut self) {
        while self.len > 0 {
            self.len -= 1;
            let b = self.buf[self.len];
            self.buf[self.len] = 0;
            if b & 0xC0 != 0x80 {
                break;
            }
        }
    }

    pub fn clear(&mut self) {
        let n = self.len;
        wipe(&mut self.buf[..n]);
        self.len = 0;
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Default for Secret {
    fn default() -> Self {
        Secret::new()
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.buf);
        self.len = 0;
    }
}

pub fn getuid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}

pub fn geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Make sure descriptors 0, 1 and 2 are open. A setuid program started with one of them
/// closed would otherwise hand a later `open()` result (say, a password file) to code that
/// believes it is writing to stderr.
pub fn ensure_std_fds() {
    for fd in 0..3 {
        // SAFETY: F_GETFD on any descriptor number has no memory effects.
        let r = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if r == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EBADF) {
            // SAFETY: the path is a valid NUL-terminated string.
            let nfd =
                unsafe { libc::open(b"/dev/null\0".as_ptr() as *const libc::c_char, libc::O_RDWR) };
            if nfd != fd {
                // Cannot restore a sane state: stop immediately.
                // SAFETY: _exit never returns and touches no Rust state.
                unsafe { libc::_exit(111) };
            }
        }
    }
}

/// Close every descriptor >= `first` (up to a sane limit).
pub fn close_from(first: i32) {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, writable rlimit structure.
    let ok = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } == 0;
    let max: i32 = if ok {
        std::cmp::min(lim.rlim_cur as u64, 65536) as i32
    } else {
        1024
    };
    for fd in first..max {
        // SAFETY: closing an arbitrary descriptor number is memory-safe; errors are irrelevant.
        unsafe { libc::close(fd) };
    }
}

/// Restore default signal dispositions and unblock every signal.
pub fn reset_signals() {
    // SAFETY: plain libc calls on valid, locally owned data.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
        for sig in 1..32 {
            if sig == libc::SIGKILL || sig == libc::SIGSTOP {
                continue;
            }
            libc::signal(sig, libc::SIG_DFL);
        }
    }
}

/// Put the process in a known state. Call this first thing in `main`.
pub fn harden_process() {
    ensure_std_fds();
    // SAFETY: prctl/setrlimit with valid arguments.
    unsafe {
        // No core dumps and no ptrace attach while we hold password material.
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        );
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
    }
    close_from(3);
    reset_signals();
}

/// True when this process is being traced (PRoot, strace, a debugger). Under PRoot the
/// credentials are emulated, which changes what can be verified about them.
pub fn traced() -> bool {
    match std::fs::read_to_string("/proc/self/status") {
        Ok(t) => t
            .lines()
            .find_map(|l| l.strip_prefix("TracerPid:"))
            .map(|v| v.trim() != "0")
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// Days since the Unix epoch (the unit used by `/etc/shadow`).
pub fn today_days() -> i64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (secs / 86400) as i64
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64
}

pub fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for `buf.len()` bytes; we force NUL termination below.
    let r = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len() - 1) };
    if r != 0 {
        return "kyanite".to_string();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len() - 1);
    let s = String::from_utf8_lossy(&buf[..end]).into_owned();
    if s.is_empty() {
        "kyanite".to_string()
    } else {
        s
    }
}

pub fn ttyname_fd(fd: RawFd) -> Option<String> {
    let mut buf = [0 as libc::c_char; 128];
    // SAFETY: the buffer is valid for `buf.len()` bytes.
    let r = unsafe { libc::ttyname_r(fd, buf.as_mut_ptr(), buf.len()) };
    if r != 0 {
        return None;
    }
    // SAFETY: ttyname_r succeeded, so the buffer holds a NUL-terminated string.
    let s = unsafe { CStr::from_ptr(buf.as_ptr()) };
    Some(s.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_push_pop() {
        let mut s = Secret::new();
        for b in "añb".bytes() {
            assert!(s.push(b));
        }
        s.pop_char();
        assert_eq!(s.as_bytes(), "añ".as_bytes());
        s.pop_char();
        assert_eq!(s.as_bytes(), b"a");
        s.clear();
        assert!(s.is_empty());
    }

    #[test]
    fn secret_overflow_is_reported() {
        let mut s = Secret::new();
        for _ in 0..Secret::MAX {
            assert!(s.push(b'x'));
        }
        assert!(!s.push(b'x'));
        assert_eq!(s.as_bytes().len(), Secret::MAX);
    }

    #[test]
    fn wipe_zeroes() {
        let mut v = vec![1u8, 2, 3];
        wipe(&mut v);
        assert_eq!(v, vec![0, 0, 0]);
    }
}
