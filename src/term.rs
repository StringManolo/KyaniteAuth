//! Terminal input: passwords without echo and plain lines, always with a timeout.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use crate::sys::Secret;

struct Tty {
    _file: Option<File>,
    fd: RawFd,
}

impl Tty {
    /// Prefer /dev/tty (never redirected by the caller's pipes); fall back to stdin if it
    /// is a terminal.
    fn open() -> io::Result<Tty> {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open("/dev/tty")
        {
            Ok(f) => {
                let fd = f.as_raw_fd();
                Ok(Tty { _file: Some(f), fd })
            }
            Err(e) => {
                // SAFETY: isatty on descriptor 0 has no memory effects.
                if unsafe { libc::isatty(0) } == 1 {
                    Ok(Tty { _file: None, fd: 0 })
                } else {
                    Err(e)
                }
            }
        }
    }
}

fn write_fd(fd: RawFd, data: &[u8]) {
    let mut off = 0;
    while off < data.len() {
        // SAFETY: the pointer/length pair describes the live slice `data[off..]`.
        let n = unsafe {
            libc::write(
                fd,
                data[off..].as_ptr() as *const libc::c_void,
                data.len() - off,
            )
        };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        off += n as usize;
    }
}

fn wait_readable(fd: RawFd, deadline: Option<Instant>) -> io::Result<()> {
    loop {
        let wait_ms: i32 = match deadline {
            Some(d) => {
                let now = Instant::now();
                if now >= d {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
                }
                std::cmp::min((d - now).as_millis(), i32::MAX as u128) as i32
            }
            None => -1,
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid pollfd and the count is 1.
        let r = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if r > 0 {
            return Ok(());
        }
        // r == 0: loop again; the deadline check above decides whether we are done.
    }
}

fn read_byte(fd: RawFd) -> io::Result<Option<u8>> {
    loop {
        let mut b = [0u8; 1];
        // SAFETY: the buffer is valid for one byte.
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut libc::c_void, 1) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Ok(None);
        }
        return Ok(Some(b[0]));
    }
}

/// Restores the terminal settings (and ends the prompt line) on every exit path.
struct TermiosGuard {
    fd: RawFd,
    old: libc::termios,
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        // SAFETY: `old` was filled in by tcgetattr on this descriptor.
        unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.old) };
        write_fd(self.fd, b"\n");
    }
}

fn deadline_from(timeout_secs: u32) -> Option<Instant> {
    if timeout_secs == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_secs(timeout_secs as u64))
    }
}

/// Read a password with echo disabled.
///
/// ISIG is switched off while reading so that Ctrl-C cannot kill the process and leave the
/// terminal without echo; Ctrl-C and Ctrl-D are handled here instead. Input longer than
/// `Secret::MAX` is an error (never silently truncated).
pub fn read_password(prompt: &str, timeout_secs: u32) -> io::Result<Secret> {
    let tty = Tty::open()?;
    let fd = tty.fd;

    // SAFETY: an all-zero termios is a valid value to be overwritten by tcgetattr.
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `old` is a valid, writable termios.
    if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut raw = old;
    raw.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG);
    raw.c_cc[libc::VMIN] = 1;
    raw.c_cc[libc::VTIME] = 0;
    // SAFETY: `raw` is a valid termios derived from the current settings.
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = TermiosGuard { fd, old };

    write_fd(fd, prompt.as_bytes());
    let deadline = deadline_from(timeout_secs);
    let mut secret = Secret::new();
    let mut too_long = false;

    loop {
        wait_readable(fd, deadline)?;
        let b = match read_byte(fd)? {
            Some(b) => b,
            None => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of input")),
        };
        match b {
            b'\n' | b'\r' => break,
            0x03 => return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted")),
            0x04 => {
                if secret.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of input"));
                }
            }
            0x7f | 0x08 => secret.pop_char(),
            0x15 => secret.clear(),
            c if c < 0x20 => {}
            c => {
                if !secret.push(c) {
                    too_long = true;
                }
            }
        }
    }

    if too_long {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "input too long"));
    }
    Ok(secret)
}

/// Read one line with the terminal's normal echo and line editing (used for user names).
pub fn read_line(prompt: &str, timeout_secs: u32, max: usize) -> io::Result<String> {
    let tty = Tty::open()?;
    let fd = tty.fd;
    write_fd(fd, prompt.as_bytes());
    let deadline = deadline_from(timeout_secs);
    let mut line: Vec<u8> = Vec::new();
    let mut too_long = false;
    loop {
        wait_readable(fd, deadline)?;
        match read_byte(fd)? {
            None => {
                if line.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "end of input"));
                }
                break;
            }
            Some(b'\n') => break,
            Some(b) => {
                if line.len() < max {
                    line.push(b);
                } else {
                    too_long = true;
                }
            }
        }
    }
    if too_long {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "input too long"));
    }
    String::from_utf8(line)
        .map(|s| s.trim().to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "input is not valid UTF-8"))
}

/// A short, user-facing description of a failed password/line read.
pub fn describe(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::TimedOut => "timed out waiting for input".to_string(),
        io::ErrorKind::Interrupted => "interrupted".to_string(),
        io::ErrorKind::UnexpectedEof => "no input".to_string(),
        io::ErrorKind::InvalidData => "input too long or invalid".to_string(),
        _ => format!("a terminal is required to read the password ({e})"),
    }
}
