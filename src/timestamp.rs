//! Password cache for `sudo`, bound to the terminal session.
//!
//! A record is keyed by (session id, start time of the session leader, terminal device),
//! so a recycled pid or another terminal can never inherit someone else's authentication.
//! Time comes from CLOCK_BOOTTIME (unaffected by changes of the wall clock). Records live in
//! a root-only directory under /run, which is cleared at every boot. If anything about the
//! session cannot be established, nothing is cached and the password is simply asked again.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;

pub const TS_DIR: &str = "/run/kyanite-auth/ts";
const MAX_RECORDS: usize = 32;
const MAX_AGE_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionKey {
    pub sid: u32,
    pub sid_start: u64,
    pub tty: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    key: SessionKey,
    at: u64,
}

/// Field 22 (starttime) of /proc/PID/stat. The command name may contain spaces and
/// parentheses, so parsing starts after the LAST ')'.
pub fn parse_stat_starttime(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')?;
    stat[close + 1..].split_whitespace().nth(19)?.parse().ok()
}

pub fn boottime_secs() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 || ts.tv_sec <= 0 {
        return None;
    }
    Some(ts.tv_sec as u64)
}

impl SessionKey {
    /// The key of the current terminal session, or None when it cannot be established
    /// (no controlling terminal, no /proc, ...).
    pub fn current() -> Option<SessionKey> {
        // SAFETY: getsid has no memory effects.
        let sid = unsafe { libc::getsid(0) };
        if sid <= 0 {
            return None;
        }
        let stat = fs::read_to_string(format!("/proc/{sid}/stat")).ok()?;
        let sid_start = parse_stat_starttime(&stat)?;
        let mut tty = None;
        for fd in 0..3 {
            // SAFETY: isatty has no memory effects.
            if unsafe { libc::isatty(fd) } == 1 {
                // SAFETY: an all-zero stat is a valid value to be overwritten by fstat.
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                // SAFETY: `st` is a valid, writable stat structure.
                if unsafe { libc::fstat(fd, &mut st) } == 0 {
                    tty = Some(st.st_rdev as u64);
                    break;
                }
            }
        }
        Some(SessionKey {
            sid: sid as u32,
            sid_start,
            tty: tty?,
        })
    }
}

fn format_records(recs: &[Record]) -> String {
    let mut s = String::new();
    for r in recs {
        s.push_str(&format!(
            "{} {} {} {}\n",
            r.key.sid, r.key.sid_start, r.key.tty, r.at
        ));
    }
    s
}

fn parse_records(text: &str) -> Vec<Record> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 4 {
            continue;
        }
        if let (Ok(sid), Ok(sid_start), Ok(tty), Ok(at)) = (
            f[0].parse::<u32>(),
            f[1].parse::<u64>(),
            f[2].parse::<u64>(),
            f[3].parse::<u64>(),
        ) {
            out.push(Record {
                key: SessionKey {
                    sid,
                    sid_start,
                    tty,
                },
                at,
            });
        }
    }
    out
}

pub struct Store {
    dir: PathBuf,
    strict: bool,
}

impl Store {
    pub fn system() -> Store {
        Store {
            dir: PathBuf::from(TS_DIR),
            strict: true,
        }
    }

    /// A store in an arbitrary directory without ownership checks (tests).
    pub fn in_dir(dir: PathBuf) -> Store {
        Store { dir, strict: false }
    }

    fn ensure_dir(&self) -> io::Result<()> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        let md = fs::symlink_metadata(&self.dir)?;
        if !md.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "timestamp directory is not a directory",
            ));
        }
        if self.strict && (md.uid() != 0 || md.mode() & 0o077 != 0) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe timestamp directory",
            ));
        }
        Ok(())
    }

    /// Open (and lock) the record file of `uid`.
    fn open(&self, uid: u32, create: bool) -> io::Result<File> {
        let path = self.dir.join(uid.to_string());
        let mut o = OpenOptions::new();
        o.read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        if create {
            o.create(true).mode(0o600);
        }
        let f = o.open(path)?;
        let md = f.metadata()?;
        if !md.is_file() || (self.strict && (md.uid() != 0 || md.mode() & 0o077 != 0)) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe timestamp file",
            ));
        }
        // SAFETY: flock on a descriptor we own.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(f)
    }

    fn load(f: &mut File) -> Vec<Record> {
        let mut text = String::new();
        if f.seek(SeekFrom::Start(0)).is_err() || f.read_to_string(&mut text).is_err() {
            return Vec::new();
        }
        parse_records(&text)
    }

    fn save(f: &mut File, recs: &[Record]) -> io::Result<()> {
        f.set_len(0)?;
        f.seek(SeekFrom::Start(0))?;
        f.write_all(format_records(recs).as_bytes())
    }

    /// Is there a record for this session younger than `timeout_min` minutes?
    pub fn is_valid(&self, uid: u32, key: &SessionKey, timeout_min: u64) -> bool {
        if timeout_min == 0 {
            return false;
        }
        let now = match boottime_secs() {
            Some(n) => n,
            None => return false,
        };
        if self.ensure_dir().is_err() {
            return false;
        }
        let mut f = match self.open(uid, false) {
            Ok(f) => f,
            Err(_) => return false,
        };
        Store::load(&mut f)
            .iter()
            .any(|r| r.key == *key && now >= r.at && now - r.at < timeout_min.saturating_mul(60))
    }

    /// Record a successful authentication now.
    pub fn touch(&self, uid: u32, key: &SessionKey) -> io::Result<()> {
        let now = boottime_secs().ok_or_else(|| io::Error::other("no monotonic clock"))?;
        self.ensure_dir()?;
        let mut f = self.open(uid, true)?;
        let mut recs: Vec<Record> = Store::load(&mut f)
            .into_iter()
            .filter(|r| r.key != *key && now >= r.at && now - r.at < MAX_AGE_SECS)
            .collect();
        recs.push(Record { key: *key, at: now });
        if recs.len() > MAX_RECORDS {
            let drop_n = recs.len() - MAX_RECORDS;
            recs.drain(..drop_n);
        }
        Store::save(&mut f, &recs)
    }

    /// Forget this session's authentication (`sudo -k`).
    pub fn remove(&self, uid: u32, key: &SessionKey) {
        if self.ensure_dir().is_err() {
            return;
        }
        if let Ok(mut f) = self.open(uid, false) {
            let recs: Vec<Record> = Store::load(&mut f)
                .into_iter()
                .filter(|r| r.key != *key)
                .collect();
            let _ = Store::save(&mut f, &recs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_parsing() {
        let stat = "1 (x) S 0 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 12345 999 888";
        assert_eq!(parse_stat_starttime(stat), Some(12345));
        // command names with spaces and parentheses
        let tricky = "7 (a) b) c) S 0 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 777 1";
        assert_eq!(parse_stat_starttime(tricky), Some(777));
        assert_eq!(parse_stat_starttime("garbage"), None);
        assert_eq!(parse_stat_starttime("1 (x) S 0 1"), None);
    }

    #[test]
    fn record_roundtrip() {
        let r = Record {
            key: SessionKey {
                sid: 10,
                sid_start: 20,
                tty: 30,
            },
            at: 40,
        };
        let text = format_records(&[r]);
        assert_eq!(parse_records(&text), vec![r]);
        assert!(parse_records("1 2 3\nx y z w\n").is_empty());
    }

    #[test]
    fn store_lifecycle() {
        let dir = std::env::temp_dir().join(format!("kyauth-ts-{}", std::process::id()));
        let store = Store::in_dir(dir.clone());
        let k1 = SessionKey {
            sid: 1,
            sid_start: 100,
            tty: 5,
        };
        let k2 = SessionKey { sid: 2, ..k1 };
        let k3 = SessionKey {
            sid_start: 101,
            ..k1
        };
        assert!(!store.is_valid(1000, &k1, 15));
        store.touch(1000, &k1).unwrap();
        assert!(store.is_valid(1000, &k1, 15));
        // other session, recycled pid (different start time) and other user: no
        assert!(!store.is_valid(1000, &k2, 15));
        assert!(!store.is_valid(1000, &k3, 15));
        assert!(!store.is_valid(1001, &k1, 15));
        // timeout 0 means always ask
        assert!(!store.is_valid(1000, &k1, 0));
        store.remove(1000, &k1);
        assert!(!store.is_valid(1000, &k1, 15));
        let _ = fs::remove_dir_all(&dir);
    }
}
