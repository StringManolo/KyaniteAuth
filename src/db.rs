//! Account database: `/etc/passwd`, `/etc/group`, `/etc/shadow` and `/etc/shells`.
//!
//! Files are parsed here instead of going through libc's NSS so that the behaviour is
//! explicit, testable, and identical on every target. System files are refused when they
//! have unsafe ownership or permissions (fail closed).

use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_FILE: u64 = 4 * 1024 * 1024;
const MAX_GROUPS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// One `/etc/shadow` line. Numeric fields are in days; an empty or invalid field is -1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shadow {
    pub name: String,
    pub hash: String,
    pub lastchg: i64,
    pub min: i64,
    pub max: i64,
    pub warn: i64,
    pub inact: i64,
    pub expire: i64,
}

fn num(s: &str) -> i64 {
    s.trim().parse::<i64>().unwrap_or(-1)
}

/// A name that is safe to look up and to print.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.starts_with('-')
        && !s
            .chars()
            .any(|c| c == ':' || c == '/' || c.is_whitespace() || c.is_control())
}

pub fn parse_passwd(text: &str) -> Vec<User> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 || !valid_name(f[0]) {
            continue;
        }
        let (uid, gid) = match (f[2].parse::<u32>(), f[3].parse::<u32>()) {
            (Ok(u), Ok(g)) => (u, g),
            _ => continue,
        };
        out.push(User {
            name: f[0].to_string(),
            uid,
            gid,
            gecos: f[4].to_string(),
            home: f[5].to_string(),
            shell: f[6].to_string(),
        });
    }
    out
}

pub fn parse_group(text: &str) -> Vec<Group> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 || !valid_name(f[0]) {
            continue;
        }
        let gid = match f[2].parse::<u32>() {
            Ok(g) => g,
            Err(_) => continue,
        };
        let members = f[3]
            .split(',')
            .filter(|m| !m.is_empty())
            .map(|m| m.to_string())
            .collect();
        out.push(Group {
            name: f[0].to_string(),
            gid,
            members,
        });
    }
    out
}

pub fn parse_shadow(text: &str) -> Vec<Shadow> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 8 || !valid_name(f[0]) {
            continue;
        }
        out.push(Shadow {
            name: f[0].to_string(),
            hash: f[1].to_string(),
            lastchg: num(f[2]),
            min: num(f[3]),
            max: num(f[4]),
            warn: num(f[5]),
            inact: num(f[6]),
            expire: num(f[7]),
        });
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Public,
    Secret,
}

pub struct Db {
    passwd: PathBuf,
    group: PathBuf,
    shadow: PathBuf,
    shells: PathBuf,
    strict: bool,
}

impl Db {
    /// The real system files, with ownership and permission checks enabled.
    pub fn system() -> Db {
        Db {
            passwd: PathBuf::from("/etc/passwd"),
            group: PathBuf::from("/etc/group"),
            shadow: PathBuf::from("/etc/shadow"),
            shells: PathBuf::from("/etc/shells"),
            strict: true,
        }
    }

    /// Files named passwd/group/shadow/shells inside `dir`, without ownership checks
    /// (used by tests).
    pub fn in_dir(dir: &Path) -> Db {
        Db {
            passwd: dir.join("passwd"),
            group: dir.join("group"),
            shadow: dir.join("shadow"),
            shells: dir.join("shells"),
            strict: false,
        }
    }

    fn read_file(&self, path: &Path, kind: Kind) -> io::Result<String> {
        let f = File::open(path)?;
        let md = f.metadata()?;
        if !md.is_file() {
            return Err(unsafe_file(path, "not a regular file"));
        }
        if self.strict {
            if md.uid() != 0 {
                return Err(unsafe_file(path, "not owned by root"));
            }
            let bad_bits = match kind {
                Kind::Public => 0o022,
                Kind::Secret => 0o027,
            };
            if md.mode() & bad_bits != 0 {
                return Err(unsafe_file(path, "unsafe permissions"));
            }
        }
        let mut data = Vec::new();
        let mut limited = f.take(MAX_FILE + 1);
        limited.read_to_end(&mut data)?;
        if data.len() as u64 > MAX_FILE {
            return Err(unsafe_file(path, "file too large"));
        }
        Ok(String::from_utf8_lossy(&data).into_owned())
    }

    pub fn user_by_name(&self, name: &str) -> io::Result<Option<User>> {
        if !valid_name(name) {
            return Ok(None);
        }
        let text = self.read_file(&self.passwd, Kind::Public)?;
        Ok(parse_passwd(&text).into_iter().find(|u| u.name == name))
    }

    pub fn user_by_uid(&self, uid: u32) -> io::Result<Option<User>> {
        let text = self.read_file(&self.passwd, Kind::Public)?;
        Ok(parse_passwd(&text).into_iter().find(|u| u.uid == uid))
    }

    pub fn group_by_name(&self, name: &str) -> io::Result<Option<Group>> {
        let text = self.read_file(&self.group, Kind::Public)?;
        Ok(parse_group(&text).into_iter().find(|g| g.name == name))
    }

    pub fn shadow_for(&self, name: &str) -> io::Result<Option<Shadow>> {
        if !valid_name(name) {
            return Ok(None);
        }
        let text = self.read_file(&self.shadow, Kind::Secret)?;
        Ok(parse_shadow(&text).into_iter().find(|s| s.name == name))
    }

    /// Primary group first, then every group that lists the user as a member.
    pub fn groups_for(&self, user: &User) -> io::Result<Vec<u32>> {
        let mut out = vec![user.gid];
        let text = self.read_file(&self.group, Kind::Public)?;
        for g in parse_group(&text) {
            if g.members.iter().any(|m| m == &user.name) && !out.contains(&g.gid) {
                out.push(g.gid);
                if out.len() >= MAX_GROUPS {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Names of every group the user belongs to (primary group included).
    pub fn group_names_for(&self, user: &User) -> io::Result<Vec<String>> {
        let text = self.read_file(&self.group, Kind::Public)?;
        let mut out: Vec<String> = Vec::new();
        for g in parse_group(&text) {
            let member = g.gid == user.gid || g.members.iter().any(|m| m == &user.name);
            if member && !out.contains(&g.name) {
                out.push(g.name);
            }
        }
        Ok(out)
    }

    /// Is `shell` listed in /etc/shells? Falls back to a built-in list if the file is
    /// missing or unreadable.
    pub fn shell_allowed(&self, shell: &str) -> bool {
        match self.read_file(&self.shells, Kind::Public) {
            Ok(text) => text
                .lines()
                .map(|l| l.trim())
                .any(|l| l.starts_with('/') && l == shell),
            Err(_) => crate::BUILTIN_SHELLS.contains(&shell),
        }
    }
}

fn unsafe_file(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{}: {}", path.display(), why),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/brush\n\
        # comment\n\
        alice:x:1000:1000:Alice,,,:/home/alice:/bin/brush\n\
        broken:x:notanumber:1:x:/:/bin/sh\n\
        short:x:1\n\
        bad name:x:5:5::/:/bin/sh\n";

    #[test]
    fn passwd_parsing_skips_bad_lines() {
        let u = parse_passwd(PASSWD);
        assert_eq!(u.len(), 2);
        assert_eq!(u[1].name, "alice");
        assert_eq!(u[1].uid, 1000);
        assert_eq!(u[1].home, "/home/alice");
    }

    #[test]
    fn group_parsing() {
        let g = parse_group("wheel:x:10:alice,bob\nempty:x:11:\n");
        assert_eq!(g.len(), 2);
        assert_eq!(g[0].members, vec!["alice", "bob"]);
        assert!(g[1].members.is_empty());
    }

    #[test]
    fn shadow_parsing() {
        let s = parse_shadow("alice:$6$x$y:19000:0:99999:7:::\nbob:!:0:::::: \n");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].lastchg, 19000);
        assert_eq!(s[0].max, 99999);
        assert_eq!(s[0].inact, -1);
        assert_eq!(s[0].expire, -1);
        assert_eq!(s[1].hash, "!");
        assert_eq!(s[1].lastchg, 0);
    }

    #[test]
    fn name_validation() {
        assert!(valid_name("alice"));
        assert!(!valid_name(""));
        assert!(!valid_name("-x"));
        assert!(!valid_name("a:b"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name("a b"));
        assert!(!valid_name("a\nb"));
    }

    #[test]
    fn lookups_and_groups() {
        let dir = std::env::temp_dir().join(format!("kyauth-db-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("passwd"), PASSWD).unwrap();
        fs::write(
            dir.join("group"),
            "alice:x:1000:\nwheel:x:10:alice\nusers:x:100:bob\n",
        )
        .unwrap();
        fs::write(dir.join("shadow"), "alice:$6$s$h:19000:0:99999:7:::\n").unwrap();
        fs::write(dir.join("shells"), "# shells\n/bin/brush\n").unwrap();
        let db = Db::in_dir(&dir);

        let a = db.user_by_name("alice").unwrap().unwrap();
        assert_eq!(a.uid, 1000);
        assert!(db.user_by_name("nobody-here").unwrap().is_none());
        assert_eq!(db.user_by_uid(0).unwrap().unwrap().name, "root");
        assert_eq!(db.groups_for(&a).unwrap(), vec![1000, 10]);
        assert_eq!(db.group_names_for(&a).unwrap(), vec!["alice", "wheel"]);
        assert!(db.shadow_for("alice").unwrap().is_some());
        assert!(db.shell_allowed("/bin/brush"));
        assert!(!db.shell_allowed("/bin/nologin"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
