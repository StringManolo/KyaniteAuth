//! Writing the account files: users, groups and passwords.
//!
//! Every operation takes the lock used by shadow-utils (`/etc/.pwd.lock`, a `fcntl` write
//! lock), edits the files as text lines (unknown lines and comments are preserved) and
//! replaces each file atomically (temporary file in the same directory, fsync, rename)
//! with its previous owner and mode. All paths hang off a root directory so that an
//! installer can work on a target system mounted somewhere else.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::auth::{self, Scheme};
use crate::db::{parse_group, parse_passwd, parse_shadow, valid_name};
use crate::sys;

pub const UID_MIN: u32 = 1000;
pub const UID_MAX: u32 = 59999;
/// Work factor of new SHA-512 hashes.
pub const SHA_ROUNDS: u32 = 100_000;
pub const MIN_PASSWORD_LEN: usize = 8;

pub struct Paths {
    pub root: PathBuf,
    pub passwd: PathBuf,
    pub group: PathBuf,
    pub shadow: PathBuf,
    pub lock: PathBuf,
    pub skel: PathBuf,
}

impl Paths {
    pub fn new(root: &Path) -> Paths {
        Paths {
            root: root.to_path_buf(),
            passwd: root.join("etc/passwd"),
            group: root.join("etc/group"),
            shadow: root.join("etc/shadow"),
            lock: root.join("etc/.pwd.lock"),
            skel: root.join("etc/skel"),
        }
    }

    pub fn system() -> Paths {
        Paths::new(Path::new("/"))
    }

    /// `/home/alice` inside the target root.
    pub fn in_root(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }
}

/// Letters, digits, `_` and `-`; starts with a lowercase letter or `_`; at most 32 chars.
pub fn valid_account_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn io_err(path: &Path, e: io::Error) -> String {
    format!("{}: {e}", path.display())
}

// ---------------------------------------------------------------- locking and files

/// The shadow-utils lock: a `fcntl` write lock on `etc/.pwd.lock`, released on drop.
pub struct Lock {
    _file: File,
}

impl Lock {
    pub fn acquire(path: &Path) -> io::Result<Lock> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)?;
        // SAFETY: an all-zero flock is a valid value; the fields we need are set below.
        let mut fl: libc::flock = unsafe { std::mem::zeroed() };
        fl.l_type = libc::F_WRLCK as _;
        fl.l_whence = libc::SEEK_SET as _;
        fl.l_start = 0;
        fl.l_len = 0;
        loop {
            // SAFETY: `fl` is a valid flock structure and the descriptor is open.
            let r = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETLKW, &fl) };
            if r == 0 {
                break;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        Ok(Lock { _file: f })
    }
}

fn lock(p: &Paths) -> Result<Lock, String> {
    Lock::acquire(&p.lock).map_err(|e| io_err(&p.lock, e))
}

/// A file as text lines, remembering owner and mode so they can be restored.
struct Table {
    lines: Vec<String>,
    mode: u32,
    uid: u32,
    gid: u32,
}

impl Table {
    fn load(path: &Path, default_mode: u32) -> Result<Table, String> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let md = fs::metadata(path).map_err(|e| io_err(path, e))?;
                Ok(Table {
                    lines: text.lines().map(String::from).collect(),
                    mode: md.mode() & 0o7777,
                    uid: md.uid(),
                    gid: md.gid(),
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Table {
                lines: Vec::new(),
                mode: default_mode,
                uid: 0,
                gid: 0,
            }),
            Err(e) => Err(io_err(path, e)),
        }
    }

    fn index_of(&self, name: &str) -> Option<usize> {
        self.lines
            .iter()
            .position(|l| l.split(':').next() == Some(name))
    }

    fn fields(&self, idx: usize, min: usize) -> Vec<String> {
        let mut f: Vec<String> = self.lines[idx].split(':').map(String::from).collect();
        if f.len() < min {
            f.resize(min, String::new());
        }
        f
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        let mut content = self.lines.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        write_atomic(path, &content, self.mode, self.uid, self.gid).map_err(|e| io_err(path, e))
    }
}

fn write_atomic(path: &Path, content: &str, mode: u32, uid: u32, gid: u32) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let tmp = dir.join(format!(".{}.kyauth-new", name.to_string_lossy()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let res = (|| -> io::Result<()> {
        f.write_all(content.as_bytes())?;
        match std::os::unix::fs::fchown(&f, Some(uid), Some(gid)) {
            Ok(()) => {}
            // PRoot's emulated ids cannot always be applied to the host file.
            Err(_) if sys::traced() => {}
            Err(e) => return Err(e),
        }
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()
    })();
    match res {
        Ok(()) => fs::rename(&tmp, path),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

// ---------------------------------------------------------------- passwords

/// 16 random characters from the crypt(3) alphabet.
fn new_salt() -> io::Result<String> {
    const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut buf = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    // 256 is a multiple of 64, so this does not bias the result.
    Ok(buf
        .iter()
        .map(|b| ALPHABET[(*b & 63) as usize] as char)
        .collect())
}

/// A new SHA-512 hash (`$6$rounds=...$salt$...`), checked by verifying it right away.
pub fn hash_password(password: &[u8]) -> Result<String, String> {
    let salt = new_salt().map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    let setting = format!("$6$rounds={SHA_ROUNDS}${salt}");
    let hash = auth::crypt_raw(password, &setting)
        .and_then(|v| String::from_utf8(v).ok())
        .ok_or_else(|| "cannot hash the password (does it contain a NUL byte?)".to_string())?;
    if auth::scheme_of(&hash) != Scheme::Sha512 || !auth::verify_hash(password, &hash) {
        return Err("the C library produced an unusable hash".to_string());
    }
    Ok(hash)
}

/// The quality rules for NEW passwords chosen by an ordinary user (root is not held to them).
pub fn check_new_password(user: &str, password: &[u8]) -> Result<(), String> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(format!(
            "the password must have at least {MIN_PASSWORD_LEN} characters"
        ));
    }
    if password == user.as_bytes() {
        return Err("the password must not be the user name".to_string());
    }
    Ok(())
}

fn hash_field_ok(h: &str) -> bool {
    matches!(
        auth::scheme_of(h),
        Scheme::Sha512 | Scheme::Sha256 | Scheme::Bcrypt | Scheme::Locked
    ) && !h.contains(':')
        && !h.contains('\n')
}

// ---------------------------------------------------------------- operations

#[derive(Default)]
pub struct NewUser {
    pub name: String,
    pub uid: Option<u32>,
    /// Existing primary group, by name or number. None: a private group named like the user.
    pub group: Option<String>,
    pub groups: Vec<String>,
    pub comment: String,
    pub home: Option<String>,
    pub shell: Option<String>,
    pub hash: Option<String>,
    pub no_user_group: bool,
}

pub struct Created {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

fn text_field_ok(s: &str) -> bool {
    !s.contains(':') && !s.contains('\n') && !s.contains('\r')
}

fn used_ids(lines: &[String], col: usize) -> Vec<u32> {
    lines
        .iter()
        .filter_map(|l| l.split(':').nth(col).and_then(|v| v.parse::<u32>().ok()))
        .collect()
}

fn first_free(used: &[u32], from: u32) -> Option<u32> {
    (from..=UID_MAX).find(|n| !used.contains(n))
}

/// First free id in the system range (100-999), free both as a uid and as a gid.
pub fn free_system_id(p: &Paths) -> Result<u32, String> {
    let lines = |path| -> Vec<String> {
        fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(String::from)
            .collect()
    };
    let uids = used_ids(&lines(&p.passwd), 2);
    let gids = used_ids(&lines(&p.group), 2);
    (100..UID_MIN)
        .find(|n| !uids.contains(n) && !gids.contains(n))
        .ok_or_else(|| "no free system id left".to_string())
}

pub fn add_user(p: &Paths, nu: &NewUser) -> Result<Created, String> {
    if !valid_account_name(&nu.name) {
        return Err(format!("invalid user name '{}'", nu.name));
    }
    let shell = nu
        .shell
        .clone()
        .unwrap_or_else(|| crate::DEFAULT_SHELL.to_string());
    let home = nu
        .home
        .clone()
        .unwrap_or_else(|| format!("/home/{}", nu.name));
    if !shell.starts_with('/') || !home.starts_with('/') {
        return Err("the home directory and the shell must be absolute paths".to_string());
    }
    if ![&shell, &home, &nu.comment]
        .iter()
        .all(|s| text_field_ok(s))
    {
        return Err("fields must not contain ':' or line breaks".to_string());
    }
    if let Some(h) = &nu.hash {
        if !hash_field_ok(h) {
            return Err("unsupported password hash (use SHA-512, SHA-256 or bcrypt)".to_string());
        }
    }

    let _lock = lock(p)?;
    let mut passwd = Table::load(&p.passwd, 0o644)?;
    let mut group = Table::load(&p.group, 0o644)?;
    let mut shadow = Table::load(&p.shadow, 0o640)?;

    if passwd.index_of(&nu.name).is_some() {
        return Err(format!("user '{}' already exists", nu.name));
    }
    let uids = used_ids(&passwd.lines, 2);
    let uid = match nu.uid {
        Some(u) => {
            if uids.contains(&u) {
                return Err(format!("uid {u} is already in use"));
            }
            u
        }
        None => first_free(&uids, UID_MIN).ok_or("no free uid left")?,
    };

    let gids = used_ids(&group.lines, 2);
    let mut group_changed = false;
    let gid = match &nu.group {
        Some(g) => match g.parse::<u32>() {
            Ok(n) => n,
            Err(_) => {
                let i = group
                    .index_of(g)
                    .ok_or_else(|| format!("group '{g}' does not exist"))?;
                group.fields(i, 4)[2]
                    .parse::<u32>()
                    .map_err(|_| "corrupt group file".to_string())?
            }
        },
        None if nu.no_user_group => 100,
        None => {
            if group.index_of(&nu.name).is_some() {
                return Err(format!(
                    "group '{}' exists; use -g {} to put the user in it",
                    nu.name, nu.name
                ));
            }
            let gid = if !gids.contains(&uid) {
                uid
            } else {
                first_free(&gids, UID_MIN).ok_or("no free gid left")?
            };
            group.lines.push(format!("{}:x:{}:", nu.name, gid));
            group_changed = true;
            gid
        }
    };

    for g in &nu.groups {
        let i = group
            .index_of(g)
            .ok_or_else(|| format!("group '{g}' does not exist"))?;
        let mut f = group.fields(i, 4);
        let mut members: Vec<String> = f[3]
            .split(',')
            .filter(|m| !m.is_empty())
            .map(String::from)
            .collect();
        if !members.contains(&nu.name) {
            members.push(nu.name.clone());
        }
        f[3] = members.join(",");
        group.lines[i] = f.join(":");
        group_changed = true;
    }

    passwd.lines.push(format!(
        "{}:x:{}:{}:{}:{}:{}",
        nu.name, uid, gid, nu.comment, home, shell
    ));
    let hash = nu.hash.clone().unwrap_or_else(|| "!".to_string());
    shadow.lines.push(format!(
        "{}:{}:{}:0:99999:7:::",
        nu.name,
        hash,
        sys::today_days()
    ));

    if group_changed {
        group.save(&p.group)?;
    }
    passwd.save(&p.passwd)?;
    shadow.save(&p.shadow)?;
    Ok(Created { uid, gid, home })
}

/// Create `home` (mode 0700) inside the target root and fill it from `/etc/skel`.
pub fn create_home(p: &Paths, home: &str, uid: u32, gid: u32) -> Result<(), String> {
    let dir = p.in_root(home);
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    match fs::create_dir(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(format!("{} already exists; not touching it", dir.display()))
        }
        Err(e) => return Err(io_err(&dir, e)),
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| io_err(&dir, e))?;
    chown_best_effort(&dir, uid, gid, false)?;
    if p.skel.is_dir() {
        copy_tree(&p.skel, &dir, uid, gid)?;
    }
    Ok(())
}

fn chown_best_effort(path: &Path, uid: u32, gid: u32, symlink: bool) -> Result<(), String> {
    let r = if symlink {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))
    } else {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))
    };
    match r {
        Ok(()) => Ok(()),
        Err(_) if sys::traced() => Ok(()),
        Err(e) => Err(io_err(path, e)),
    }
}

fn copy_tree(src: &Path, dst: &Path, uid: u32, gid: u32) -> Result<(), String> {
    let entries = fs::read_dir(src).map_err(|e| io_err(src, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_err(src, e))?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ft = entry.file_type().map_err(|e| io_err(&from, e))?;
        if ft.is_symlink() {
            let target = fs::read_link(&from).map_err(|e| io_err(&from, e))?;
            std::os::unix::fs::symlink(&target, &to).map_err(|e| io_err(&to, e))?;
            chown_best_effort(&to, uid, gid, true)?;
        } else if ft.is_dir() {
            fs::create_dir(&to).map_err(|e| io_err(&to, e))?;
            let mode = fs::metadata(&from).map_err(|e| io_err(&from, e))?.mode() & 0o777;
            fs::set_permissions(&to, fs::Permissions::from_mode(mode))
                .map_err(|e| io_err(&to, e))?;
            chown_best_effort(&to, uid, gid, false)?;
            copy_tree(&from, &to, uid, gid)?;
        } else if ft.is_file() {
            fs::copy(&from, &to).map_err(|e| io_err(&to, e))?;
            chown_best_effort(&to, uid, gid, false)?;
        }
        // Sockets, devices and fifos are not copied.
    }
    Ok(())
}

pub fn add_group(p: &Paths, name: &str, gid: Option<u32>) -> Result<u32, String> {
    if !valid_account_name(name) {
        return Err(format!("invalid group name '{name}'"));
    }
    let _lock = lock(p)?;
    let mut group = Table::load(&p.group, 0o644)?;
    if group.index_of(name).is_some() {
        return Err(format!("group '{name}' already exists"));
    }
    let gids = used_ids(&group.lines, 2);
    let gid = match gid {
        Some(g) => {
            if gids.contains(&g) {
                return Err(format!("gid {g} is already in use"));
            }
            g
        }
        None => first_free(&gids, UID_MIN).ok_or("no free gid left")?,
    };
    group.lines.push(format!("{name}:x:{gid}:"));
    group.save(&p.group)?;
    Ok(gid)
}

/// Create the group if it is missing; returns its gid either way.
pub fn ensure_group(p: &Paths, name: &str, gid: Option<u32>) -> Result<u32, String> {
    {
        let text = fs::read_to_string(&p.group).unwrap_or_default();
        if let Some(g) = parse_group(&text).into_iter().find(|g| g.name == name) {
            return Ok(g.gid);
        }
    }
    add_group(p, name, gid)
}

pub fn del_group(p: &Paths, name: &str) -> Result<(), String> {
    let _lock = lock(p)?;
    let mut group = Table::load(&p.group, 0o644)?;
    let passwd = Table::load(&p.passwd, 0o644)?;
    let i = group
        .index_of(name)
        .ok_or_else(|| format!("group '{name}' does not exist"))?;
    let gid = group.fields(i, 4)[2].clone();
    let is_primary = passwd
        .lines
        .iter()
        .any(|l| l.split(':').nth(3) == Some(gid.as_str()));
    if is_primary {
        return Err(format!("'{name}' is the primary group of a user"));
    }
    group.lines.remove(i);
    group.save(&p.group)
}

/// Set the password hash and the last-change day of `name`.
pub fn set_password_hash(p: &Paths, name: &str, hash: &str) -> Result<(), String> {
    if !hash_field_ok(hash) {
        return Err("unsupported password hash (use SHA-512, SHA-256 or bcrypt)".to_string());
    }
    let _lock = lock(p)?;
    let passwd = Table::load(&p.passwd, 0o644)?;
    if passwd.index_of(name).is_none() {
        return Err(format!("user '{name}' does not exist"));
    }
    let mut shadow = Table::load(&p.shadow, 0o640)?;
    let today = sys::today_days().to_string();
    match shadow.index_of(name) {
        Some(i) => {
            let mut f = shadow.fields(i, 9);
            f[1] = hash.to_string();
            f[2] = today;
            shadow.lines[i] = f.join(":");
        }
        None => shadow
            .lines
            .push(format!("{name}:{hash}:{today}:0:99999:7:::")),
    }
    shadow.save(&p.shadow)
}

/// Lock (`lock == true`) or unlock the password of `name`.
pub fn set_locked(p: &Paths, name: &str, lock_it: bool) -> Result<(), String> {
    let _lock = lock(p)?;
    let mut shadow = Table::load(&p.shadow, 0o640)?;
    let i = shadow
        .index_of(name)
        .ok_or_else(|| format!("user '{name}' has no shadow entry"))?;
    let mut f = shadow.fields(i, 9);
    if lock_it {
        if !f[1].starts_with('!') {
            f[1] = format!("!{}", f[1]);
        }
    } else {
        let rest = f[1].strip_prefix('!').unwrap_or(&f[1]).to_string();
        if rest.is_empty() {
            return Err("unlocking would leave the account with an empty password".to_string());
        }
        f[1] = rest;
    }
    shadow.lines[i] = f.join(":");
    shadow.save(&p.shadow)
}

/// Change one field of the passwd entry (2 = uid is not allowed here): 4 comment, 5 home, 6 shell.
pub fn set_passwd_field(p: &Paths, name: &str, col: usize, value: &str) -> Result<(), String> {
    if !(4..=6).contains(&col) || !text_field_ok(value) {
        return Err("invalid value".to_string());
    }
    if col >= 5 && !value.starts_with('/') {
        return Err("the home directory and the shell must be absolute paths".to_string());
    }
    let _lock = lock(p)?;
    let mut passwd = Table::load(&p.passwd, 0o644)?;
    let i = passwd
        .index_of(name)
        .ok_or_else(|| format!("user '{name}' does not exist"))?;
    let mut f = passwd.fields(i, 7);
    f[col] = value.to_string();
    passwd.lines[i] = f.join(":");
    passwd.save(&p.passwd)
}

/// Replace (`append == false`) or extend the user's supplementary groups.
pub fn set_supplementary(
    p: &Paths,
    user: &str,
    groups: &[String],
    append: bool,
) -> Result<(), String> {
    let _lock = lock(p)?;
    let passwd = Table::load(&p.passwd, 0o644)?;
    if passwd.index_of(user).is_none() {
        return Err(format!("user '{user}' does not exist"));
    }
    let mut group = Table::load(&p.group, 0o644)?;
    for g in groups {
        if group.index_of(g).is_none() {
            return Err(format!("group '{g}' does not exist"));
        }
    }
    for i in 0..group.lines.len() {
        let mut f = group.fields(i, 4);
        let listed = groups.iter().any(|g| *g == f[0]);
        let mut members: Vec<String> = f[3]
            .split(',')
            .filter(|m| !m.is_empty())
            .map(String::from)
            .collect();
        let has = members.iter().any(|m| m == user);
        if listed && !has {
            members.push(user.to_string());
        } else if !listed && has && !append {
            members.retain(|m| m != user);
        } else {
            continue;
        }
        f[3] = members.join(",");
        group.lines[i] = f.join(":");
    }
    group.save(&p.group)
}

/// Remove the user (passwd, shadow, group memberships and the private group when it
/// is left empty). Returns the home directory path as recorded.
pub fn del_user(p: &Paths, name: &str) -> Result<String, String> {
    let _lock = lock(p)?;
    let mut passwd = Table::load(&p.passwd, 0o644)?;
    let i = passwd
        .index_of(name)
        .ok_or_else(|| format!("user '{name}' does not exist"))?;
    let f = passwd.fields(i, 7);
    if f[2] == "0" {
        return Err("refusing to delete uid 0".to_string());
    }
    let (gid, home) = (f[3].clone(), f[5].clone());
    passwd.lines.remove(i);

    let mut shadow = Table::load(&p.shadow, 0o640)?;
    if let Some(j) = shadow.index_of(name) {
        shadow.lines.remove(j);
    }

    let mut group = Table::load(&p.group, 0o644)?;
    let other_primary = passwd
        .lines
        .iter()
        .any(|l| l.split(':').nth(3) == Some(gid.as_str()));
    let mut keep = Vec::new();
    for idx in 0..group.lines.len() {
        let mut gf = group.fields(idx, 4);
        let mut members: Vec<String> = gf[3]
            .split(',')
            .filter(|m| !m.is_empty())
            .map(String::from)
            .collect();
        members.retain(|m| m != name);
        gf[3] = members.join(",");
        let private_and_empty =
            gf[0] == name && gf[2] == gid && members.is_empty() && !other_primary;
        if !private_and_empty {
            keep.push(gf.join(":"));
        }
    }
    group.lines = keep;

    group.save(&p.group)?;
    passwd.save(&p.passwd)?;
    shadow.save(&p.shadow)?;
    Ok(home)
}

/// Delete a home directory, with sanity checks (`userdel -r`).
pub fn remove_home(p: &Paths, home: &str) -> Result<(), String> {
    let components = Path::new(home).components().count();
    if !home.starts_with('/') || components < 3 && home != "/root" {
        return Err(format!("refusing to remove '{home}'"));
    }
    let dir = p.in_root(home);
    let md = match fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(&dir, e)),
    };
    if md.file_type().is_symlink() || !md.is_dir() {
        return Err(format!(
            "{} is not a plain directory; not removing it",
            dir.display()
        ));
    }
    fs::remove_dir_all(&dir).map_err(|e| io_err(&dir, e))
}

pub fn user_exists(p: &Paths, name: &str) -> bool {
    let text = fs::read_to_string(&p.passwd).unwrap_or_default();
    valid_name(name) && parse_passwd(&text).iter().any(|u| u.name == name)
}

pub fn has_shadow_entry(p: &Paths, name: &str) -> bool {
    let text = fs::read_to_string(&p.shadow).unwrap_or_default();
    parse_shadow(&text).iter().any(|s| s.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static N: AtomicU32 = AtomicU32::new(0);

    /// A scratch root with etc/{passwd,group,shadow}.
    fn scratch() -> Paths {
        let dir = std::env::temp_dir().join(format!(
            "kyauth-acc-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/skel/.config")).unwrap();
        fs::write(dir.join("etc/skel/.profile"), "# profile\n").unwrap();
        fs::write(dir.join("etc/skel/.config/x"), "x\n").unwrap();
        fs::write(dir.join("etc/passwd"), "root:x:0:0:root:/root:/bin/brush\n").unwrap();
        fs::write(dir.join("etc/group"), "root:x:0:\nsudo:x:27:\n").unwrap();
        fs::write(dir.join("etc/shadow"), "root:!:19000:0:99999:7:::\n").unwrap();
        Paths::new(&dir)
    }

    fn read(p: &Path) -> String {
        fs::read_to_string(p).unwrap()
    }

    #[test]
    fn names() {
        assert!(valid_account_name("alice"));
        assert!(valid_account_name("_svc-1"));
        assert!(!valid_account_name("Alice"));
        assert!(!valid_account_name("1abc"));
        assert!(!valid_account_name("a:b"));
        assert!(!valid_account_name(""));
        assert!(!valid_account_name(&"a".repeat(33)));
    }

    #[test]
    fn hash_roundtrip_and_policy() {
        let h = hash_password(b"correct horse battery").unwrap();
        assert!(h.starts_with("$6$rounds=100000$"));
        assert!(auth::verify_hash(b"correct horse battery", &h));
        assert!(!auth::verify_hash(b"wrong", &h));
        assert_ne!(h, hash_password(b"correct horse battery").unwrap()); // random salt
        assert!(check_new_password("alice", b"short").is_err());
        assert!(check_new_password("alice", b"alicealice").is_ok());
        assert!(check_new_password("longername", b"longername").is_err());
    }

    #[test]
    fn add_user_creates_private_group_and_entries() {
        let p = scratch();
        let nu = NewUser {
            name: "alice".into(),
            groups: vec!["sudo".into()],
            comment: "Alice".into(),
            ..Default::default()
        };
        let c = add_user(&p, &nu).unwrap();
        assert_eq!((c.uid, c.gid), (1000, 1000));
        assert_eq!(c.home, "/home/alice");
        assert!(read(&p.passwd).contains("alice:x:1000:1000:Alice:/home/alice:/bin/brush\n"));
        assert!(read(&p.group).contains("alice:x:1000:\n"));
        assert!(read(&p.group).contains("sudo:x:27:alice\n"));
        let sh = read(&p.shadow);
        assert!(sh.contains("alice:!:"));
        assert!(sh.ends_with(":0:99999:7:::\n"));
        // a second user gets the next ids
        let c2 = add_user(
            &p,
            &NewUser {
                name: "bob".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!((c2.uid, c2.gid), (1001, 1001));
        // duplicates and unknown groups are refused, and nothing is half-written
        assert!(add_user(&p, &nu).is_err());
        let before = read(&p.passwd);
        let bad = NewUser {
            name: "carol".into(),
            groups: vec!["nope".into()],
            ..Default::default()
        };
        assert!(add_user(&p, &bad).is_err());
        assert_eq!(read(&p.passwd), before);
        let _ = fs::remove_dir_all(&p.root);
    }

    #[test]
    fn password_lock_and_groups() {
        let p = scratch();
        add_user(
            &p,
            &NewUser {
                name: "alice".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let h = hash_password(b"a good passphrase").unwrap();
        set_password_hash(&p, "alice", &h).unwrap();
        assert!(read(&p.shadow).contains(&format!("alice:{h}:")));
        set_locked(&p, "alice", true).unwrap();
        assert!(read(&p.shadow).contains(&format!("alice:!{h}:")));
        set_locked(&p, "alice", false).unwrap();
        assert!(read(&p.shadow).contains(&format!("alice:{h}:")));
        assert!(set_password_hash(&p, "alice", "plaintext").is_err());
        assert!(set_password_hash(&p, "ghost", &h).is_err());

        set_supplementary(&p, "alice", &["sudo".to_string()], true).unwrap();
        assert!(read(&p.group).contains("sudo:x:27:alice\n"));
        set_supplementary(&p, "alice", &["root".to_string()], false).unwrap();
        assert!(read(&p.group).contains("sudo:x:27:\n"));
        assert!(read(&p.group).contains("root:x:0:alice\n"));
        let _ = fs::remove_dir_all(&p.root);
    }

    #[test]
    fn unlock_never_creates_an_empty_password() {
        let p = scratch();
        add_user(
            &p,
            &NewUser {
                name: "alice".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(set_locked(&p, "alice", false).is_err()); // "!" -> ""
    }

    #[test]
    fn delete_user_and_private_group() {
        let p = scratch();
        add_user(
            &p,
            &NewUser {
                name: "alice".into(),
                groups: vec!["sudo".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let home = del_user(&p, "alice").unwrap();
        assert_eq!(home, "/home/alice");
        assert!(!read(&p.passwd).contains("alice"));
        assert!(!read(&p.shadow).contains("alice"));
        assert!(!read(&p.group).contains("alice"));
        assert!(read(&p.group).contains("sudo:x:27:\n"));
        assert!(del_user(&p, "root").is_err());
        assert!(del_user(&p, "ghost").is_err());
        let _ = fs::remove_dir_all(&p.root);
    }

    #[test]
    fn groups_add_and_delete() {
        let p = scratch();
        let g = add_group(&p, "devs", None).unwrap();
        assert_eq!(g, 1000);
        assert!(add_group(&p, "devs", None).is_err());
        assert_eq!(ensure_group(&p, "devs", None).unwrap(), 1000);
        assert_eq!(ensure_group(&p, "sudo", Some(27)).unwrap(), 27);
        add_user(
            &p,
            &NewUser {
                name: "alice".into(),
                group: Some("devs".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(del_group(&p, "devs").is_err()); // primary group of alice
        assert!(del_group(&p, "sudo").is_ok());
        let _ = fs::remove_dir_all(&p.root);
    }

    #[test]
    fn home_is_created_from_skel_and_removal_is_guarded() {
        let p = scratch();
        let (uid, gid) = {
            let md = fs::metadata(&p.passwd).unwrap();
            (md.uid(), md.gid())
        };
        create_home(&p, "/home/alice", uid, gid).unwrap();
        let home = p.in_root("/home/alice");
        assert_eq!(fs::metadata(&home).unwrap().mode() & 0o777, 0o700);
        assert!(home.join(".profile").is_file());
        assert!(home.join(".config/x").is_file());
        assert!(create_home(&p, "/home/alice", uid, gid).is_err());
        assert!(remove_home(&p, "/").is_err());
        assert!(remove_home(&p, "/home").is_err());
        assert!(remove_home(&p, "relative").is_err());
        remove_home(&p, "/home/alice").unwrap();
        assert!(!home.exists());
        remove_home(&p, "/home/alice").unwrap(); // already gone: fine
        let _ = fs::remove_dir_all(&p.root);
    }
}
