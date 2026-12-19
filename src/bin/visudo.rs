//! visudo: edit /etc/sudoers safely. Not setuid: run it as root.
//!
//! The file is edited as a copy (`FILE.tmp`, created exclusively) and is only installed if
//! the whole configuration still parses with this crate's own parser. An invalid file is
//! never saved, not even on request.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use kyauth::{say, sudoers, sys, term};

struct TmpGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TmpGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn main() {
    sys::harden_process();
    std::process::exit(run());
}

struct Options {
    check_only: bool,
    file: PathBuf,
}

fn parse_args() -> Result<Option<Options>, String> {
    let mut o = Options {
        check_only: false,
        file: PathBuf::from(sudoers::SUDOERS_PATH),
    };
    let mut it = std::env::args_os().skip(1);
    while let Some(a) = it.next() {
        let a = a
            .into_string()
            .map_err(|_| "arguments must be valid UTF-8".to_string())?;
        match a.as_str() {
            "-c" | "--check" => o.check_only = true,
            "-f" | "--file" => match it.next() {
                Some(p) => o.file = PathBuf::from(p),
                None => return Err("option requires an argument -- 'f'".to_string()),
            },
            "-h" | "--help" => {
                say("usage: visudo [-c] [-f file]");
                say("  -c  check the configuration and exit");
                say("  -f  edit or check this sudoers file instead of /etc/sudoers");
                return Ok(None);
            }
            "-V" | "--version" => {
                say(&format!("visudo (KyaniteAuth) {}", kyauth::VERSION));
                return Ok(None);
            }
            other => return Err(format!("invalid option {other}")),
        }
    }
    Ok(Some(o))
}

fn editor_command() -> (String, Vec<String>) {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(v) = std::env::var(var) {
            let mut parts = v.split_whitespace().map(|s| s.to_string());
            if let Some(prog) = parts.next() {
                return (prog, parts.collect());
            }
        }
    }
    for p in ["/usr/bin/kvi", "/bin/kvi", "/usr/bin/vi", "/bin/vi"] {
        if Path::new(p).exists() {
            return (p.to_string(), Vec::new());
        }
    }
    ("vi".to_string(), Vec::new())
}

fn run() -> i32 {
    let opts = match parse_args() {
        Ok(Some(o)) => o,
        Ok(None) => return 0,
        Err(e) => {
            say(&format!("visudo: {e}"));
            return 1;
        }
    };
    if sys::getuid() != 0 || sys::geteuid() != 0 {
        say("visudo: must be run by root");
        return 1;
    }

    if opts.check_only {
        return match sudoers::load_from(&opts.file, true) {
            Ok(_) => {
                say(&format!("{}: parsed OK", opts.file.display()));
                0
            }
            Err(e) => {
                say(&format!("visudo: {e}"));
                1
            }
        };
    }

    let tmp = PathBuf::from(format!("{}.tmp", opts.file.display()));
    let original = match fs::read(&opts.file) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            say(&format!("visudo: {}: {e}", opts.file.display()));
            return 1;
        }
    };

    let mut f = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            say(&format!(
                "visudo: {} already exists (is another visudo running?)",
                tmp.display()
            ));
            return 1;
        }
        Err(e) => {
            say(&format!("visudo: cannot create {}: {e}", tmp.display()));
            return 1;
        }
    };
    let mut guard = TmpGuard {
        path: tmp.clone(),
        armed: true,
    };
    if f.write_all(&original).and_then(|_| f.sync_all()).is_err() {
        say("visudo: cannot write the temporary file");
        return 1;
    }
    drop(f);

    let (prog, prog_args) = editor_command();
    loop {
        let status = Command::new(&prog).args(&prog_args).arg(&tmp).status();
        match status {
            Ok(s) if s.success() => {}
            Ok(_) => {
                say("visudo: the editor failed; nothing was saved");
                return 1;
            }
            Err(e) => {
                say(&format!("visudo: cannot run the editor '{prog}': {e}"));
                return 1;
            }
        }
        match sudoers::load_from(&tmp, true) {
            Ok(_) => break,
            Err(e) => {
                say(&format!("visudo: {e}"));
                match term::read_line("What now? [e] edit again, [x] exit without saving: ", 0, 16)
                {
                    Ok(ans) if ans.eq_ignore_ascii_case("e") => continue,
                    _ => {
                        say("visudo: nothing was saved");
                        return 1;
                    }
                }
            }
        }
    }

    let edited = match fs::read(&tmp) {
        Ok(d) => d,
        Err(e) => {
            say(&format!("visudo: cannot read back the edited file: {e}"));
            return 1;
        }
    };
    if edited == original {
        say("visudo: no changes made");
        return 0;
    }

    if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o440)) {
        say(&format!("visudo: cannot set the file mode: {e}"));
        return 1;
    }
    if let Err(e) = std::os::unix::fs::chown(&tmp, Some(0), Some(0)) {
        say(&format!("visudo: cannot set the file owner: {e}"));
        return 1;
    }
    if let Err(e) = fs::rename(&tmp, &opts.file) {
        say(&format!(
            "visudo: cannot install {}: {e}",
            opts.file.display()
        ));
        return 1;
    }
    guard.armed = false;
    say(&format!("visudo: {} updated", opts.file.display()));
    0
}
