//! login: authenticate a user on the console and start their shell.
//!
//! Not setuid: it must be started by root (normally by init or a getty). `login -f USER`
//! skips the password and is therefore only honoured for root.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

use kyauth::db::{Db, User};
use kyauth::log::{self, Level};
use kyauth::{auth, creds, env, say, sys, term, DEFAULT_SHELL};

const MAX_TRIES: u32 = 3;
const PROMPT_TIMEOUT_SECS: u32 = 60;
const IDENT: &str = "login";

struct Options {
    forced: bool,
    user: Option<String>,
}

fn main() {
    let caller_env: env::EnvVars = std::env::vars_os().collect();
    sys::harden_process();
    std::process::exit(run(&caller_env));
}

fn parse_args() -> Result<Options, String> {
    let mut o = Options {
        forced: false,
        user: None,
    };
    let mut it = std::env::args_os().skip(1);
    let mut only_positional = false;
    while let Some(a) = it.next() {
        let a = a
            .into_string()
            .map_err(|_| "arguments must be valid UTF-8".to_string())?;
        if only_positional || !a.starts_with('-') {
            if o.user.is_some() {
                return Err("too many arguments".to_string());
            }
            o.user = Some(a);
        } else if a == "--" {
            only_positional = true;
        } else if a == "-f" {
            o.forced = true;
        } else if a == "-p" {
            // Accepted for compatibility: the environment is always rebuilt.
        } else if a == "-h" {
            // `-h host` (remote host name); accepted and ignored.
            let _ = it.next();
        } else {
            return Err(format!("invalid option {a}"));
        }
    }
    if o.forced && o.user.is_none() {
        return Err("-f requires a user name".to_string());
    }
    Ok(o)
}

/// Why an attempt failed, for the log only. The user always sees "Login incorrect".
fn authenticate_user(db: &Db, name: &str, forced: bool) -> Result<User, String> {
    let user = match db.user_by_name(name) {
        Ok(u) => u,
        Err(e) => return Err(format!("cannot read the user database: {e}")),
    };

    if forced {
        let user = user.ok_or_else(|| "no such user".to_string())?;
        return Ok(user);
    }

    let pw = match term::read_password("Password: ", PROMPT_TIMEOUT_SECS) {
        Ok(p) => p,
        Err(e)
            if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::UnexpectedEof =>
        {
            return Err("no password given".to_string());
        }
        Err(e) => return Err(format!("cannot read the password: {e}")),
    };
    // Always verify (even for unknown users) so timing does not reveal which exist.
    let verdict = auth::authenticate(db, name, pw.as_bytes());
    let user = user.ok_or_else(|| "no such user".to_string())?;
    verdict.map_err(|e| e.to_string())?;
    auth::account_check(db, name).map_err(|e| e.to_string())?;
    Ok(user)
}

/// Hand the terminal over to `user` (best effort: not every environment allows it).
fn claim_tty(uid: u32, gid: u32) {
    // SAFETY: isatty/fchown/fchmod on descriptor 0 have no memory effects.
    unsafe {
        if libc::isatty(0) == 1 {
            libc::fchown(0, uid, gid);
            libc::fchmod(0, 0o620);
        }
    }
}

/// Take the terminal back from whoever used it last.
fn reset_tty() {
    claim_tty(0, 0);
    // SAFETY: as above.
    unsafe {
        if libc::isatty(0) == 1 {
            libc::fchmod(0, 0o600);
        }
    }
}

fn run(caller_env: &env::EnvVars) -> i32 {
    if sys::getuid() != 0 || sys::geteuid() != 0 {
        say("login: must be run by root");
        return 1;
    }
    let opts = match parse_args() {
        Ok(o) => o,
        Err(e) => {
            say(&format!("login: {e}"));
            say("Usage: login [-p] [-h host] [-f] [user]");
            return 1;
        }
    };

    let db = Db::system();
    let host = sys::hostname();
    let tty = sys::ttyname_fd(0).unwrap_or_else(|| "?".to_string());
    reset_tty();

    let mut preset = opts.user.clone();
    let mut failures = 0;
    let user: User = loop {
        if failures >= MAX_TRIES {
            say("login: too many failed attempts");
            return 1;
        }
        let name = match preset.take() {
            Some(n) => n,
            None => match term::read_line(&format!("{host} login: "), PROMPT_TIMEOUT_SECS, 256) {
                Ok(n) => n,
                Err(_) => return 1,
            },
        };
        if name.is_empty() {
            continue;
        }
        match authenticate_user(&db, &name, opts.forced) {
            Ok(u) => break u,
            Err(reason) => {
                log::event(
                    IDENT,
                    Level::Warning,
                    &format!("FAILED login for {} on {} ({})", name, tty, reason),
                );
                if opts.forced {
                    say("login: forced login refused");
                    return 1;
                }
                auth::failure_delay();
                say("Login incorrect");
                failures += 1;
            }
        }
    };

    // /etc/nologin keeps everybody but root out (maintenance mode).
    if user.uid != 0 {
        if let Ok(text) = std::fs::read_to_string("/etc/nologin") {
            say(text.trim_end());
            log::event(
                IDENT,
                Level::Info,
                &format!("DENIED login for {} on {}: /etc/nologin", user.name, tty),
            );
            return 1;
        }
    }

    let shell = if user.shell.is_empty() {
        DEFAULT_SHELL.to_string()
    } else {
        user.shell.clone()
    };
    if !shell.starts_with('/') {
        say("login: invalid shell in the account");
        return 1;
    }
    let groups = match db.groups_for(&user) {
        Ok(g) => g,
        Err(e) => {
            say(&format!("login: cannot read the group database: {e}"));
            return 1;
        }
    };

    log::event(
        IDENT,
        Level::Info,
        &format!("LOGIN {} on {}", user.name, tty),
    );

    let tty_gid = match db.group_by_name("tty") {
        Ok(Some(g)) => g.gid,
        _ => user.gid,
    };
    claim_tty(user.uid, tty_gid);

    let vars = env::login_env(caller_env, &user, &shell);
    let base = shell.rsplit('/').next().unwrap_or("sh").to_string();
    let mut cmd = Command::new(&shell);
    cmd.arg0(format!("-{base}"));
    // Brush and Bash only act as login shells when asked explicitly (as Kyanite's init does).
    if base == "brush" || base == "bash" {
        cmd.arg("-i").arg("-l");
    }
    cmd.env_clear();
    for (k, v) in &vars {
        cmd.env(k, v);
    }

    creds::set_umask(0o022);
    if let Err(e) = creds::drop_privileges(user.uid, user.gid, &groups) {
        say(&format!("login: cannot change identity: {e}"));
        return 1;
    }
    if std::env::set_current_dir(&user.home).is_err() {
        say(&format!(
            "login: no directory {}, logging in with HOME=/",
            log::sanitize(&user.home)
        ));
        let _ = std::env::set_current_dir("/");
        cmd.env("HOME", "/");
    }
    let err = cmd.exec();
    say(&format!("login: cannot execute {shell}: {err}"));
    1
}
