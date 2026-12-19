//! passwd: change a password. Installed setuid root.
//!
//! * `passwd`            change your own password (asks for the current one first)
//! * `passwd USER`       root only: change somebody else's, no questions asked
//! * `passwd -l|-u USER` root only: lock / unlock an account

use kyauth::accounts::{self, Paths};
use kyauth::db::Db;
use kyauth::log::{self, Level};
use kyauth::{accargs, auth, say, sys, term};

const MAX_TRIES: u32 = 3;
const PROMPT_TIMEOUT_SECS: u32 = 60;
const IDENT: &str = "passwd";

fn main() {
    sys::harden_process();
    std::process::exit(run());
}

fn run() -> i32 {
    let mut args: Vec<String> = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                say("passwd: arguments must be valid UTF-8");
                return 1;
            }
        }
    }
    let parsed = match accargs::parse(
        &args,
        "",
        "luhV",
        &[
            ("lock", 'l'),
            ("unlock", 'u'),
            ("help", 'h'),
            ("version", 'V'),
        ],
    ) {
        Ok(p) => p,
        Err(e) => {
            say(&format!("passwd: {e}"));
            return 1;
        }
    };
    if parsed.has('h') {
        say("usage: passwd [user]");
        say("       passwd -l|-u user      (root only: lock or unlock the account)");
        return 0;
    }
    if parsed.has('V') {
        say(&format!("passwd (KyaniteAuth) {}", kyauth::VERSION));
        return 0;
    }
    if parsed.args.len() > 1 || (parsed.has('l') && parsed.has('u')) {
        say("passwd: too many arguments");
        return 1;
    }

    let ruid = sys::getuid();
    if sys::geteuid() != 0 {
        say("passwd: must be installed setuid root");
        return 1;
    }

    let db = Db::system();
    let invoking = match db.user_by_uid(ruid) {
        Ok(Some(u)) => u,
        Ok(None) => {
            say("passwd: you do not exist in the passwd database");
            return 1;
        }
        Err(e) => {
            say(&format!("passwd: cannot read the user database: {e}"));
            return 1;
        }
    };
    let target_name = parsed
        .args
        .first()
        .cloned()
        .unwrap_or_else(|| invoking.name.clone());
    if target_name != invoking.name && ruid != 0 {
        say(&format!(
            "passwd: you may not change the password of {}",
            log::sanitize(&target_name)
        ));
        return 1;
    }
    let target = match db.user_by_name(&target_name) {
        Ok(Some(u)) => u,
        Ok(None) => {
            say(&format!(
                "passwd: user {} does not exist",
                log::sanitize(&target_name)
            ));
            return 1;
        }
        Err(e) => {
            say(&format!("passwd: cannot read the user database: {e}"));
            return 1;
        }
    };
    let paths = Paths::system();

    if parsed.has('l') || parsed.has('u') {
        if ruid != 0 {
            say("passwd: only root may lock or unlock accounts");
            return 1;
        }
        return match accounts::set_locked(&paths, &target.name, parsed.has('l')) {
            Ok(()) => {
                log::event(
                    IDENT,
                    Level::Info,
                    &format!(
                        "{} account {}",
                        if parsed.has('l') {
                            "locked"
                        } else {
                            "unlocked"
                        },
                        target.name
                    ),
                );
                0
            }
            Err(e) => {
                say(&format!("passwd: {e}"));
                1
            }
        };
    }

    // Everybody but root proves they know the current password. Expired passwords may
    // be changed (that is how they get fixed), locked accounts may not.
    if ruid != 0 {
        let mut ok = false;
        for attempt in 1..=MAX_TRIES {
            let pw = match term::read_password("Current password: ", PROMPT_TIMEOUT_SECS) {
                Ok(p) => p,
                Err(e) => {
                    say(&format!("passwd: {}", term::describe(&e)));
                    return 1;
                }
            };
            match auth::authenticate(&db, &target.name, pw.as_bytes()) {
                Ok(()) => {
                    ok = true;
                    break;
                }
                Err(e) => {
                    log::event(
                        IDENT,
                        Level::Warning,
                        &format!("{} : FAILED current-password check ({})", target.name, e),
                    );
                    auth::failure_delay();
                    if attempt < MAX_TRIES {
                        say("Sorry, try again.");
                    }
                }
            }
        }
        if !ok {
            say("passwd: Authentication failure");
            return 1;
        }
    }

    for _ in 0..MAX_TRIES {
        let new = match term::read_password("New password: ", PROMPT_TIMEOUT_SECS) {
            Ok(p) => p,
            Err(e) => {
                say(&format!("passwd: {}", term::describe(&e)));
                return 1;
            }
        };
        if ruid != 0 {
            if let Err(m) = accounts::check_new_password(&target.name, new.as_bytes()) {
                say(&format!("passwd: {m}"));
                continue;
            }
        } else if new.is_empty() {
            say("passwd: an empty password is not allowed");
            continue;
        }
        let again = match term::read_password("Retype new password: ", PROMPT_TIMEOUT_SECS) {
            Ok(p) => p,
            Err(e) => {
                say(&format!("passwd: {}", term::describe(&e)));
                return 1;
            }
        };
        if new.as_bytes() != again.as_bytes() {
            say("Sorry, passwords do not match.");
            continue;
        }
        let hash = match accounts::hash_password(new.as_bytes()) {
            Ok(h) => h,
            Err(e) => {
                say(&format!("passwd: {e}"));
                return 1;
            }
        };
        return match accounts::set_password_hash(&paths, &target.name, &hash) {
            Ok(()) => {
                log::event(
                    IDENT,
                    Level::Info,
                    &format!("password changed for {} by uid {}", target.name, ruid),
                );
                say("passwd: password updated successfully");
                0
            }
            Err(e) => {
                say(&format!("passwd: {e}"));
                1
            }
        };
    }
    say("passwd: password unchanged");
    1
}
