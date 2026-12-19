//! kyanite-firstrun: create the first regular user. Started by init when the system has
//! no regular user yet. Not setuid: it runs as root.
//!
//! `--autologin` (used under PRoot, where the device owner is the only person around)
//! also records the user in /etc/kyanite/autologin so that the next sessions start
//! without a login prompt; `sudo` still asks for the password.

use std::fs;

use kyauth::accounts::{self, NewUser, Paths};
use kyauth::{say, sys, term, DEFAULT_SHELL};

const AUTOLOGIN_FILE: &str = "/etc/kyanite/autologin";
const NO_FIRSTRUN_FILE: &str = "/etc/kyanite/no-firstrun";

fn main() {
    sys::harden_process();
    std::process::exit(run());
}

fn write_state(path: &str, content: &str) -> Result<(), String> {
    fs::create_dir_all("/etc/kyanite").map_err(|e| format!("/etc/kyanite: {e}"))?;
    fs::write(path, content).map_err(|e| format!("{path}: {e}"))
}

fn run() -> i32 {
    if sys::getuid() != 0 || sys::geteuid() != 0 {
        say("kyanite-firstrun: must be run by root");
        return 1;
    }
    let autologin = std::env::args().skip(1).any(|a| a == "--autologin");
    let paths = Paths::system();

    say("");
    say("Welcome to Kyanite. Let's create your user account.");
    say("(Administration is done with 'sudo'; the root account stays locked.)");
    say("");

    let name = loop {
        let n = match term::read_line("User name: ", 0, 64) {
            Ok(n) => n,
            Err(_) => return 1,
        };
        if n.is_empty() && autologin {
            // Root-only use, the way Kyanite worked before users existed.
            return match write_state(AUTOLOGIN_FILE, "root\n")
                .and_then(|_| write_state(NO_FIRSTRUN_FILE, ""))
            {
                Ok(()) => {
                    say("Continuing as root.");
                    0
                }
                Err(e) => {
                    say(&format!("kyanite-firstrun: {e}"));
                    1
                }
            };
        }
        if !accounts::valid_account_name(&n) {
            say("Use lowercase letters, digits, '_' and '-'; it must start with a letter.");
            continue;
        }
        if accounts::user_exists(&paths, &n) {
            say("That user already exists.");
            continue;
        }
        break n;
    };

    let hash = loop {
        let pw = match term::read_password("Password: ", 0) {
            Ok(p) => p,
            Err(_) => return 1,
        };
        if let Err(m) = accounts::check_new_password(&name, pw.as_bytes()) {
            say(&format!("{m}."));
            continue;
        }
        let again = match term::read_password("Retype password: ", 0) {
            Ok(p) => p,
            Err(_) => return 1,
        };
        if pw.as_bytes() != again.as_bytes() {
            say("The passwords do not match.");
            continue;
        }
        match accounts::hash_password(pw.as_bytes()) {
            Ok(h) => break h,
            Err(e) => {
                say(&format!("kyanite-firstrun: {e}"));
                return 1;
            }
        }
    };

    let result = accounts::ensure_group(&paths, "sudo", Some(27)).and_then(|_| {
        let nu = NewUser {
            name: name.clone(),
            groups: vec!["sudo".to_string()],
            shell: Some(DEFAULT_SHELL.to_string()),
            hash: Some(hash),
            ..Default::default()
        };
        let c = accounts::add_user(&paths, &nu)?;
        accounts::create_home(&paths, &c.home, c.uid, c.gid)
    });
    if let Err(e) = result {
        say(&format!("kyanite-firstrun: {e}"));
        return 1;
    }
    if autologin {
        if let Err(e) = write_state(AUTOLOGIN_FILE, &format!("{name}\n")) {
            say(&format!("kyanite-firstrun: {e}"));
            return 1;
        }
    }
    say("");
    say(&format!(
        "User '{name}' created. Use 'sudo' for administration."
    ));
    0
}
