//! kyanite-account: adduser, useradd, usermod, userdel, groupadd, groupdel and chpasswd in one
//! binary (symlinks named after the tools, or `kyanite-account TOOL ...`). Not setuid:
//! root only, and every tool takes `-R DIR` to work on a system mounted elsewhere.

use std::io::Read;
use std::path::Path;

use kyauth::accounts::{self, NewUser, Paths};
use kyauth::{accargs, say, sys};

fn main() {
    sys::harden_process();
    std::process::exit(run());
}

fn run() -> i32 {
    let mut args: Vec<String> = Vec::new();
    for a in std::env::args_os() {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                say("kyanite-account: arguments must be valid UTF-8");
                return 1;
            }
        }
    }
    let prog = args
        .first()
        .map(|a| a.rsplit('/').next().unwrap_or(a).to_string())
        .unwrap_or_default();
    let (tool, rest): (String, Vec<String>) = if prog == "kyanite-account" {
        match args.get(1) {
            Some(t) => (t.clone(), args.iter().skip(2).cloned().collect()),
            None => {
                usage();
                return 1;
            }
        }
    } else {
        (prog, args.iter().skip(1).cloned().collect())
    };

    if sys::getuid() != 0 || sys::geteuid() != 0 {
        say(&format!("{tool}: must be run by root"));
        return 1;
    }
    let result = match tool.as_str() {
        "adduser" => adduser(&rest),
        "useradd" => useradd(&rest),
        "usermod" => usermod(&rest),
        "userdel" => userdel(&rest),
        "groupadd" => groupadd(&rest),
        "groupdel" => groupdel(&rest),
        "chpasswd" => chpasswd(&rest),
        _ => {
            usage();
            return 1;
        }
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            say(&format!("{tool}: {e}"));
            1
        }
    }
}

fn usage() {
    say("usage: kyanite-account adduser|useradd|usermod|userdel|groupadd|groupdel|chpasswd [options]");
    say("       (or call the tools by their own names, e.g. through the symlinks in /usr/sbin)");
}

fn paths_for(p: &accargs::Parsed) -> Paths {
    Paths::new(Path::new(p.value('R').unwrap_or("/")))
}

fn one_name(p: &accargs::Parsed) -> Result<String, String> {
    match p.args.as_slice() {
        [n] => Ok(n.clone()),
        [] => Err("a name is required".to_string()),
        _ => Err("too many arguments".to_string()),
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split(',')
        .filter(|g| !g.is_empty())
        .map(String::from)
        .collect()
}

fn parse_u32(what: &str, s: &str) -> Result<u32, String> {
    s.parse::<u32>()
        .map_err(|_| format!("invalid {what} '{s}'"))
}

/// The subset of Debian's adduser that people and install guides actually type:
/// `adduser NAME`, `adduser NAME GROUP` and `adduser --system [--group] NAME`.
/// Anything else is rejected instead of being silently ignored.
fn adduser(args: &[String]) -> Result<(), String> {
    let p = accargs::parse(
        args,
        "dsucg",
        "DLSGMq",
        &[
            ("home", 'd'),
            ("shell", 's'),
            ("uid", 'u'),
            ("gecos", 'c'),
            ("comment", 'c'),
            ("ingroup", 'g'),
            ("disabled-password", 'D'),
            ("disabled-login", 'L'),
            ("system", 'S'),
            ("group", 'G'),
            ("no-create-home", 'M'),
            ("quiet", 'q'),
        ],
    )?;
    let paths = Paths::new(Path::new("/"));
    let system = p.has('S');
    let name = match p.args.as_slice() {
        [n] => n.clone(),
        [user, group] if p.opts.iter().all(|(k, _)| *k == 'q') => {
            if !accounts::user_exists(&paths, user) {
                return Err(format!("user '{user}' does not exist"));
            }
            return accounts::set_supplementary(&paths, user, std::slice::from_ref(group), true);
        }
        [] => return Err("a name is required".to_string()),
        _ => return Err("too many arguments".to_string()),
    };
    if p.has('G') && !system {
        return accounts::add_group(&paths, &name, None).map(|_| ());
    }
    // install scripts run "adduser --system" again on every upgrade
    if system && accounts::user_exists(&paths, &name) {
        return Ok(());
    }

    let mut uid = match p.value('u') {
        Some(u) => Some(parse_u32("uid", u)?),
        None => None,
    };
    let mut group = p.value('g').map(String::from);
    if system {
        let id = match uid {
            Some(u) => u,
            None => accounts::free_system_id(&paths)?,
        };
        uid = Some(id);
        if group.is_none() {
            group = Some(if p.has('G') {
                accounts::ensure_group(&paths, &name, Some(id))?.to_string()
            } else {
                "65534".to_string() // nogroup
            });
        }
    }
    let nu = NewUser {
        name: name.clone(),
        uid,
        group,
        groups: Vec::new(),
        comment: p.value('c').unwrap_or("").to_string(),
        home: p
            .value('d')
            .map(String::from)
            .or_else(|| system.then(|| "/nonexistent".to_string())),
        shell: p
            .value('s')
            .map(String::from)
            .or_else(|| (system || p.has('L')).then(|| "/bin/false".to_string())),
        hash: None,
        no_user_group: false,
    };
    let created = accounts::add_user(&paths, &nu)?;
    // a system user gets a home only when one was asked for
    if !p.has('M') && (!system || p.value('d').is_some()) {
        accounts::create_home(&paths, &created.home, created.uid, created.gid)?;
    }
    if system || p.has('D') || p.has('L') {
        return Ok(());
    }
    let status = std::process::Command::new("/usr/bin/passwd")
        .arg(&name)
        .status()
        .map_err(|e| format!("user created, but passwd could not run: {e}"))?;
    if !status.success() {
        return Err(format!(
            "user created without a password; run 'passwd {name}'"
        ));
    }
    Ok(())
}

fn useradd(args: &[String]) -> Result<(), String> {
    let p = accargs::parse(
        args,
        "cdgGkspuR",
        "mMUN",
        &[
            ("comment", 'c'),
            ("home-dir", 'd'),
            ("gid", 'g'),
            ("groups", 'G'),
            ("skel", 'k'),
            ("shell", 's'),
            ("password", 'p'),
            ("uid", 'u'),
            ("root", 'R'),
            ("create-home", 'm'),
            ("no-create-home", 'M'),
            ("user-group", 'U'),
            ("no-user-group", 'N'),
        ],
    )?;
    let name = one_name(&p)?;
    let mut paths = paths_for(&p);
    if let Some(k) = p.value('k') {
        paths.skel = paths.in_root(k);
    }
    let nu = NewUser {
        name,
        uid: match p.value('u') {
            Some(u) => Some(parse_u32("uid", u)?),
            None => None,
        },
        group: p.value('g').map(String::from),
        groups: p.value('G').map(split_list).unwrap_or_default(),
        comment: p.value('c').unwrap_or("").to_string(),
        home: p.value('d').map(String::from),
        shell: p.value('s').map(String::from),
        hash: p.value('p').map(String::from),
        no_user_group: p.has('N'),
    };
    let created = accounts::add_user(&paths, &nu)?;
    if p.has('m') && !p.has('M') {
        accounts::create_home(&paths, &created.home, created.uid, created.gid)?;
    }
    Ok(())
}

fn usermod(args: &[String]) -> Result<(), String> {
    let p = accargs::parse(
        args,
        "cdsGR",
        "aLU",
        &[
            ("comment", 'c'),
            ("home", 'd'),
            ("shell", 's'),
            ("groups", 'G'),
            ("root", 'R'),
            ("append", 'a'),
            ("lock", 'L'),
            ("unlock", 'U'),
        ],
    )?;
    let name = one_name(&p)?;
    let paths = paths_for(&p);
    if p.has('a') && !p.has('G') {
        return Err("-a can only be used together with -G".to_string());
    }
    if p.has('L') && p.has('U') {
        return Err("-L and -U cannot be used together".to_string());
    }
    if !accounts::user_exists(&paths, &name) {
        return Err(format!("user '{name}' does not exist"));
    }
    if let Some(g) = p.value('G') {
        accounts::set_supplementary(&paths, &name, &split_list(g), p.has('a'))?;
    }
    if let Some(c) = p.value('c') {
        accounts::set_passwd_field(&paths, &name, 4, c)?;
    }
    if let Some(d) = p.value('d') {
        accounts::set_passwd_field(&paths, &name, 5, d)?;
    }
    if let Some(s) = p.value('s') {
        accounts::set_passwd_field(&paths, &name, 6, s)?;
    }
    if p.has('L') {
        accounts::set_locked(&paths, &name, true)?;
    }
    if p.has('U') {
        accounts::set_locked(&paths, &name, false)?;
    }
    Ok(())
}

fn userdel(args: &[String]) -> Result<(), String> {
    let p = accargs::parse(
        args,
        "R",
        "rf",
        &[("remove", 'r'), ("force", 'f'), ("root", 'R')],
    )?;
    let name = one_name(&p)?;
    let paths = paths_for(&p);
    let home = accounts::del_user(&paths, &name)?;
    if p.has('r') {
        accounts::remove_home(&paths, &home)?;
    }
    Ok(())
}

fn groupadd(args: &[String]) -> Result<(), String> {
    let p = accargs::parse(
        args,
        "gR",
        "f",
        &[("gid", 'g'), ("root", 'R'), ("force", 'f')],
    )?;
    let name = one_name(&p)?;
    let gid = match p.value('g') {
        Some(g) => Some(parse_u32("gid", g)?),
        None => None,
    };
    accounts::add_group(&paths_for(&p), &name, gid).map(|_| ())
}

fn groupdel(args: &[String]) -> Result<(), String> {
    let p = accargs::parse(args, "R", "", &[("root", 'R')])?;
    let name = one_name(&p)?;
    accounts::del_group(&paths_for(&p), &name)
}

/// Reads `user:password` lines (or `user:hash` with -e) from standard input.
fn chpasswd(args: &[String]) -> Result<(), String> {
    let p = accargs::parse(args, "R", "e", &[("root", 'R'), ("encrypted", 'e')])?;
    if !p.args.is_empty() {
        return Err("chpasswd takes no arguments".to_string());
    }
    let paths = paths_for(&p);
    let mut input = String::new();
    std::io::stdin()
        .take(1 << 20)
        .read_to_string(&mut input)
        .map_err(|e| format!("cannot read standard input: {e}"))?;
    let mut failures = 0;
    for (n, line) in input.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let result = match line.split_once(':') {
            None => Err("expected user:password".to_string()),
            Some((user, secret)) => {
                let hash = if p.has('e') {
                    Ok(secret.to_string())
                } else {
                    accounts::hash_password(secret.as_bytes())
                };
                hash.and_then(|h| accounts::set_password_hash(&paths, user, &h))
            }
        };
        if let Err(e) = result {
            say(&format!("chpasswd: line {}: {e}", n + 1));
            failures += 1;
        }
    }
    if failures > 0 {
        Err(format!("{failures} password(s) not changed"))
    } else {
        Ok(())
    }
}
