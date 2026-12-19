//! sudo: run a command as another user, as allowed by /etc/sudoers. Installed setuid root.
//!
//! The command replaces this process (there is no monitor process and no pty), so signals
//! and job control reach it directly. See SECURITY.md for what that implies.

use std::os::unix::process::CommandExt;
use std::process::Command;

use kyauth::db::{Db, User};
use kyauth::log::{self, Level};
use kyauth::sudoers::{self, Config, Identity};
use kyauth::timestamp::{SessionKey, Store};
use kyauth::{auth, cmdpath, creds, env, out, say, sudoargs, sys, term, DEFAULT_SHELL};

const MAX_TRIES: u32 = 3;
const PROMPT_TIMEOUT_SECS: u32 = 60;
const IDENT: &str = "sudo";

fn main() {
    // The caller's environment is captured before anything else can touch it.
    let caller_env: env::EnvVars = std::env::vars_os().collect();
    sys::harden_process();
    std::process::exit(run(&caller_env));
}

fn print_help() {
    say("usage: sudo -h | -k | -l | -v | -V");
    say("usage: sudo [-n] [-u user] command [argument...]");
    say("usage: sudo [-n] [-u user] -i | -s [command [argument...]]");
    say("");
    say("  -h  display this help        -k  forget the cached password");
    say("  -i  run the user's login shell   -s  run the user's shell");
    say("  -l  list what you may run    -n  never ask for a password");
    say("  -u  run as this user (default: root)   -v  refresh the cached password");
    say("  -V  display the version");
}

struct Ctx<'a> {
    db: &'a Db,
    invoking: &'a User,
    store: &'a Store,
    key: &'a Option<SessionKey>,
    timeout_min: u64,
    non_interactive: bool,
    tty: &'a str,
}

/// Make sure the invoking user has proved who they are: a still-valid cached
/// authentication for this terminal session, or their own password (3 tries).
fn ensure_password(ctx: &Ctx) -> Result<(), i32> {
    if let Some(k) = ctx.key {
        if ctx.store.is_valid(ctx.invoking.uid, k, ctx.timeout_min) {
            return Ok(());
        }
    }
    if ctx.non_interactive {
        say("sudo: a password is required");
        return Err(1);
    }
    let prompt = format!("[sudo] password for {}: ", ctx.invoking.name);
    for attempt in 1..=MAX_TRIES {
        let pw = match term::read_password(&prompt, PROMPT_TIMEOUT_SECS) {
            Ok(p) => p,
            Err(e) => {
                say(&format!("sudo: {}", term::describe(&e)));
                return Err(1);
            }
        };
        match auth::authenticate(ctx.db, &ctx.invoking.name, pw.as_bytes()) {
            Ok(()) => {
                if let Err(e) = auth::account_check(ctx.db, &ctx.invoking.name) {
                    log::event(
                        IDENT,
                        Level::Warning,
                        &format!("{} : DENIED on {}: {}", ctx.invoking.name, ctx.tty, e),
                    );
                    say(&format!(
                        "sudo: {e}; ask an administrator to fix the account"
                    ));
                    return Err(1);
                }
                if let Some(k) = ctx.key {
                    let _ = ctx.store.touch(ctx.invoking.uid, k);
                }
                return Ok(());
            }
            Err(e) => {
                log::event(
                    IDENT,
                    Level::Warning,
                    &format!(
                        "{} : FAILED authentication on {} ({})",
                        ctx.invoking.name, ctx.tty, e
                    ),
                );
                auth::failure_delay();
                if attempt < MAX_TRIES {
                    say("Sorry, try again.");
                }
            }
        }
    }
    log::event(
        IDENT,
        Level::Warning,
        &format!(
            "{} : {} incorrect password attempts",
            ctx.invoking.name, MAX_TRIES
        ),
    );
    say(&format!("sudo: {MAX_TRIES} incorrect password attempts"));
    Err(1)
}

fn not_in_sudoers(ctx: &Ctx) {
    say(&format!(
        "{} is not in the sudoers file.",
        ctx.invoking.name
    ));
    log::event(
        IDENT,
        Level::Warning,
        &format!(
            "{} : user NOT in sudoers ; TTY={}",
            ctx.invoking.name, ctx.tty
        ),
    );
}

/// `sudo -l` and `sudo -v`.
fn info_action(ctx: &Ctx, cfg: &Config, id: &Identity, host: &str, list: bool) -> i32 {
    let need_pw = ctx.invoking.uid != 0 && !cfg.all_nopasswd(id, host);
    if need_pw {
        if let Err(code) = ensure_password(ctx) {
            return code;
        }
    }
    if !cfg.has_any_rule(id, host) {
        not_in_sudoers(ctx);
        return 1;
    }
    if list {
        out(&format!(
            "User {} may run the following commands on {}:",
            ctx.invoking.name, host
        ));
        for line in cfg.list(id, host) {
            out(&format!("    {line}"));
        }
    }
    0
}

fn run(caller_env: &env::EnvVars) -> i32 {
    let mut args: Vec<String> = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                say("sudo: arguments must be valid UTF-8");
                return 1;
            }
        }
    }
    let opts = match sudoargs::parse(&args) {
        Ok(o) => o,
        Err(e) => {
            say(&format!("sudo: {e}"));
            say("usage: sudo -h for help");
            return 1;
        }
    };
    if opts.help {
        print_help();
        return 0;
    }
    if opts.version {
        out(&format!("sudo (KyaniteAuth) {}", kyauth::VERSION));
        return 0;
    }

    let ruid = sys::getuid();
    if sys::geteuid() != 0 {
        say("sudo: must be installed setuid root");
        return 1;
    }

    let db = Db::system();
    let invoking = match db.user_by_uid(ruid) {
        Ok(Some(u)) => u,
        Ok(None) => {
            say("sudo: you do not exist in the passwd database");
            return 1;
        }
        Err(e) => {
            say(&format!("sudo: cannot read the user database: {e}"));
            return 1;
        }
    };
    let tty = sys::ttyname_fd(0).unwrap_or_else(|| "?".to_string());
    let store = Store::system();
    let key = SessionKey::current();

    if opts.kill {
        if let Some(k) = &key {
            store.remove(ruid, k);
        }
        return 0;
    }

    let target_name = opts.user.clone().unwrap_or_else(|| "root".to_string());
    let target = match db.user_by_name(&target_name) {
        Ok(Some(u)) => u,
        Ok(None) => {
            say(&format!(
                "sudo: unknown user {}",
                log::sanitize(&target_name)
            ));
            return 1;
        }
        Err(e) => {
            say(&format!("sudo: cannot read the user database: {e}"));
            return 1;
        }
    };

    let cfg = match sudoers::load_system() {
        Ok(c) => c,
        Err(e) => {
            say(&format!("sudo: {e}"));
            log::event(
                IDENT,
                Level::Warning,
                &format!(
                    "{} : refusing to run, sudoers problem: {}",
                    invoking.name, e
                ),
            );
            return 1;
        }
    };
    let host = sys::hostname();
    let group_names = match db.group_names_for(&invoking) {
        Ok(g) => g,
        Err(e) => {
            say(&format!("sudo: cannot read the group database: {e}"));
            return 1;
        }
    };
    let id = Identity {
        name: &invoking.name,
        groups: &group_names,
    };
    let ctx = Ctx {
        db: &db,
        invoking: &invoking,
        store: &store,
        key: &key,
        timeout_min: cfg.timestamp_timeout_min,
        non_interactive: opts.non_interactive,
        tty: &tty,
    };

    if opts.validate || opts.list {
        return info_action(&ctx, &cfg, &id, &host, opts.list);
    }

    // What would be executed, and how it is presented to the sudoers rules.
    let account_shell = if target.shell.is_empty() {
        DEFAULT_SHELL.to_string()
    } else {
        target.shell.clone()
    };
    let search_path = cfg
        .secure_path
        .clone()
        .unwrap_or_else(|| env::default_path(0).to_string());
    let cwd = std::env::current_dir().unwrap_or_else(|_| "/".into());
    let in_shell_mode = opts.login || opts.shell;

    let (word, rule_args, exec_args, argv0) = if in_shell_mode {
        let base = account_shell.rsplit('/').next().unwrap_or("sh").to_string();
        let mut rule_args: Vec<String> = Vec::new();
        if !opts.command.is_empty() {
            rule_args.push("-c".to_string());
            let escaped: Vec<String> = opts
                .command
                .iter()
                .map(|a| sudoargs::shell_escape(a))
                .collect();
            rule_args.push(escaped.join(" "));
        }
        let mut exec_args: Vec<String> = Vec::new();
        // Brush and Bash only act as login shells when asked explicitly.
        if opts.login && (base == "brush" || base == "bash") {
            if opts.command.is_empty() {
                exec_args.push("-i".to_string());
            }
            exec_args.push("-l".to_string());
        }
        exec_args.extend(rule_args.iter().cloned());
        let argv0 = if opts.login { format!("-{base}") } else { base };
        (account_shell.clone(), rule_args, exec_args, argv0)
    } else {
        (
            opts.command[0].clone(),
            opts.command[1..].to_vec(),
            opts.command[1..].to_vec(),
            opts.command[0].clone(),
        )
    };

    let resolved = cmdpath::resolve(&word, &search_path, &cwd);
    let match_path = resolved.clone().unwrap_or_else(|| word.clone());
    let decision = cfg.authorize(&id, &host, &target.name, &match_path, &rule_args);

    // Whoever is not root and is not staying themselves must prove who they are, even
    // when the answer will be "no": the verdict is not revealed for free.
    let needs_password =
        ruid != 0 && target.uid != ruid && decision.as_ref().map(|d| !d.nopasswd).unwrap_or(true);
    if needs_password {
        if let Err(code) = ensure_password(&ctx) {
            return code;
        }
    }

    let cmdline = format!("{} {}", match_path, rule_args.join(" "))
        .trim_end()
        .to_string();
    if decision.is_none() {
        if !cfg.has_any_rule(&id, &host) {
            not_in_sudoers(&ctx);
        } else {
            say(&format!(
                "Sorry, user {} is not allowed to execute '{}' as {} on {}.",
                invoking.name,
                log::sanitize(&cmdline),
                target.name,
                host
            ));
            log::event(
                IDENT,
                Level::Warning,
                &format!(
                    "{} : command not allowed ; TTY={} ; USER={} ; COMMAND={}",
                    invoking.name, tty, target.name, cmdline
                ),
            );
        }
        return 1;
    }
    let resolved = match resolved {
        Some(p) => p,
        None => {
            say(&format!(
                "sudo: {}: command not found",
                log::sanitize(&word)
            ));
            return 1;
        }
    };

    let groups = match db.groups_for(&target) {
        Ok(g) => g,
        Err(e) => {
            say(&format!("sudo: cannot read the group database: {e}"));
            return 1;
        }
    };

    let vars = env::sudo_env(
        caller_env,
        &target,
        &account_shell,
        &search_path,
        &[
            ("SUDO_USER", invoking.name.clone()),
            ("SUDO_UID", ruid.to_string()),
            ("SUDO_GID", invoking.gid.to_string()),
            ("SUDO_COMMAND", cmdline.clone()),
        ],
    );

    log::event(
        IDENT,
        Level::Info,
        &format!(
            "{} : TTY={} ; PWD={} ; USER={} ; COMMAND={}",
            invoking.name,
            tty,
            cwd.display(),
            target.name,
            cmdline
        ),
    );

    let mut cmd = Command::new(&resolved);
    cmd.arg0(&argv0).args(&exec_args).env_clear();
    for (k, v) in &vars {
        cmd.env(k, v);
    }

    creds::tighten_umask(0o022);
    if let Err(e) = creds::drop_privileges(target.uid, target.gid, &groups) {
        say(&format!("sudo: cannot change identity: {e}"));
        return 1;
    }
    if opts.login && std::env::set_current_dir(&target.home).is_err() {
        say(&format!(
            "sudo: warning: cannot change directory to {}",
            log::sanitize(&target.home)
        ));
        let _ = std::env::set_current_dir("/");
    }
    let err = cmd.exec();
    say(&format!(
        "sudo: cannot execute {}: {}",
        log::sanitize(&resolved),
        err
    ));
    if err.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    }
}
