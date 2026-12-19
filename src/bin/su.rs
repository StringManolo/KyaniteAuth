//! su: run a shell (or a command) as another user. Installed setuid root.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};

use kyauth::db::{Db, User};
use kyauth::log::{self, Level};
use kyauth::{auth, creds, env, say, suargs, sys, term, DEFAULT_SHELL};

const MAX_TRIES: u32 = 3;
const PROMPT_TIMEOUT_SECS: u32 = 60;
const IDENT: &str = "su";

static CHILD: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = CHILD.load(Ordering::Relaxed);
    if pid > 0 {
        // SAFETY: kill is async-signal-safe.
        unsafe { libc::kill(pid, sig) };
    }
}

fn main() {
    // The caller's environment is captured before anything else can touch it.
    let caller_env: env::EnvVars = std::env::vars_os().collect();
    sys::harden_process();
    std::process::exit(run(&caller_env));
}

fn print_help() {
    say("Usage: su [options] [-] [user [argument...]]");
    say("");
    say("Change the effective user and group ID to those of <user> (default: root).");
    say("");
    say("Options:");
    say("  -, -l, --login               start a login shell with a clean environment");
    say("  -c, --command <command>      pass a single command to the shell with -c");
    say("  -s, --shell <shell>          run <shell> instead of the account's shell");
    say("  -m, -p, --preserve-environment  keep the environment (HOME, SHELL, USER, LOGNAME unchanged)");
    say("  -h, --help                   display this help");
    say("  -V, --version                display version");
}

fn describe(e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::TimedOut => "timed out waiting for the password".to_string(),
        io::ErrorKind::Interrupted => "interrupted".to_string(),
        io::ErrorKind::UnexpectedEof => "no password given".to_string(),
        io::ErrorKind::InvalidData => "password too long".to_string(),
        _ => format!("cannot read the password: {e}"),
    }
}

fn run(caller_env: &env::EnvVars) -> i32 {
    let mut args: Vec<String> = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                say("su: arguments must be valid UTF-8");
                return 1;
            }
        }
    }
    let opts = match suargs::parse(&args) {
        Ok(o) => o,
        Err(e) => {
            say(&format!("su: {e}"));
            say("Try 'su --help' for more information.");
            return 1;
        }
    };
    if opts.help {
        print_help();
        return 0;
    }
    if opts.version {
        say(&format!("su (KyaniteAuth) {}", kyauth::VERSION));
        return 0;
    }

    let ruid = sys::getuid();
    if sys::geteuid() != 0 {
        say("su: must be installed setuid root");
        return 1;
    }

    let db = Db::system();
    let caller_name = match db.user_by_uid(ruid) {
        Ok(Some(u)) => u.name,
        _ => format!("uid {ruid}"),
    };
    let tty = sys::ttyname_fd(0).unwrap_or_else(|| "?".to_string());

    let target: User = match db.user_by_name(&opts.user) {
        Ok(Some(u)) => u,
        Ok(None) => {
            say(&format!(
                "su: user {} does not exist",
                log::sanitize(&opts.user)
            ));
            return 1;
        }
        Err(e) => {
            say(&format!("su: cannot read the user database: {e}"));
            return 1;
        }
    };

    let account_shell = if target.shell.is_empty() {
        DEFAULT_SHELL.to_string()
    } else {
        target.shell.clone()
    };
    let shell = opts.shell.clone().unwrap_or_else(|| account_shell.clone());
    if !shell.starts_with('/') {
        say("su: the shell must be an absolute path");
        return 1;
    }

    // Unprivileged callers may only reach accounts with a real login shell.
    if ruid != 0 && (!db.shell_allowed(&account_shell) || !db.shell_allowed(&shell)) {
        log::event(
            IDENT,
            Level::Warning,
            &format!(
                "DENIED su to {} by {}: restricted shell",
                target.name, caller_name
            ),
        );
        say("su: this account is not available");
        return 1;
    }

    // Root needs no password; everybody else proves they know the target's.
    if ruid != 0 {
        let mut ok = false;
        for attempt in 1..=MAX_TRIES {
            let pw = match term::read_password("Password: ", PROMPT_TIMEOUT_SECS) {
                Ok(p) => p,
                Err(e) => {
                    say(&format!("su: {}", describe(&e)));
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
                        &format!(
                            "FAILED su for {} by {} on {} ({})",
                            target.name, caller_name, tty, e
                        ),
                    );
                    auth::failure_delay();
                    if attempt < MAX_TRIES {
                        say("su: Authentication failure, try again");
                    }
                }
            }
        }
        if !ok {
            say("su: Authentication failure");
            return 1;
        }
        if let Err(e) = auth::account_check(&db, &target.name) {
            log::event(
                IDENT,
                Level::Warning,
                &format!("DENIED su to {} by {}: {}", target.name, caller_name, e),
            );
            say(&format!("su: {e}; ask an administrator to fix the account"));
            return 1;
        }
    }

    let groups = match db.groups_for(&target) {
        Ok(g) => g,
        Err(e) => {
            say(&format!("su: cannot read the group database: {e}"));
            return 1;
        }
    };

    log::event(
        IDENT,
        Level::Info,
        &format!("(to {}) {} on {}", target.name, caller_name, tty),
    );

    let vars = if opts.preserve_env {
        env::preserved_env(caller_env)
    } else if opts.login {
        env::login_env(caller_env, &target, &shell)
    } else {
        env::su_env(caller_env, &target, &shell)
    };

    let base = shell.rsplit('/').next().unwrap_or("sh").to_string();
    let argv0 = if opts.login {
        format!("-{base}")
    } else {
        base.clone()
    };
    let mut cmd = Command::new(&shell);
    cmd.arg0(&argv0);
    if let Some(c) = &opts.command {
        cmd.arg("-c").arg(c);
    }
    cmd.args(&opts.extra);
    cmd.env_clear();
    for (k, v) in &vars {
        cmd.env(k, v);
    }

    // A command run as a different user gets its own session: without a controlling
    // terminal it cannot inject keystrokes into ours (TIOCSTI).
    if opts.command.is_some() && ruid != target.uid {
        run_isolated(&target, &groups, opts.login, cmd)
    } else {
        become_and_exec(&target, &groups, opts.login, cmd)
    }
}

/// Drop privileges and replace this process. Only returns on failure.
fn become_and_exec(target: &User, groups: &[u32], login: bool, mut cmd: Command) -> i32 {
    if let Err(e) = creds::drop_privileges(target.uid, target.gid, groups) {
        say(&format!("su: cannot change identity: {e}"));
        return 1;
    }
    if login && std::env::set_current_dir(&target.home).is_err() {
        say(&format!(
            "su: warning: cannot change directory to {}",
            log::sanitize(&target.home)
        ));
        let _ = std::env::set_current_dir("/");
    }
    let err = cmd.exec();
    say(&format!("su: cannot execute the shell: {err}"));
    if err.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    }
}

/// Fork; the child starts a new session and execs, the parent forwards signals and relays
/// the exit status.
fn run_isolated(target: &User, groups: &[u32], login: bool, cmd: Command) -> i32 {
    let signals = [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP];
    let handler: extern "C" fn(libc::c_int) = forward_signal;
    for sig in signals {
        // SAFETY: installing a handler that only calls async-signal-safe functions.
        unsafe { libc::signal(sig, handler as libc::sighandler_t) };
    }

    // SAFETY: the process is single-threaded, so fork is safe to use here.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        say("su: cannot fork");
        return 1;
    }
    if pid == 0 {
        for sig in signals {
            // SAFETY: restoring the default disposition.
            unsafe { libc::signal(sig, libc::SIG_DFL) };
        }
        // SAFETY: setsid has no memory effects.
        if unsafe { libc::setsid() } < 0 {
            say("su: cannot create a new session");
            // SAFETY: _exit never returns.
            unsafe { libc::_exit(1) };
        }
        let code = become_and_exec(target, groups, login, cmd);
        // SAFETY: _exit never returns.
        unsafe { libc::_exit(code) };
    }

    CHILD.store(pid, Ordering::SeqCst);
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `status` is a valid, writable int.
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return 1;
        }
        if libc::WIFEXITED(status) {
            return libc::WEXITSTATUS(status);
        }
        if libc::WIFSIGNALED(status) {
            return 128 + libc::WTERMSIG(status);
        }
    }
}
