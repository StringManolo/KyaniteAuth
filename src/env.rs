//! Environment construction. The caller's environment is untrusted input: it is filtered
//! or replaced, never passed through blindly.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

use crate::db::User;

pub type EnvVars = Vec<(OsString, OsString)>;

const PATH_ROOT: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const PATH_USER: &str = "/usr/local/bin:/usr/bin:/bin";

pub fn default_path(uid: u32) -> &'static str {
    if uid == 0 {
        PATH_ROOT
    } else {
        PATH_USER
    }
}

fn set(vars: &mut EnvVars, k: &str, v: &str) {
    let key = OsString::from(k);
    let val = OsString::from(v);
    for item in vars.iter_mut() {
        if item.0 == key {
            item.1 = val;
            return;
        }
    }
    vars.push((key, val));
}

/// TERM is used by programs to build a terminfo path, so it must not contain anything
/// path-like.
fn safe_term(v: &[u8]) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'+'))
        && !v.windows(2).any(|w| w == b"..")
}

/// Locale variables can name files: no slashes or format characters.
fn safe_locale(v: &[u8]) -> bool {
    v.len() <= 64
        && v.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'@' | b':' | b',')
        })
}

/// Variables that change how programs load code or interpret input; never forwarded when
/// the caller's environment is preserved.
pub fn is_dangerous(name: &[u8]) -> bool {
    const EXACT: &[&[u8]] = &[
        b"IFS",
        b"ENV",
        b"BASH_ENV",
        b"CDPATH",
        b"GLOBIGNORE",
        b"SHELLOPTS",
        b"BASHOPTS",
        b"PS4",
        b"PROMPT_COMMAND",
        b"LOCPATH",
        b"NLSPATH",
        b"PATH_LOCALE",
        b"HOSTALIASES",
        b"RES_OPTIONS",
        b"LIBPATH",
        b"SHLIB_PATH",
    ];
    name.starts_with(b"LD_")
        || name.starts_with(b"BASH_FUNC_")
        || name.starts_with(b"MALLOC_")
        || name.starts_with(b"_RLD")
        || EXACT.contains(&name)
}

/// The few variables a clean login environment inherits.
pub fn keep_basics(caller: &EnvVars) -> EnvVars {
    let mut out: EnvVars = Vec::new();
    for (k, v) in caller {
        let name = k.as_bytes();
        let val = v.as_bytes();
        let keep = match name {
            b"TERM" => safe_term(val),
            b"COLORTERM" => safe_locale(val),
            b"LANG" | b"LANGUAGE" => safe_locale(val),
            _ if name.starts_with(b"LC_") => safe_locale(val),
            _ => false,
        };
        if keep {
            set(&mut out, &k.to_string_lossy(), &v.to_string_lossy());
        }
    }
    out
}

/// The caller's environment minus everything dangerous.
pub fn preserved_env(caller: &EnvVars) -> EnvVars {
    caller
        .iter()
        .filter(|(k, _)| !is_dangerous(k.as_bytes()))
        .cloned()
        .collect()
}

fn set_identity(vars: &mut EnvVars, user: &User, shell: &str) {
    set(vars, "HOME", &user.home);
    set(vars, "SHELL", shell);
    set(vars, "USER", &user.name);
    set(vars, "LOGNAME", &user.name);
    set(vars, "PATH", default_path(user.uid));
}

/// `su -` / `login`: a clean environment.
pub fn login_env(caller: &EnvVars, user: &User, shell: &str) -> EnvVars {
    let mut vars = keep_basics(caller);
    set_identity(&mut vars, user, shell);
    vars
}

/// Plain `su`: the caller's (filtered) environment with the target's identity.
pub fn su_env(caller: &EnvVars, user: &User, shell: &str) -> EnvVars {
    let mut vars = preserved_env(caller);
    set_identity(&mut vars, user, shell);
    vars
}

/// `sudo`: a clean environment (like `login_env`) with a fixed PATH and the SUDO_* variables.
pub fn sudo_env(
    caller: &EnvVars,
    user: &User,
    shell: &str,
    path: &str,
    extra: &[(&str, String)],
) -> EnvVars {
    let mut vars = keep_basics(caller);
    set_identity(&mut vars, user, shell);
    set(&mut vars, "PATH", path);
    for (k, v) in extra {
        set(&mut vars, k, v);
    }
    vars
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(pairs: &[(&str, &str)]) -> EnvVars {
        pairs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    fn get(vars: &EnvVars, k: &str) -> Option<String> {
        vars.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.to_string_lossy().into_owned())
    }

    fn alice() -> User {
        User {
            name: "alice".into(),
            uid: 1000,
            gid: 1000,
            gecos: String::new(),
            home: "/home/alice".into(),
            shell: "/bin/brush".into(),
        }
    }

    #[test]
    fn login_env_is_clean() {
        let caller = ev(&[
            ("TERM", "xterm-256color"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("PATH", "/tmp/evil"),
            ("LANG", "en_US.UTF-8"),
            ("EDITOR", "vi"),
        ]);
        let e = login_env(&caller, &alice(), "/bin/brush");
        assert_eq!(get(&e, "TERM").as_deref(), Some("xterm-256color"));
        assert_eq!(get(&e, "LANG").as_deref(), Some("en_US.UTF-8"));
        assert_eq!(get(&e, "PATH").as_deref(), Some(PATH_USER));
        assert_eq!(get(&e, "HOME").as_deref(), Some("/home/alice"));
        assert_eq!(get(&e, "USER").as_deref(), Some("alice"));
        assert!(get(&e, "LD_PRELOAD").is_none());
        assert!(get(&e, "EDITOR").is_none());
    }

    #[test]
    fn path_like_term_and_locale_are_dropped() {
        let caller = ev(&[
            ("TERM", "../../tmp/x"),
            ("LANG", "/tmp/locale"),
            ("LC_ALL", "C%n"),
        ]);
        let e = keep_basics(&caller);
        assert!(e.is_empty());
    }

    #[test]
    fn su_env_filters_but_keeps_the_rest() {
        let caller = ev(&[
            ("EDITOR", "vi"),
            ("BASH_ENV", "/tmp/x"),
            ("LD_LIBRARY_PATH", "/tmp"),
            ("BASH_FUNC_foo%%", "() { x; }"),
            ("HOME", "/home/someone-else"),
        ]);
        let e = su_env(&caller, &alice(), "/bin/brush");
        assert_eq!(get(&e, "EDITOR").as_deref(), Some("vi"));
        assert!(get(&e, "BASH_ENV").is_none());
        assert!(get(&e, "LD_LIBRARY_PATH").is_none());
        assert!(get(&e, "BASH_FUNC_foo%%").is_none());
        assert_eq!(get(&e, "HOME").as_deref(), Some("/home/alice"));
    }

    #[test]
    fn sudo_env_has_fixed_path_and_sudo_vars() {
        let caller = ev(&[("PATH", "/tmp/evil"), ("TERM", "xterm"), ("EDITOR", "vi")]);
        let e = sudo_env(
            &caller,
            &alice(),
            "/bin/brush",
            "/usr/bin:/bin",
            &[("SUDO_USER", "bob".to_string())],
        );
        assert_eq!(get(&e, "PATH").as_deref(), Some("/usr/bin:/bin"));
        assert_eq!(get(&e, "SUDO_USER").as_deref(), Some("bob"));
        assert_eq!(get(&e, "TERM").as_deref(), Some("xterm"));
        assert!(get(&e, "EDITOR").is_none());
    }

    #[test]
    fn root_gets_sbin_in_path() {
        assert!(default_path(0).contains("/sbin"));
        assert!(!default_path(1000).contains("/sbin"));
    }
}
