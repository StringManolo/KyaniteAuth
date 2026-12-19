//! Command-line parsing for `sudo`.
//!
//! Like sudo, option parsing stops at the first non-option argument: everything from
//! there on belongs to the command (`sudo ls -l` passes `-l` to `ls`).

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SudoOptions {
    pub user: Option<String>,
    pub login: bool,
    pub shell: bool,
    pub non_interactive: bool,
    pub kill: bool,
    pub validate: bool,
    pub list: bool,
    pub help: bool,
    pub version: bool,
    pub command: Vec<String>,
}

fn unsupported(what: &str) -> String {
    format!("option '{what}' is not supported by this sudo")
}

pub fn parse(args: &[String]) -> Result<SudoOptions, String> {
    let mut o = SudoOptions::default();
    let mut i = 0;

    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            i += 1;
            break;
        }
        if let Some(rest) = a.strip_prefix("--") {
            let (name, inline) = match rest.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (rest, None),
            };
            match name {
                "login" => o.login = true,
                "shell" => o.shell = true,
                "non-interactive" => o.non_interactive = true,
                "reset-timestamp" => o.kill = true,
                "validate" => o.validate = true,
                "list" => o.list = true,
                "help" => o.help = true,
                "version" => o.version = true,
                "set-home" => {}
                "user" => {
                    let val = match inline {
                        Some(v) => v,
                        None => {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => {
                                    return Err("option '--user' requires an argument".to_string())
                                }
                            }
                        }
                    };
                    o.user = Some(val);
                }
                "preserve-env" | "edit" | "stdin" | "group" | "background" | "askpass"
                | "prompt" | "chdir" | "chroot" | "close-from" | "host" | "other-user" | "role"
                | "type" | "login-class" | "command-timeout" | "remove-timestamp" => {
                    return Err(unsupported(&format!("--{name}")))
                }
                _ => return Err(format!("unrecognized option '--{name}'")),
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let mut chars = a[1..].chars();
            while let Some(ch) = chars.next() {
                match ch {
                    'i' => o.login = true,
                    's' => o.shell = true,
                    'n' => o.non_interactive = true,
                    'k' => o.kill = true,
                    'v' => o.validate = true,
                    'l' => o.list = true,
                    'h' => o.help = true,
                    'V' => o.version = true,
                    'H' => {}
                    'u' => {
                        let rest: String = chars.by_ref().collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => {
                                    return Err("option requires an argument -- 'u'".to_string())
                                }
                            }
                        };
                        o.user = Some(val);
                        break;
                    }
                    'E' | 'S' | 'e' | 'g' | 'b' | 'A' | 'B' | 'C' | 'D' | 'p' | 'P' | 'r' | 't'
                    | 'T' | 'U' | 'R' | 'a' | 'K' => return Err(unsupported(&format!("-{ch}"))),
                    other => return Err(format!("invalid option -- '{other}'")),
                }
            }
            i += 1;
            continue;
        }
        break;
    }
    o.command = args[i..].to_vec();

    if o.help || o.version {
        return Ok(o);
    }
    if o.login && o.shell {
        return Err("you may not specify both the -i and -s options".to_string());
    }
    let actions = [o.kill, o.validate, o.list].iter().filter(|b| **b).count();
    if actions > 1 {
        return Err("only one of -k, -l and -v may be given".to_string());
    }
    if actions == 1 && (!o.command.is_empty() || o.login || o.shell) {
        return Err("-k, -l and -v cannot be combined with a command or with -i/-s".to_string());
    }
    if actions == 0 && o.command.is_empty() && !o.login && !o.shell {
        return Err("a command is required".to_string());
    }
    Ok(o)
}

/// Quote one argument for `sh -c`, as sudo does for -i/-s with a command: every character
/// that is not clearly harmless gets a backslash.
pub fn shell_escape(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len());
    for c in arg.chars() {
        if c.is_ascii_alphanumeric() || "_-./:=@%+,".contains(c) {
            out.push(c);
        } else {
            out.push('\\');
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<SudoOptions, String> {
        let v: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        parse(&v)
    }

    #[test]
    fn plain_command_keeps_its_own_options() {
        let o = p(&["ls", "-l", "/root"]).unwrap();
        assert_eq!(o.command, vec!["ls", "-l", "/root"]);
        assert!(!o.list);
    }

    #[test]
    fn user_option_forms() {
        assert_eq!(
            p(&["-u", "bob", "id"]).unwrap().user.as_deref(),
            Some("bob")
        );
        assert_eq!(p(&["-ubob", "id"]).unwrap().user.as_deref(), Some("bob"));
        assert_eq!(
            p(&["--user=bob", "id"]).unwrap().user.as_deref(),
            Some("bob")
        );
        assert_eq!(
            p(&["--user", "bob", "id"]).unwrap().user.as_deref(),
            Some("bob")
        );
    }

    #[test]
    fn shells_and_actions() {
        assert!(p(&["-i"]).unwrap().login);
        assert!(p(&["-s", "echo", "hi"]).unwrap().shell);
        assert!(p(&["-k"]).unwrap().kill);
        assert!(p(&["-v"]).unwrap().validate);
        assert!(p(&["-l"]).unwrap().list);
        assert!(p(&["-n", "true"]).unwrap().non_interactive);
        assert!(p(&["-h"]).unwrap().help);
    }

    #[test]
    fn double_dash_ends_options() {
        let o = p(&["--", "-weird"]).unwrap();
        assert_eq!(o.command, vec!["-weird"]);
    }

    #[test]
    fn invalid_combinations() {
        assert!(p(&[]).is_err());
        assert!(p(&["-i", "-s"]).is_err());
        assert!(p(&["-l", "ls"]).is_err());
        assert!(p(&["-k", "-v"]).is_err());
        assert!(p(&["-v", "-i"]).is_err());
        assert!(p(&["-u"]).is_err());
    }

    #[test]
    fn unsupported_options_are_rejected() {
        for o in [
            "-E",
            "-S",
            "-e",
            "-g",
            "--preserve-env",
            "--edit",
            "--group=x",
        ] {
            assert!(p(&[o, "id"]).is_err(), "{o}");
        }
        assert!(p(&["--bogus", "id"]).is_err());
        assert!(p(&["-z", "id"]).is_err());
    }

    #[test]
    fn escaping() {
        assert_eq!(shell_escape("ls"), "ls");
        assert_eq!(shell_escape("a b"), "a\\ b");
        assert_eq!(shell_escape("$(id)"), "\\$\\(id\\)");
        assert_eq!(shell_escape("x;y"), "x\\;y");
        assert_eq!(shell_escape("/usr/bin/x-y_z.1"), "/usr/bin/x-y_z.1");
    }
}
