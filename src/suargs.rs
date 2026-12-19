//! Command-line parsing for `su`, compatible with the usual util-linux forms:
//! `su [-] [-l] [-m|-p] [-s SHELL] [-c CMD] [USER [ARG...]]`.
//! Options may appear before or after the user name (`su alice -c ls`).

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SuOptions {
    pub login: bool,
    pub preserve_env: bool,
    pub command: Option<String>,
    pub shell: Option<String>,
    pub user: String,
    pub extra: Vec<String>,
    pub help: bool,
    pub version: bool,
}

pub fn parse(args: &[String]) -> Result<SuOptions, String> {
    let mut o = SuOptions::default();
    let mut user: Option<String> = None;
    let mut only_positional = false;
    let mut i = 0;

    while i < args.len() {
        let a = &args[i];
        if only_positional {
            positional(&mut user, &mut o.extra, a);
        } else if a == "--" {
            only_positional = true;
        } else if a == "-" {
            o.login = true;
        } else if let Some(rest) = a.strip_prefix("--") {
            let (name, inline) = match rest.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (rest, None),
            };
            match name {
                "login" => o.login = true,
                "preserve-environment" => o.preserve_env = true,
                "help" => o.help = true,
                "version" => o.version = true,
                "command" | "shell" => {
                    let val = match inline {
                        Some(v) => v,
                        None => {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => {
                                    return Err(format!("option '--{name}' requires an argument"))
                                }
                            }
                        }
                    };
                    if name == "command" {
                        o.command = Some(val);
                    } else {
                        o.shell = Some(val);
                    }
                }
                _ => return Err(format!("unrecognized option '--{name}'")),
            }
        } else if a.starts_with('-') {
            let mut chars = a[1..].chars();
            while let Some(ch) = chars.next() {
                match ch {
                    'l' => o.login = true,
                    'm' | 'p' => o.preserve_env = true,
                    'h' => o.help = true,
                    'V' => o.version = true,
                    'c' | 's' => {
                        let rest: String = chars.by_ref().collect();
                        let val = if !rest.is_empty() {
                            rest
                        } else {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => {
                                    return Err(format!("option requires an argument -- '{ch}'"))
                                }
                            }
                        };
                        if ch == 'c' {
                            o.command = Some(val);
                        } else {
                            o.shell = Some(val);
                        }
                        break;
                    }
                    other => return Err(format!("invalid option -- '{other}'")),
                }
            }
        } else {
            positional(&mut user, &mut o.extra, a);
        }
        i += 1;
    }

    o.user = user.unwrap_or_else(|| "root".to_string());
    Ok(o)
}

fn positional(user: &mut Option<String>, extra: &mut Vec<String>, a: &str) {
    if user.is_none() {
        *user = Some(a.to_string());
    } else {
        extra.push(a.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Result<SuOptions, String> {
        let v: Vec<String> = a.iter().map(|s| s.to_string()).collect();
        parse(&v)
    }

    #[test]
    fn defaults_to_root() {
        let o = p(&[]).unwrap();
        assert_eq!(o.user, "root");
        assert!(!o.login);
    }

    #[test]
    fn dash_login_and_user() {
        let o = p(&["-", "alice"]).unwrap();
        assert!(o.login);
        assert_eq!(o.user, "alice");
        let o = p(&["-l", "alice"]).unwrap();
        assert!(o.login);
    }

    #[test]
    fn command_before_and_after_user() {
        assert_eq!(
            p(&["alice", "-c", "ls"]).unwrap().command.as_deref(),
            Some("ls")
        );
        assert_eq!(p(&["-c", "ls", "alice"]).unwrap().user, "alice");
        assert_eq!(p(&["-cls"]).unwrap().command.as_deref(), Some("ls"));
        assert_eq!(p(&["--command=ls"]).unwrap().command.as_deref(), Some("ls"));
    }

    #[test]
    fn clustered_flags() {
        let o = p(&["-lc", "id", "bob"]).unwrap();
        assert!(o.login);
        assert_eq!(o.command.as_deref(), Some("id"));
        assert_eq!(o.user, "bob");
        assert!(p(&["-m"]).unwrap().preserve_env);
    }

    #[test]
    fn shell_option() {
        assert_eq!(
            p(&["-s", "/bin/sh", "bob"]).unwrap().shell.as_deref(),
            Some("/bin/sh")
        );
    }

    #[test]
    fn double_dash_makes_everything_positional() {
        let o = p(&["--", "-weird", "arg"]).unwrap();
        assert_eq!(o.user, "-weird");
        assert_eq!(o.extra, vec!["arg"]);
    }

    #[test]
    fn extra_args_after_user() {
        let o = p(&["alice", "one", "two"]).unwrap();
        assert_eq!(o.extra, vec!["one", "two"]);
    }

    #[test]
    fn errors() {
        assert!(p(&["-c"]).is_err());
        assert!(p(&["--bogus"]).is_err());
        assert!(p(&["-z"]).is_err());
        assert!(p(&["--command"]).is_err());
    }
}
