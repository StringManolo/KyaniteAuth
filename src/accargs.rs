//! A tiny getopt-style parser shared by the account tools (`useradd -m -G sudo alice`).

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// Options in the order given, keyed by their short letter.
    pub opts: Vec<(char, Option<String>)>,
    pub args: Vec<String>,
}

impl Parsed {
    pub fn has(&self, c: char) -> bool {
        self.opts.iter().any(|(k, _)| *k == c)
    }

    /// The value of the last occurrence of `c`.
    pub fn value(&self, c: char) -> Option<&str> {
        self.opts
            .iter()
            .rev()
            .find(|(k, _)| *k == c)
            .and_then(|(_, v)| v.as_deref())
    }
}

/// `value_opts`: short letters that take a value; `flag_opts`: letters that do not;
/// `long`: long names mapped to their short letter.
pub fn parse(
    args: &[String],
    value_opts: &str,
    flag_opts: &str,
    long: &[(&str, char)],
) -> Result<Parsed, String> {
    let mut p = Parsed::default();
    let mut only_positional = false;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if only_positional || !a.starts_with('-') || a == "-" {
            p.args.push(a.clone());
        } else if a == "--" {
            only_positional = true;
        } else if let Some(rest) = a.strip_prefix("--") {
            let (name, inline) = match rest.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (rest, None),
            };
            let c = long
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, c)| *c)
                .ok_or_else(|| format!("unrecognized option '--{name}'"))?;
            if value_opts.contains(c) {
                let val = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| format!("option '--{name}' requires an argument"))?
                    }
                };
                p.opts.push((c, Some(val)));
            } else if flag_opts.contains(c) && inline.is_none() {
                p.opts.push((c, None));
            } else {
                return Err(format!("invalid use of option '--{name}'"));
            }
        } else {
            let mut chars = a[1..].chars();
            while let Some(c) = chars.next() {
                if value_opts.contains(c) {
                    let rest: String = chars.by_ref().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| format!("option requires an argument -- '{c}'"))?
                    };
                    p.opts.push((c, Some(val)));
                    break;
                } else if flag_opts.contains(c) {
                    p.opts.push((c, None));
                } else {
                    return Err(format!("invalid option -- '{c}'"));
                }
            }
        }
        i += 1;
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    const LONG: &[(&str, char)] = &[
        ("groups", 'G'),
        ("append", 'a'),
        ("shell", 's'),
        ("root", 'R'),
    ];

    #[test]
    fn clusters_values_and_positionals() {
        let p = parse(&a(&["-aG", "sudo,wheel", "alice"]), "GsR", "a", LONG).unwrap();
        assert!(p.has('a'));
        assert_eq!(p.value('G'), Some("sudo,wheel"));
        assert_eq!(p.args, vec!["alice"]);
    }

    #[test]
    fn attached_and_long_values() {
        let p = parse(
            &a(&["-s/bin/brush", "--groups=sudo", "--root", "/mnt", "bob"]),
            "GsR",
            "a",
            LONG,
        )
        .unwrap();
        assert_eq!(p.value('s'), Some("/bin/brush"));
        assert_eq!(p.value('G'), Some("sudo"));
        assert_eq!(p.value('R'), Some("/mnt"));
        assert_eq!(p.args, vec!["bob"]);
    }

    #[test]
    fn last_value_wins_and_double_dash() {
        let p = parse(&a(&["-s", "/a", "-s", "/b", "--", "-weird"]), "s", "", LONG).unwrap();
        assert_eq!(p.value('s'), Some("/b"));
        assert_eq!(p.args, vec!["-weird"]);
    }

    #[test]
    fn errors() {
        assert!(parse(&a(&["-z"]), "s", "a", LONG).is_err());
        assert!(parse(&a(&["-s"]), "s", "a", LONG).is_err());
        assert!(parse(&a(&["--bogus"]), "s", "a", LONG).is_err());
        assert!(parse(&a(&["--append=1"]), "s", "a", LONG).is_err());
    }
}
