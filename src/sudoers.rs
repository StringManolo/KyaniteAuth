//! A deliberately small subset of the sudoers grammar.
//!
//! Supported:
//! * `Defaults secure_path="..."`, `Defaults timestamp_timeout=N` (minutes), and the flags
//!   `env_reset`, `mail_badpass`, `use_pty`, `lecture` (the last three optionally negated;
//!   accepted so that stock files load, but they have no effect)
//! * `who host = [(runas[:group])] [NOPASSWD:|PASSWD:] cmd[, ...]` where
//!   `who` is `ALL`, a user, or `%group` (comma separated), `host` is `ALL` or this host,
//!   and `cmd` is `ALL` or an absolute path optionally followed by exact arguments
//! * `@includedir DIR` / `#includedir DIR`
//!
//! Everything else (aliases, negation, wildcards, digests, other tags, other Defaults, ...)
//! is a hard error: a file this parser does not fully understand is never half-applied.
//! The LAST matching rule wins, like in sudo.

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::db::valid_name;

pub const SUDOERS_PATH: &str = "/etc/sudoers";
const MAX_FILE: u64 = 1024 * 1024;
const DEFAULT_TIMEOUT_MIN: u64 = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Who {
    All,
    User(String),
    Group(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunAs {
    All,
    Users(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgMatch {
    Any,
    NoArgs,
    Exact(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdMatch {
    All,
    Path { path: String, args: ArgMatch },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdSpec {
    pub runas: RunAs,
    pub nopasswd: bool,
    pub cmd: CmdMatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub who: Vec<Who>,
    pub host: String,
    pub specs: Vec<CmdSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    SecurePath(String),
    TimestampTimeout(u64),
    Ignored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Setting(Setting),
    Rule(Rule),
    IncludeDir(String),
}

/// Split on `sep` outside double quotes and outside parentheses.
fn split_top(s: &str, sep: char) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut in_quote = false;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        if c == '"' {
            in_quote = !in_quote;
        } else if in_quote {
            continue;
        } else if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth -= 1;
            if depth < 0 {
                return Err("unbalanced parentheses".to_string());
            }
        } else if c == sep && depth == 0 {
            parts.push(&s[start..i]);
            start = i + c.len_utf8();
        }
    }
    if in_quote || depth != 0 {
        return Err("unbalanced quotes or parentheses".to_string());
    }
    parts.push(&s[start..]);
    Ok(parts)
}

/// Join lines ending in a backslash. Returns (first line number, text).
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start = 0;
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        if cur.is_empty() {
            start = n;
        }
        if let Some(stripped) = raw.strip_suffix('\\') {
            cur.push_str(stripped);
            cur.push(' ');
            continue;
        }
        cur.push_str(raw);
        out.push((start, std::mem::take(&mut cur)));
    }
    if !cur.is_empty() {
        out.push((start, cur));
    }
    out
}

fn unquote(v: &str) -> Result<String, String> {
    let v = v.trim();
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        if inner.contains('"') {
            return Err("unexpected quote in value".to_string());
        }
        Ok(inner.to_string())
    } else if v.is_empty() || v.contains('"') || v.contains(char::is_whitespace) {
        Err("invalid value".to_string())
    } else {
        Ok(v.to_string())
    }
}

fn parse_secure_path(v: &str) -> Result<String, String> {
    let p = unquote(v)?;
    if p.is_empty() || p.split(':').any(|c| !c.starts_with('/')) {
        return Err("secure_path must be a list of absolute directories".to_string());
    }
    Ok(p)
}

fn parse_defaults(rest: &str) -> Result<Vec<Item>, String> {
    let mut items = Vec::new();
    for tok in split_top(rest, ',')? {
        let t = tok.trim();
        if t.is_empty() {
            return Err("empty Defaults entry".to_string());
        }
        let (neg, body) = match t.strip_prefix('!') {
            Some(r) => (true, r.trim()),
            None => (false, t),
        };
        if let Some((k, v)) = body.split_once('=') {
            if neg {
                return Err(format!("cannot negate '{}'", k.trim()));
            }
            match k.trim() {
                "secure_path" => {
                    items.push(Item::Setting(Setting::SecurePath(parse_secure_path(v)?)))
                }
                "timestamp_timeout" => {
                    let n = unquote(v)?.parse::<u64>().map_err(|_| {
                        "timestamp_timeout must be a non-negative integer".to_string()
                    })?;
                    items.push(Item::Setting(Setting::TimestampTimeout(n)));
                }
                other => return Err(format!("unsupported Defaults setting '{other}'")),
            }
        } else {
            match body {
                "env_reset" if !neg => items.push(Item::Setting(Setting::Ignored)),
                "mail_badpass" | "use_pty" | "lecture" => {
                    items.push(Item::Setting(Setting::Ignored))
                }
                other => return Err(format!("unsupported Defaults flag '{other}'")),
            }
        }
    }
    Ok(items)
}

fn parse_who(t: &str) -> Result<Who, String> {
    let t = t.trim();
    if t == "ALL" {
        return Ok(Who::All);
    }
    let bad_start = |s: &str| s.starts_with(['!', '+', '#', '\\', '"', '%']);
    if let Some(g) = t.strip_prefix('%') {
        if valid_name(g) && !bad_start(g) && !g.contains(',') {
            return Ok(Who::Group(g.to_string()));
        }
        return Err(format!("unsupported group specification '{t}'"));
    }
    if t.ends_with("_Alias") {
        return Err("aliases are not supported".to_string());
    }
    if valid_name(t) && !bad_start(t) && !t.contains(['(', ')', '=', '*', '?']) {
        return Ok(Who::User(t.to_string()));
    }
    Err(format!("unsupported user specification '{t}'"))
}

fn parse_runas(inner: &str) -> Result<RunAs, String> {
    let (users, groups) = match inner.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (inner, None),
    };
    let mut names = Vec::new();
    let mut all = false;
    for u in users.split(',') {
        let u = u.trim();
        if u == "ALL" {
            all = true;
        } else if valid_name(u) && !u.starts_with(['!', '+', '#', '%', '\\', '"']) {
            names.push(u.to_string());
        } else {
            return Err(format!("unsupported run-as user '{u}'"));
        }
    }
    // Run-as groups are validated but not used: `sudo -g` is not supported.
    if let Some(g) = groups {
        for name in g.split(',') {
            let name = name.trim();
            if name != "ALL"
                && !(valid_name(name) && !name.starts_with(['!', '+', '#', '%', '\\', '"']))
            {
                return Err(format!("unsupported run-as group '{name}'"));
            }
        }
    }
    if all {
        Ok(RunAs::All)
    } else {
        Ok(RunAs::Users(names))
    }
}

fn parse_cmd(s: &str) -> Result<CmdMatch, String> {
    let s = s.trim();
    if s == "ALL" {
        return Ok(CmdMatch::All);
    }
    if !s.starts_with('/') {
        return Err("a command must be ALL or an absolute path".to_string());
    }
    let (path, rest) = match s.find(char::is_whitespace) {
        Some(i) => (&s[..i], s[i..].trim()),
        None => (s, ""),
    };
    let wild = |t: &str| t.contains(['*', '?', '[', ']', '\\', '"']);
    if wild(path) || path.ends_with('/') {
        return Err("wildcards and directories are not supported in command paths".to_string());
    }
    let args = if rest.is_empty() {
        ArgMatch::Any
    } else if rest == "\"\"" {
        ArgMatch::NoArgs
    } else if wild(rest) {
        return Err("wildcards, quotes and escapes are not supported in arguments".to_string());
    } else {
        ArgMatch::Exact(rest.split_whitespace().collect::<Vec<_>>().join(" "))
    };
    Ok(CmdMatch::Path {
        path: path.to_string(),
        args,
    })
}

fn parse_rule(l: &str) -> Result<Rule, String> {
    let eq = l.find('=').ok_or("expected 'user host = commands'")?;
    let lhs = l[..eq].trim_end();
    let rhs = l[eq + 1..].trim();
    let ws = lhs
        .rfind(char::is_whitespace)
        .ok_or("expected 'user host = commands'")?;
    let who_str = lhs[..ws].trim();
    let host = lhs[ws..].trim();
    if host.contains(',') || !(host == "ALL" || valid_name(host)) {
        return Err("unsupported host specification".to_string());
    }
    let mut who = Vec::new();
    for t in who_str.split(',') {
        who.push(parse_who(t)?);
    }

    let mut specs = Vec::new();
    let mut runas = RunAs::Users(vec!["root".to_string()]);
    let mut nopasswd = false;
    for raw in split_top(rhs, ',')? {
        let mut s = raw.trim();
        if s.is_empty() {
            return Err("empty command entry".to_string());
        }
        if s.starts_with('(') {
            let close = s.find(')').ok_or("missing ')'")?;
            runas = parse_runas(&s[1..close])?;
            s = s[close + 1..].trim_start();
        }
        loop {
            if let Some(r) = s.strip_prefix("NOPASSWD:") {
                nopasswd = true;
                s = r.trim_start();
            } else if let Some(r) = s.strip_prefix("PASSWD:") {
                nopasswd = false;
                s = r.trim_start();
            } else {
                break;
            }
        }
        if let Some(tag) = s.split_whitespace().next() {
            if tag.len() > 1
                && tag.ends_with(':')
                && tag.chars().all(|c| c.is_ascii_uppercase() || c == ':')
            {
                return Err(format!("unsupported tag '{tag}'"));
            }
        }
        specs.push(CmdSpec {
            runas: runas.clone(),
            nopasswd,
            cmd: parse_cmd(s)?,
        });
    }
    Ok(Rule {
        who,
        host: host.to_string(),
        specs,
    })
}

/// Parse one file into its items (include directives are returned, not followed).
pub fn parse_items(text: &str, label: &str) -> Result<Vec<Item>, String> {
    let mut items = Vec::new();
    for (n, line) in logical_lines(text) {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let at = |m: String| format!("{label}:{n}: {m}");

        let mut handled = false;
        for prefix in ["@includedir", "#includedir"] {
            if let Some(rest) = l.strip_prefix(prefix) {
                if rest.starts_with(char::is_whitespace) {
                    let dir = unquote(rest).map_err(&at)?;
                    if !dir.starts_with('/') {
                        return Err(at("include directory must be an absolute path".to_string()));
                    }
                    items.push(Item::IncludeDir(dir));
                    handled = true;
                }
                break;
            }
        }
        if handled {
            continue;
        }
        if l.starts_with("@include") || l.starts_with("#include") {
            return Err(at("only includedir is supported".to_string()));
        }
        if l.starts_with('#') {
            continue;
        }
        if l.starts_with('@') {
            return Err(at("unsupported directive".to_string()));
        }
        if let Some(rest) = l.strip_prefix("Defaults") {
            if rest.starts_with(char::is_whitespace) {
                items.extend(parse_defaults(rest.trim()).map_err(&at)?);
                continue;
            }
            if rest.starts_with([':', '@', '!', '>']) {
                return Err(at("scoped Defaults are not supported".to_string()));
            }
        }
        items.push(Item::Rule(parse_rule(l).map_err(&at)?));
    }
    Ok(items)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub secure_path: Option<String>,
    pub timestamp_timeout_min: u64,
    pub rules: Vec<Rule>,
}

pub struct Identity<'a> {
    pub name: &'a str,
    pub groups: &'a [String],
}

#[derive(Debug, PartialEq, Eq)]
pub struct Decision {
    pub nopasswd: bool,
}

impl Config {
    pub fn from_items(items: Vec<Item>) -> Config {
        let mut c = Config {
            secure_path: None,
            timestamp_timeout_min: DEFAULT_TIMEOUT_MIN,
            rules: Vec::new(),
        };
        for it in items {
            match it {
                Item::Setting(Setting::SecurePath(p)) => c.secure_path = Some(p),
                Item::Setting(Setting::TimestampTimeout(n)) => c.timestamp_timeout_min = n,
                Item::Setting(Setting::Ignored) => {}
                Item::Rule(r) => c.rules.push(r),
                Item::IncludeDir(_) => {}
            }
        }
        c
    }

    pub fn from_text(text: &str) -> Result<Config, String> {
        Ok(Config::from_items(parse_items(text, "sudoers")?))
    }

    fn rule_applies(rule: &Rule, id: &Identity, host: &str) -> bool {
        let host_ok = rule.host == "ALL" || rule.host.eq_ignore_ascii_case(host);
        host_ok
            && rule.who.iter().any(|w| match w {
                Who::All => true,
                Who::User(u) => u == id.name,
                Who::Group(g) => id.groups.iter().any(|x| x == g),
            })
    }

    fn runas_ok(r: &RunAs, target: &str) -> bool {
        match r {
            RunAs::All => true,
            RunAs::Users(v) => v.iter().any(|u| u == target),
        }
    }

    fn cmd_ok(m: &CmdMatch, cmd: &str, args: &[String]) -> bool {
        match m {
            CmdMatch::All => true,
            CmdMatch::Path { path, args: am } => {
                path == cmd
                    && match am {
                        ArgMatch::Any => true,
                        ArgMatch::NoArgs => args.is_empty(),
                        ArgMatch::Exact(s) => args.join(" ") == *s,
                    }
            }
        }
    }

    /// May `id` run `cmd args` as `runas`? The last matching rule decides.
    pub fn authorize(
        &self,
        id: &Identity,
        host: &str,
        runas: &str,
        cmd: &str,
        args: &[String],
    ) -> Option<Decision> {
        let mut result = None;
        for rule in &self.rules {
            if !Config::rule_applies(rule, id, host) {
                continue;
            }
            for spec in &rule.specs {
                if Config::runas_ok(&spec.runas, runas) && Config::cmd_ok(&spec.cmd, cmd, args) {
                    result = Some(Decision {
                        nopasswd: spec.nopasswd,
                    });
                }
            }
        }
        result
    }

    pub fn has_any_rule(&self, id: &Identity, host: &str) -> bool {
        self.rules.iter().any(|r| Config::rule_applies(r, id, host))
    }

    /// True when the user has rules and none of them asks for a password.
    pub fn all_nopasswd(&self, id: &Identity, host: &str) -> bool {
        let mut any = false;
        for rule in self
            .rules
            .iter()
            .filter(|r| Config::rule_applies(r, id, host))
        {
            for spec in &rule.specs {
                any = true;
                if !spec.nopasswd {
                    return false;
                }
            }
        }
        any
    }

    /// Human-readable lines for `sudo -l`.
    pub fn list(&self, id: &Identity, host: &str) -> Vec<String> {
        let mut out = Vec::new();
        for rule in self
            .rules
            .iter()
            .filter(|r| Config::rule_applies(r, id, host))
        {
            for spec in &rule.specs {
                let runas = match &spec.runas {
                    RunAs::All => "ALL".to_string(),
                    RunAs::Users(v) => v.join(", "),
                };
                let tag = if spec.nopasswd { "NOPASSWD: " } else { "" };
                let cmd = match &spec.cmd {
                    CmdMatch::All => "ALL".to_string(),
                    CmdMatch::Path { path, args } => match args {
                        ArgMatch::Any => path.clone(),
                        ArgMatch::NoArgs => format!("{path} \"\""),
                        ArgMatch::Exact(a) => format!("{path} {a}"),
                    },
                };
                out.push(format!("({runas}) {tag}{cmd}"));
            }
        }
        out
    }
}

fn unsafe_file(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{}: {}", path.display(), why),
    )
}

/// Read a sudoers file. With `strict`, it must be a regular file owned by root that
/// nobody else can write, and symlinks are refused.
pub fn read_checked(path: &Path, strict: bool) -> io::Result<String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(unsafe_file(path, "not a regular file"));
    }
    if strict {
        if md.uid() != 0 {
            return Err(unsafe_file(path, "not owned by root"));
        }
        if md.mode() & 0o022 != 0 {
            return Err(unsafe_file(path, "writable by group or others"));
        }
    }
    let mut data = Vec::new();
    let mut limited = f.take(MAX_FILE + 1);
    limited.read_to_end(&mut data)?;
    if data.len() as u64 > MAX_FILE {
        return Err(unsafe_file(path, "file too large"));
    }
    String::from_utf8(data).map_err(|_| unsafe_file(path, "not valid UTF-8"))
}

fn list_dir(dir: &Path, strict: bool) -> Result<Vec<PathBuf>, String> {
    let md = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    if !md.is_dir() {
        return Err(format!("{}: not a directory", dir.display()));
    }
    if strict && (md.uid() != 0 || md.mode() & 0o022 != 0) {
        return Err(format!(
            "{}: unsafe ownership or permissions",
            dir.display()
        ));
    }
    let mut files = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // Same convention as sudo: names with a dot or a trailing tilde are skipped.
        if name.contains('.') || name.ends_with('~') {
            continue;
        }
        files.push(entry.path());
    }
    files.sort();
    Ok(files)
}

/// Load `path` and everything it includes. Any problem is an error.
pub fn load_from(path: &Path, strict: bool) -> Result<Config, String> {
    let text = read_checked(path, strict).map_err(|e| e.to_string())?;
    let top = parse_items(&text, &path.display().to_string())?;
    let mut items = Vec::new();
    for it in top {
        match it {
            Item::IncludeDir(dir) => {
                for f in list_dir(Path::new(&dir), strict)? {
                    let label = f.display().to_string();
                    let t = read_checked(&f, strict).map_err(|e| e.to_string())?;
                    for sub in parse_items(&t, &label)? {
                        if matches!(sub, Item::IncludeDir(_)) {
                            return Err(format!("{label}: nested includes are not supported"));
                        }
                        items.push(sub);
                    }
                }
            }
            other => items.push(other),
        }
    }
    Ok(Config::from_items(items))
}

pub fn load_system() -> Result<Config, String> {
    load_from(Path::new(SUDOERS_PATH), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEBIAN: &str = "Defaults\tenv_reset\n\
        Defaults\tmail_badpass\n\
        Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n\
        root\tALL=(ALL:ALL) ALL\n\
        %sudo\tALL=(ALL:ALL) ALL\n\
        # comment\n\
        @includedir /etc/sudoers.d\n";

    fn id<'a>(name: &'a str, groups: &'a [String]) -> Identity<'a> {
        Identity { name, groups }
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn stock_file_parses() {
        let items = parse_items(DEBIAN, "t").unwrap();
        assert!(items.contains(&Item::IncludeDir("/etc/sudoers.d".to_string())));
        let c = Config::from_items(items);
        assert_eq!(c.rules.len(), 2);
        assert!(c
            .secure_path
            .as_deref()
            .unwrap()
            .starts_with("/usr/local/sbin"));
        assert_eq!(c.timestamp_timeout_min, 15);
    }

    #[test]
    fn group_rule_authorizes_members_only() {
        let c = Config::from_text(DEBIAN).unwrap();
        let sudo = vec!["sudo".to_string()];
        let none: Vec<String> = Vec::new();
        assert!(c
            .authorize(
                &id("alice", &sudo),
                "h",
                "root",
                "/usr/bin/apt",
                &args(&["update"])
            )
            .is_some());
        assert!(c
            .authorize(&id("bob", &none), "h", "root", "/usr/bin/apt", &args(&[]))
            .is_none());
        assert!(c
            .authorize(&id("root", &none), "h", "bob", "/bin/sh", &args(&[]))
            .is_some());
    }

    #[test]
    fn exact_arguments_and_runas() {
        let c = Config::from_text(
            "alice ALL=(root) /usr/bin/apt update, /usr/bin/systemctl \"\"\n\
             bob ALL=(alice) NOPASSWD: /bin/ls\n",
        )
        .unwrap();
        let none: Vec<String> = Vec::new();
        let a = id("alice", &none);
        assert!(c
            .authorize(&a, "h", "root", "/usr/bin/apt", &args(&["update"]))
            .is_some());
        assert!(c
            .authorize(&a, "h", "root", "/usr/bin/apt", &args(&["upgrade"]))
            .is_none());
        assert!(c
            .authorize(&a, "h", "root", "/usr/bin/apt", &args(&[]))
            .is_none());
        assert!(c
            .authorize(&a, "h", "root", "/usr/bin/systemctl", &args(&[]))
            .is_some());
        assert!(c
            .authorize(&a, "h", "root", "/usr/bin/systemctl", &args(&["stop"]))
            .is_none());
        assert!(c
            .authorize(&a, "h", "bob", "/usr/bin/apt", &args(&["update"]))
            .is_none());
        let b = id("bob", &none);
        let d = c
            .authorize(&b, "h", "alice", "/bin/ls", &args(&["-l"]))
            .unwrap();
        assert!(d.nopasswd);
        assert!(c
            .authorize(&b, "h", "root", "/bin/ls", &args(&[]))
            .is_none());
    }

    #[test]
    fn last_match_wins_for_password_tag() {
        let c = Config::from_text("%wheel ALL=(ALL) NOPASSWD: ALL\nalice ALL=(ALL) PASSWD: ALL\n")
            .unwrap();
        let g = vec!["wheel".to_string()];
        let d = c
            .authorize(&id("alice", &g), "h", "root", "/bin/x", &args(&[]))
            .unwrap();
        assert!(!d.nopasswd);
        let d = c
            .authorize(&id("carol", &g), "h", "root", "/bin/x", &args(&[]))
            .unwrap();
        assert!(d.nopasswd);
    }

    #[test]
    fn runas_and_tags_persist_across_commas() {
        let c =
            Config::from_text("alice ALL=(bob) NOPASSWD: /bin/a, (carol) PASSWD: /bin/b, /bin/c\n")
                .unwrap();
        let none: Vec<String> = Vec::new();
        let a = id("alice", &none);
        assert!(
            c.authorize(&a, "h", "bob", "/bin/a", &args(&[]))
                .unwrap()
                .nopasswd
        );
        assert!(c.authorize(&a, "h", "bob", "/bin/b", &args(&[])).is_none());
        assert!(
            !c.authorize(&a, "h", "carol", "/bin/b", &args(&[]))
                .unwrap()
                .nopasswd
        );
        assert!(
            !c.authorize(&a, "h", "carol", "/bin/c", &args(&[]))
                .unwrap()
                .nopasswd
        );
    }

    #[test]
    fn host_matching() {
        let c = Config::from_text("alice kyanite = (ALL) ALL\n").unwrap();
        let none: Vec<String> = Vec::new();
        assert!(c
            .authorize(&id("alice", &none), "kyanite", "root", "/bin/x", &args(&[]))
            .is_some());
        assert!(c
            .authorize(&id("alice", &none), "other", "root", "/bin/x", &args(&[]))
            .is_none());
    }

    #[test]
    fn unsupported_constructs_are_errors() {
        let bad = [
            "User_Alias ADMINS = alice\n",
            "Cmnd_Alias LS = /bin/ls\n",
            "alice ALL=(ALL) !/bin/su\n",
            "alice ALL=(ALL) /bin/ls *\n",
            "alice ALL=(ALL) /usr/bin/*\n",
            "alice ALL=(ALL) NOEXEC: ALL\n",
            "alice ALL=(ALL) SETENV: ALL\n",
            "alice ALL=(ALL) ls\n",
            "alice ALL=(ALL) sha224:abcd /bin/ls\n",
            "Defaults env_keep += \"HOME\"\n",
            "Defaults !env_reset\n",
            "Defaults:alice !authenticate\n",
            "Defaults timestamp_timeout=-1\n",
            "@include /etc/other\n",
            "alice, bob ALL, ALL = ALL\n",
            "alice ALL=(ALL) /bin/ls \\n\n",
            "!alice ALL=(ALL) ALL\n",
            "alice ALL=(!root) ALL\n",
            "alice\n",
            "alice ALL=\n",
        ];
        for b in bad {
            assert!(parse_items(b, "t").is_err(), "should be rejected: {b:?}");
        }
    }

    #[test]
    fn line_continuation_and_comments() {
        let c = Config::from_text("# hi\nalice ALL=(ALL) \\\n  /bin/a, \\\n  /bin/b\n").unwrap();
        assert_eq!(c.rules[0].specs.len(), 2);
    }

    #[test]
    fn listing() {
        let c =
            Config::from_text("alice ALL=(ALL:ALL) NOPASSWD: /usr/bin/apt update, ALL\n").unwrap();
        let none: Vec<String> = Vec::new();
        let l = c.list(&id("alice", &none), "h");
        assert_eq!(
            l,
            vec!["(ALL) NOPASSWD: /usr/bin/apt update", "(ALL) NOPASSWD: ALL"]
        );
        assert!(c.all_nopasswd(&id("alice", &none), "h"));
        assert!(!c.all_nopasswd(&id("bob", &none), "h"));
    }

    #[test]
    fn timestamp_timeout_setting() {
        let c = Config::from_text("Defaults timestamp_timeout=5\nDefaults timestamp_timeout=0\n")
            .unwrap();
        assert_eq!(c.timestamp_timeout_min, 0);
    }
}
