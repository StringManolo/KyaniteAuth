//! Locating the command to run. The caller's PATH is never used: only the directories of
//! `secure_path` (or the built-in default) are searched.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn is_executable_file(p: &str) -> bool {
    match fs::metadata(p) {
        Ok(m) => m.is_file() && m.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

/// Turn the command word into the path that will be matched against sudoers and executed.
///
/// * contains `/`: used as given (relative paths are joined to `cwd`, not normalized)
/// * otherwise: first executable match in `search_path`
pub fn resolve(cmd: &str, search_path: &str, cwd: &Path) -> Option<String> {
    if cmd.is_empty() {
        return None;
    }
    if cmd.contains('/') {
        let cand = if cmd.starts_with('/') {
            cmd.to_string()
        } else {
            cwd.join(cmd).to_string_lossy().into_owned()
        };
        return if is_executable_file(&cand) {
            Some(cand)
        } else {
            None
        };
    }
    for dir in search_path.split(':') {
        if !dir.starts_with('/') {
            continue;
        }
        let cand = format!("{}/{}", dir.trim_end_matches('/'), cmd);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    #[test]
    fn resolution() {
        let dir = std::env::temp_dir().join(format!("kyauth-path-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("tool");
        File::create(&exe).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        let plain = dir.join("data");
        File::create(&plain).unwrap();
        fs::set_permissions(&plain, fs::Permissions::from_mode(0o644)).unwrap();

        let sp = format!("relative/dir::{}", dir.display());
        let found = resolve("tool", &sp, Path::new("/")).unwrap();
        assert_eq!(found, exe.to_string_lossy());
        assert!(resolve("data", &sp, Path::new("/")).is_none());
        assert!(resolve("missing", &sp, Path::new("/")).is_none());
        assert!(resolve("", &sp, Path::new("/")).is_none());
        // slash in the word: not searched
        assert_eq!(
            resolve(exe.to_str().unwrap(), "", Path::new("/")).unwrap(),
            exe.to_string_lossy()
        );
        // relative path with slash joins the working directory
        assert_eq!(
            resolve("./tool", "", &dir).unwrap(),
            dir.join("./tool").to_string_lossy()
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
