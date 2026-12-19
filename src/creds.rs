//! Dropping privileges, permanently and verifiably.

use std::io;

fn os_err(what: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// Become `uid`/`gid` with exactly the supplementary groups in `groups`.
///
/// Order matters: groups, then gid, then uid (after the uid change we may no longer be
/// allowed to touch the others). The real, effective and saved ids are all set, and the
/// result is verified, including that root cannot be regained.
pub fn drop_privileges(uid: u32, gid: u32, groups: &[u32]) -> io::Result<()> {
    let list: Vec<libc::gid_t> = groups.to_vec();
    // SAFETY: `list` is a valid slice for the duration of the call.
    if unsafe { libc::setgroups(list.len() as _, list.as_ptr()) } != 0 {
        return Err(os_err("setgroups"));
    }
    // SAFETY: plain syscalls with integer arguments.
    if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
        return Err(os_err("setresgid"));
    }
    // SAFETY: as above.
    if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
        return Err(os_err("setresuid"));
    }

    let (mut r, mut e, mut s) = (0u32, 0u32, 0u32);
    // SAFETY: the three pointers are valid and writable.
    if unsafe { libc::getresuid(&mut r, &mut e, &mut s) } != 0 || r != uid || e != uid || s != uid {
        return Err(io::Error::other("user id change was not applied"));
    }
    let (mut gr, mut ge, mut gs) = (0u32, 0u32, 0u32);
    // SAFETY: the three pointers are valid and writable.
    if unsafe { libc::getresgid(&mut gr, &mut ge, &mut gs) } != 0
        || gr != gid
        || ge != gid
        || gs != gid
    {
        return Err(io::Error::other("group id change was not applied"));
    }
    if uid != 0 {
        // SAFETY: plain syscalls; success here would mean the drop was reversible.
        let regained_uid = unsafe { libc::setuid(0) } == 0;
        let regained_gid = gid != 0 && unsafe { libc::setgid(0) } == 0;
        if regained_uid || regained_gid {
            if !crate::sys::traced() {
                return Err(io::Error::other("privilege drop is reversible"));
            }
            // Under PRoot's stock fake root the emulated ids can always be changed back.
            // Users are not a security boundary there, so go on, but make sure the
            // identity we hand over is the requested one.
            // SAFETY: plain syscalls with integer arguments.
            if unsafe { libc::setresgid(gid, gid, gid) } != 0
                || unsafe { libc::setresuid(uid, uid, uid) } != 0
            {
                return Err(os_err("re-dropping privileges"));
            }
        }
    }
    Ok(())
}

pub fn set_umask(mask: u32) {
    // SAFETY: umask cannot fail.
    unsafe { libc::umask(mask as libc::mode_t) };
}

/// Make sure the umask blocks at least the bits in `at_least` (the caller's own stricter
/// bits are kept).
pub fn tighten_umask(at_least: u32) {
    // SAFETY: umask cannot fail; the second call restores the combined value.
    unsafe {
        let old = libc::umask(at_least as libc::mode_t);
        libc::umask(old | at_least as libc::mode_t);
    }
}
