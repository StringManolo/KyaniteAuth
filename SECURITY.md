# Security

## Scope and threat model

KyaniteAuth defends the boundary between local users on a **real Linux kernel** (PC images,
live ISOs). The set of attackers considered: an unprivileged local user trying to gain root or another
account through `su`, `login` or their inputs (arguments, environment, file descriptors, signals, terminal, files).

Out of scope: a compromised kernel, physical access, root-owned misconfiguration, and PRoot, where the
kernel does not enforce any of this (PRoot is not a sandbox).

## What the code does about it

* Runs first thing in `main`: descriptors 0-2 are guaranteed open, every other descriptor is closed, signal
  handlers and masks are reset, core dumps and ptrace attach are disabled.
* The caller's environment is captured once and then only filtered or replaced, never trusted. `TERM` and locale
  variables are kept only if they cannot be turned into file paths.
* Password handling: no echo, no signal can leave the terminal in a bad state, fixed buffer that is zeroed on drop,
  over-long input is rejected instead of truncated, 60 s timeout.
* Hashes: only SHA-512, SHA-256 and bcrypt are accepted; empty, locked (`!`, `*`) and unknown schemes never match.
  Unknown users and locked accounts take the same time as real verifications. Comparisons are constant time.
* Account files are refused if not owned by root or if group/other can write them (shadow: or other can read it).
* Privileges are dropped with `setgroups` + `setresgid` + `setresuid`, then verified, including that root cannot
  be regained.
* `su -c` to a different user runs in a new session, so the command cannot inject keystrokes into the caller's
  terminal (TIOCSTI).
* Log messages are stripped of control characters before they reach syslog or `/var/log/auth.log`.
* Release builds use `panic = "abort"` and `overflow-checks`; there is one dependency, `libc`.
* `login` is not setuid and refuses to run unless started by root, so `-f` cannot be abused.

## Known limitations (read before deploying)

1. **Not audited, and not yet exercised.** Treat 0.1 as a reviewed draft. Run the tests, review the code (it is small), and try the flows in a VM.
2. **TIOCSTI in interactive sessions.** Only `su -c` is isolated. For plain `su user` the kernel setting
   `dev.tty.legacy_tiocsti` must be `0` (the sysctl exists since Linux 6.2; whether it defaults to 0 depends on the
   kernel config, so Kyanite images must set it explicitly at boot).
3. **No PAM features:** no `pam_faillock` (only a 2 s delay and 3 tries per invocation), no `pam_limits`, no `pam_env`,
   no utmp/wtmp/lastlog.
4. **No password-change dialog.** Expired / "must change" passwords are refused instead of prompting.
5. **No yescrypt** (musl `crypt()` does not support it). Choose SHA-512 with a high round count when creating hashes.
6. **Non-PIE static binaries**, matching Kyanite's other components so they work under PRoot. On PC images a
   static-PIE build (ASLR) is preferable and should be evaluated.
7. **Logs:** with no syslog daemon the events go to `/var/log/auth.log`, which is never rotated.

## Reporting

Open a private security advisory on the GitHub repository.
