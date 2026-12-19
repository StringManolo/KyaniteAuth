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
* Release builds use `panic = "abort"` and `overflow-checks`; there is one dependency, `libc`. musl's `crypt()` uses a
  static buffer, so the programs stay single-threaded and the tests run with `--test-threads=1`.
* `login` is not setuid and refuses to run unless started by root, so `-f` cannot be abused.
* `sudo`: the command is searched only in `secure_path`, never in the caller's `PATH`; the sudoers file is a strict
  subset parsed fail-closed (anything unknown is an error), must be root-owned and not group/other writable,
  and symlinked or oversized files are refused; the password cache is bound to session id + start time of the
  session leader + terminal, uses CLOCK_BOOTTIME, lives in a root-only directory under `/run`, and is simply not used when
  the session cannot be identified; privileges are dropped in the same verified way as in `su`.
* `visudo` never installs a file that this crate's parser rejects, and edits a copy created exclusively.
* `passwd` (setuid) asks for the current password before anything else, rejects short or user-name passwords for
  ordinary users, and writes `/etc/shadow` atomically under the shadow-utils lock. New hashes are SHA-512 with
  100000 rounds and a random salt from `/dev/urandom`, verified right after being produced.
* The account tools run as root only (they are not setuid), refuse `:` and line breaks in every field, refuse to
  delete uid 0, never unlock into an empty password, and `userdel -r` refuses paths that are not plain home directories.

## Known limitations (read before deploying)

1. **Not audited.** Treat 0.x as a reviewed draft. Run the tests, review the code (it is small), and try the flows in a VM.
2. **TIOCSTI in interactive sessions.** Only `su -c` is isolated, and `sudo` has no pty at all (the command
   replaces the sudo process). For plain `su user` the kernel setting
   `dev.tty.legacy_tiocsti` must be `0` (the sysctl exists since Linux 6.2; whether it defaults to 0 depends on the
   kernel config, so Kyanite images must set it explicitly at boot).
3. **No PAM features:** no `pam_faillock` (only a 2 s delay and 3 tries per invocation), no `pam_limits`, no `pam_env`,
   no utmp/wtmp/lastlog.
4. **No password-change dialog.** Expired / "must change" passwords are refused instead of prompting.
5. **No yescrypt** (musl `crypt()` does not support it). Choose SHA-512 with a high round count when creating hashes.
6. **Non-PIE static binaries**, matching Kyanite's other components so they work under PRoot. On PC images a
   static-PIE build (ASLR) is preferable and should be evaluated.
7. **sudo specifics.** No `sudoedit`, `-E`, `-S`, `-g`; `env_keep` does not exist, so variables such as
   `EDITOR` or proxy settings never reach the command; `use_pty`/`env_reset`/`mail_badpass`/`lecture` are accepted
   but have no effect (the environment is always reset; there is no pty and no mail). Rules match the command by its
   path string, exactly: a symlink to an allowed program is a different path and is not allowed; arguments are
   matched exactly (no wildcards); `ALL` for a user means no restriction at all, as in sudo. Without a controlling
   terminal and a readable `/proc/<sid>/stat` nothing is cached and the password is asked every time.
8. **Accounts.** There is no password history, no `chage`/`chsh`/`gpasswd`, and no `/etc/gshadow`; `passwd` has no
   rate limit beyond 3 tries per run. `kyanite-firstrun --autologin` (PRoot) and `/etc/kyanite/autologin` give
   a passwordless login on the console: the live ISO uses it for root, an installed PC never has it unless the
   administrator creates the file.
9. **PRoot.** See the README: nothing separates users there. Under a tracer (PRoot, strace) the check that a
   privilege drop cannot be undone is relaxed, because the stock fake root always allows it; the identity is
   still set to the requested one. On a real kernel the check is fatal.
10. **Logs:** with no syslog daemon the events go to `/var/log/auth.log`, which is never rotated.

## Reporting

Open a private security advisory on the GitHub repository.
