# KyaniteAuth

Minimal, auditable `login`, `su`, `sudo`, `visudo`, `passwd` and the account tools (`useradd`, `usermod`,
`userdel`, `groupadd`, `groupdel`, `chpasswd`) for [Kyanite](https://github.com/StringManolo/Kyanite).

* **Small.** Plain Rust, `libc` as the only dependency, no PAM.
* **Traditional.** Same commands, same files, same prompts as any Linux system:
  `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/shells`, `/etc/sudoers`, `su -`, `sudo -i`, `visudo`.
* **Static.** musl, built for `x86_64`, `aarch64` and `armv7`, published as signed release assets.
* **Fail closed.** Unknown hash schemes, unsafe file permissions, a sudoers line it does not fully understand:
  refuse, never guess.

## Status

| Program | Status | Installed as |
|---|---|---|
| `su` | 0.1 | setuid root (`4755`) |
| `login` | 0.1 | `0755`, started by root (init / getty) |
| `sudo` | 0.2 | setuid root (`4755`) |
| `visudo` | 0.2 | `0755`, run by root |
| `passwd` | 0.3 | setuid root (`4755`) |
| `kyanite-account` (`adduser`, `useradd`, `usermod`, `userdel`, `groupadd`, `groupdel`, `chpasswd`) | 0.3 | `0755`, root only; the names are symlinks in `/usr/sbin` |
| `kyanite-firstrun` | 0.3 | `0755`, started by init when there is no regular user yet |

> This code has **not been audited**. Read `SECURITY.md`, run the tests, and try the setuid and login
> flows in a VM before trusting it.

## `su [options] [-] [user [arg...]]`

`-`/`-l` login shell with a clean environment, `-c CMD`, `-s SHELL`, `-m`/`-p` preserve the environment.
Options may come before or after the user name.

* Root becomes anyone without a password. Everybody else gives the **target** user's password
  (3 tries, 2 s delay after each failure, 60 s timeout).
* Unprivileged callers can only reach accounts whose shell is listed in `/etc/shells`.
* Expired accounts or passwords are refused (use `passwd`/`chage` as root).
* `su -c CMD` to a different user runs the command in a new session (no TIOCSTI injection into your terminal);
  signals are forwarded and the exit status is relayed.
* The environment is filtered: `LD_*`, `BASH_ENV`, `IFS`, ... are never forwarded.

## `login [-p] [-h host] [-f] [user]`

Prompts for user and password, checks `/etc/nologin`, takes ownership of the terminal, builds a clean environment,
drops privileges (verified irreversible) and `exec`s the shell (`-l` is added for Brush and Bash, like Kyanite's
init does). `-f` skips the password and is only accepted for root (autologin on live images and PRoot).

## `sudo`

```
sudo [-n] [-u user] command [argument...]
sudo [-n] [-u user] -i | -s [command [argument...]]
sudo -l | -v | -k | -h | -V
```

* The invoking user authenticates with **their own** password; nothing to enter if they are root, if they stay
  themselves, or if the matching rule is `NOPASSWD:`. A user without any rule still has to enter a password
  before being told no.
* The password is cached per terminal session for `timestamp_timeout` minutes (default 15). The cache is bound
  to the session, the start time of its leader and the terminal, lives in `/run/kyanite-auth/ts` (root only) and is
  never used when the session cannot be established.
* The command is looked up **only** in `secure_path` (built-in default if unset), never in the caller's `PATH`.
  The environment is rebuilt: `TERM`, `LANG`, `LC_*` (when harmless), `HOME`/`USER`/`LOGNAME`/`SHELL` of the target,
  `PATH`, and `SUDO_USER`, `SUDO_UID`, `SUDO_GID`, `SUDO_COMMAND`.
* The command replaces the `sudo` process: signals, `Ctrl-C` and job control reach it directly.
* Not supported, and rejected with an error: `-E`, `-S`, `-e` (sudoedit), `-g`, `-A`, `-b`, `-C`, `-r`, `-t`, `-T`, ...

### Supported `sudoers` subset

```
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults timestamp_timeout=15                 # minutes, 0 = always ask
Defaults env_reset, mail_badpass, use_pty, lecture   # accepted, no effect (see SECURITY.md)

alice    ALL=(ALL:ALL) ALL                    # user, %group or ALL; host is ALL or this host
%sudo    ALL=(ALL) NOPASSWD: /usr/bin/apt update, PASSWD: /usr/bin/apt upgrade
bob      ALL=(root) /usr/bin/systemctl restart nginx, /usr/bin/tail /var/log/syslog
carol    ALL=(dave) /usr/bin/id ""            # "" = no arguments allowed

@includedir /etc/sudoers.d                    # files without a dot in their name
```

* Commands are `ALL` or an absolute path. Arguments, if given, must match **exactly** (no wildcards).
  A command with no arguments listed accepts any arguments.
* The run-as part and the `NOPASSWD:`/`PASSWD:` tag apply to the following commands until changed.
* The last matching rule wins.
* **Anything else is an error and `sudo` refuses to run**: aliases, `!` negation, wildcards, digests, other tags
  (`NOEXEC`, `SETENV`, ...), other `Defaults` (including `env_keep` and scoped `Defaults:user`), `@include`,
  nested includes, commas inside arguments.
* Files must be owned by root and not writable by group/others; symlinks are refused.

### `visudo [-c] [-f file]`

Edits a copy (`FILE.tmp`, created exclusively) with `$VISUAL`, `$EDITOR`, or `kvi`/`vi`, and installs it (mode `0440`,
root) only if the whole configuration still parses. An invalid file is never saved. `-c` checks without editing.

## `passwd [user]`

Changes your password: asks for the current one (3 tries), then the new one twice. New passwords of ordinary
users must have at least 8 characters and differ from the user name; root is not held to that. Hashes are always
SHA-512 with 100000 rounds and a random 16-character salt, generated and verified by this code, so every
account it writes can log in (this is why the account tools are here and not taken from elsewhere: a tool that
writes yescrypt or DES would lock the user out).
`passwd USER` is root only; `passwd -l|-u USER` locks or unlocks (root only; unlocking never leaves an empty password).
Expired passwords can be changed (that is how they get fixed), locked accounts cannot.

## Account tools (root only)

One binary, `kyanite-account`, called through the usual names (symlinks in `/usr/sbin`) or as
`kyanite-account TOOL ...`. All of them take `-R DIR` to work on a system mounted elsewhere (the installer uses it).

```
useradd [-m] [-d HOME] [-s SHELL] [-c COMMENT] [-u UID] [-g GROUP] [-G G1,G2] [-N] [-p HASH] [-k SKEL] USER
usermod [-aG G1,G2] [-s SHELL] [-c COMMENT] [-d HOME] [-L | -U] USER
userdel [-r] USER            groupadd [-g GID] GROUP        groupdel GROUP
echo 'alice:new password' | chpasswd [-e]      # -e: the second field is already a hash
```

* Default: a private group named like the user, uid/gid from 1000, shell `/bin/brush`, home `/home/USER` (only
  created with `-m`, mode `0700`, filled from `/etc/skel`), password locked until one is set.
* Files are edited under the same lock shadow-utils uses (`/etc/.pwd.lock`) and replaced atomically, keeping their
  owner and mode; unknown lines and comments are preserved.
* `userdel` refuses uid 0; `-r` refuses anything that does not look like a real home directory.

## First start: the first user

When the system has no regular user (uid 1000-59999) and a terminal, init starts `kyanite-firstrun`: user name,
password twice, account created in the `sudo` group, root stays locked.
Under PRoot it also stores the name in `/etc/kyanite/autologin`, so the next sessions start without a prompt
(`sudo` still asks for the password); an empty user name there means "stay root, as before".
On installed PCs the installer creates the user (or, in automatic mode, `kyanite.user=` plus `kyanite.passhash=`);
if that is skipped, the first boot asks. `/etc/kyanite/no-firstrun` turns the assistant off.

## Account files expected in the image

| File | Mode | Notes |
|---|---|---|
| `/etc/passwd` | `0644 root:root` | |
| `/etc/group` | `0644 root:root` | create a `sudo` group |
| `/etc/shadow` | `0640` or `0600`, owner root | **hashes must be `$6$` (SHA-512), `$5$` or bcrypt**; last-change day must not be 0 |
| `/etc/shells` | `0644 root:root` | list `/bin/brush` |
| `/etc/sudoers` | `0440 root:root` | see `examples/sudoers` |
| `/etc/skel` | directory | dotfiles copied into new homes (`useradd -m`) |

Files owned by someone other than root, or writable by group/other (shadow: readable by other), are refused.
Yescrypt (`$y$`) is **not** supported by musl's `crypt()`: configure the tool that creates hashes for SHA-512.

## Build and test

```sh
rustup target add x86_64-unknown-linux-musl
cargo generate-lockfile          # once; commit Cargo.lock (and again whenever `version` changes)
cargo fmt && cargo clippy --target x86_64-unknown-linux-musl --all-targets -- -D warnings
cargo test --target x86_64-unknown-linux-musl -- --test-threads=1
cargo build --release --target x86_64-unknown-linux-musl
```

`--test-threads=1` because musl's `crypt()` keeps its result in a static buffer.

## Releases

Push a tag `vX.Y.Z` that matches `Cargo.toml`. The `Release` workflow builds the three targets and uploads, per target:

```
kyanite-auth-X.Y.Z-<target>.tar.gz
kyanite-auth-X.Y.Z-<target>.tar.gz.sha256
kyanite-auth-X.Y.Z-<target>.tar.gz.sha256.sig     # ed25519 over the .sha256 file
```

The tarball contains `usr/bin/{su,login,sudo,visudo,passwd,kyanite-account,kyanite-firstrun}`, the symlinks in
`usr/sbin`, and `usr/share/doc/kyanite-auth/` with a `MANIFEST` (`mode sha256 path`) and the example `sudoers`. How to consume it from Kyanite's workflow, including a
pitfall with `chown` and setuid bits: `docs/INTEGRATION.md`.

## Roadmap

1. 0.1 `login`, `su`, shared library
2. 0.2 `sudo`, `visudo`, strict sudoers subset
3. 0.3 `passwd`, account tools, first-user assistant (this release)
4. Kyanite side (patches shipped separately): init starts `login` and the assistant, installer creates the first user,
   account files in the base image, kpkg keeps the setuid bit of these files, init restores it at boot
5. Later: `chage`, `chsh`, `gpasswd`, a password-change dialog in `su`/`login`, `sudo -g`

### PRoot note

Inside PRoot users are **not** a security boundary (see Kyanite's `SECURITY.md`): they give identity, ownership and
`su`/`sudo` workflows, not isolation. With the fork's normal `fake_id0` every file of the root filesystem belongs to
the same Android user, so any process can read `/etc/shadow` or `chmod u+s` its own program and obtain the emulated
root. Do not keep secrets in a PRoot rootfs on the expectation that another "user" cannot read them.

What does work: the setuid bit of `su`, `sudo` and `passwd` is honoured by `fake_id0` (the real uid is preserved, the
effective one becomes 0), so the three programs behave as on a real system. A `tar` run without privileges drops
that bit when the rootfs is unpacked; init puts it back at every start, on those three files only
(`/etc/kyanite/no-setuid-fix` turns that off).

## License

MIT, see `LICENSE`.
