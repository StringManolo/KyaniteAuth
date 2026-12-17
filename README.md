# KyaniteAuth

Minimal, auditable `login`, `su` and (soon) `sudo` for [Kyanite](https://github.com/StringManolo/Kyanite).

* **Small.** Plain Rust, `libc` as the only dependency, no PAM. Target: a few thousand lines in total.
* **Traditional.** Same commands, same files, same prompts as any Linux system:
  `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/shells`, `su -`, `su -c`, `login`.
* **Static.** musl, built for `x86_64`, `aarch64` and `armv7`, published as release assets.
* **Fail closed.** Unknown hash schemes, unsafe file permissions, malformed input: refuse.

## Status

| Program | Status | Installed as |
|---|---|---|
| `su` | implemented (0.1) | setuid root (`4755`) |
| `login` | implemented (0.1) | `0755`, started by root (init / getty) |
| `sudo`, `visudo` | planned (0.2) | `sudo` setuid root |
| `passwd`, `useradd`, ... | not in this repo: use [uutils/shadow](https://github.com/uutils/shadow-rs) | `passwd` setuid root |

## Behaviour

### `su [options] [-] [user [arg...]]`

`-`/`-l` login shell with a clean environment, `-c CMD`, `-s SHELL`, `-m`/`-p` preserve the
environment. Options may come before or after the user name.

* Root becomes anyone without a password. Everybody else must give the **target** user's password
  (3 tries, 2 s delay after each failure, 60 s timeout).
* Unprivileged callers can only reach accounts whose shell is listed in `/etc/shells`.
* Expired accounts or passwords are refused (there is no "change it now" dialog; use `passwd`/`chage` as root).
* `su -c CMD` to a different user runs the command in a new session (no TIOCSTI injection into your terminal);
  signals are forwarded and the exit status is relayed.
* The environment is filtered (`LD_*`, `BASH_ENV`, `IFS`, ... are never forwarded; `TERM`/`LANG`/`LC_*` are
  only kept when they cannot name a file).

### `login [-p] [-h host] [-f] [user]`

Prompts for user and password, checks `/etc/nologin`, takes ownership of the terminal, builds a clean
environment, drops privileges (`setgroups`, `setresgid`, `setresuid`, verified irreversible) and `exec`s the shell
(`-l` is added for Brush and Bash, like Kyanite's init does). `-f` skips the password and is only accepted for root
(autologin on live images and PRoot).

## Account files expected in the image

| File | Mode | Notes |
|---|---|---|
| `/etc/passwd` | `0644 root:root` | |
| `/etc/group` | `0644 root:root` | |
| `/etc/shadow` | `0640 root:shadow` (or `0600`) | **hashes must be `$6$` (SHA-512), `$5$` or bcrypt** |
| `/etc/shells` | `0644 root:root` | list `/bin/brush` |

Files owned by someone other than root, or writable by group/other (shadow: readable by other), are refused.
Set `ENCRYPT_METHOD SHA512` (or the equivalent) in whatever tool creates the hashes: yescrypt (`$y$`) is **not**
supported by musl's `crypt()` and such accounts cannot log in.

## Build and test

```sh
rustup target add x86_64-unknown-linux-musl
cargo generate-lockfile          # once; commit Cargo.lock
cargo fmt && cargo clippy --target x86_64-unknown-linux-musl --all-targets -- -D warnings
cargo test --target x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

Tests need a C library with `crypt()` (musl has it built in).

## Releases

Push a tag `vX.Y.Z` that matches `Cargo.toml`. The `Release` workflow builds the three targets and uploads, per target:

```
kyanite-auth-X.Y.Z-<target>.tar.gz
kyanite-auth-X.Y.Z-<target>.tar.gz.sha256
kyanite-auth-X.Y.Z-<target>.tar.gz.sha256.sig     # ed25519, secret KYANITE_SIGNING_KEY
```

The tarball contains `usr/bin/su` (mode 4755), `usr/bin/login` and `usr/share/doc/kyanite-auth/` (with a `MANIFEST`).

### Using it from Kyanite's build

```sh
gh release download --repo StringManolo/KyaniteAuth \
  --pattern "kyanite-auth-*-${RUST_TARGET}.tar.gz*"
# verify the checksum, then the ed25519 signature with rootfs-overlay/etc/kpkg/kyanite-release.pub
sha256sum -c kyanite-auth-*.tar.gz.sha256
# -p keeps the setuid bit; extraction must run as root so ownership is preserved
sudo tar -xzpf kyanite-auth-*.tar.gz -C "$ARCH_DIR" --numeric-owner
```

> `kpkg` never applies setuid bits (by design). The base image can carry them because the rootfs tarball is built as
> root, but a later `kpkg update` of these two files would drop the bit. That needs a narrow, explicit allow-list in kpkg.

## Roadmap

1. 0.1 `login`, `su`, shared library (this release)
2. 0.2 `sudo`, `visudo`: small `sudoers` subset (users, `%groups`, `NOPASSWD:`, runas, command lists,
   `secure_path`, `timestamp_timeout`); anything unsupported is a hard error
3. Kyanite integration: init spawns `login`, installer/first-boot creates the first user, base image ships the files above
4. PRoot: setuid support in the fork's `fake_id0` (see below), first-run user seeding

### PRoot note

Inside PRoot users are **not** a security boundary (see Kyanite's `SECURITY.md`): they give identity, ownership and
`su`/`sudo` workflows, not isolation. The `fake_id0` `USERLAND` mode of the fork can honour setuid bits, but
currently sets the *real* uid to 0 too, which would make `su` believe its caller is root. That must be fixed in
the fork before `su` is relied on there.

## License

MIT, see `LICENSE`.
