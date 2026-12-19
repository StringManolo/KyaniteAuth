# Changelog

## 0.3.0

* `passwd` (setuid), and the account tools `useradd`, `usermod`, `userdel`, `groupadd`, `groupdel`, `chpasswd`
  in one root-only binary, `kyanite-account`; hashes are always SHA-512 and generated here.
* `kyanite-firstrun`: assistant that creates the first user (optionally with autologin, for PRoot).
* `login` and `sudo -i` start Brush with `-i -l`, like Kyanite's init.
* Under a tracer (PRoot) the "drop is irreversible" check is relaxed instead of failing.

## 0.2.0

* `sudo` and `visudo`.
* A strict subset of the sudoers grammar (users, groups, `ALL`, run-as, `NOPASSWD:`/`PASSWD:`, exact arguments,
  `secure_path`, `timestamp_timeout`, `@includedir`); anything else is a hard error.
* Terminal-session password cache (`/run/kyanite-auth/ts`).
* Release tarball now carries `sudo` (4755), `visudo`, an example `sudoers` and the `MANIFEST` with all four binaries.

## 0.1.0

* `su` and `login`, shared library (`kyauth`): account database, password verification via `crypt()`,
  terminal password input, environment filtering, privilege dropping, logging.
* CI (fmt, clippy, tests on musl) and a release workflow publishing signed static binaries for
  `x86_64`, `aarch64` and `armv7`.
