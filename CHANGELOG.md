# Changelog

## 0.1.0 

* `su` and `login`, shared library (`kyauth`): account database, password verification via `crypt()`,
  terminal password input, environment filtering, privilege dropping, logging.
* CI (fmt, clippy, tests on musl) and a release workflow publishing signed static binaries for
  `x86_64`, `aarch64` and `armv7`.
