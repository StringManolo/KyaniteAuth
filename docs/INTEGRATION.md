# Using KyaniteAuth from Kyanite

The Kyanite-side changes are shipped as ready-made patches (`Kyanite-parches.zip`, with its own
`APLICAR.md`): the build workflow, init, kpkg, the installer and live-init. This page explains the decisions
behind them.

## Trust anchor

The release public key lives in the Kyanite repository (`keys/kyanite-auth-release.pub.pem`), never in the release
being verified. The workflow step checks, in this order: the signature of the `.sha256` file, the tarball against
that checksum, and every binary against the `MANIFEST` inside the tarball. The version is pinned
(`KYANITE_AUTH_VERSION`), unlike uutils-extra, because this code runs as root.

## The setuid bits

* Files: `usr/bin/su`, `usr/bin/sudo`, `usr/bin/passwd`, mode `4755`, owner root. Nothing else is setuid.
* **`chown` clears the setuid bit**, also when root does it. The rootfs workflow runs `sudo chown -R 0:0` right before
  `tar`, so the bits are set after it, on exactly those three files, and the build fails if they are missing.
* An unprivileged `tar` (installing the rootfs under PRoot) does not restore the bit either, and neither did `kpkg`.
  Both are handled: `kpkg` keeps it for those three paths when they come from the package `kyanite-auth` and the tar
  entry is owned by root; init puts it back at every start on those same three files (only regular files owned by
  root; `/etc/kyanite/no-setuid-fix` disables it).

## What changes for the user

With the patches applied nothing is configured by hand:

| Where | What happens |
|---|---|
| PRoot, first launch | init finds no regular user and starts `kyanite-firstrun --autologin`; afterwards sessions start as that user, `sudo` for administration |
| PRoot, existing installs | the same on their next start after updating the rootfs (the assistant offers "stay root" with an empty name) |
| Live ISO | straight to a root shell, as before (`/etc/kyanite/autologin` = `root`, written into the overlay only) |
| Installed PC | the installer asks for a user and password (or takes `kyanite.user=` / `kyanite.passhash=`); no user = the first boot asks |
| PC / VM (PID 1) | `login` prompt, respawned after every logout; if `login` cannot even be executed, init falls back to the old root shell instead of leaving the machine without a console |
