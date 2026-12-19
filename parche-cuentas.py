#!/usr/bin/env python3
"""Adds passwd, kyanite-account (+ its symlinks) and kyanite-firstrun to the release workflow and
exposes crypt_raw to the crate. Idempotent. Run from the repo root, after parche-sudo.py."""
import pathlib, sys

failed = []

def patch(path, edits):
    p = pathlib.Path(path)
    s = p.read_text()
    for old, new, label in edits:
        if new in s:
            print(f"  [skip] {label} (already applied)")
        elif old not in s:
            print(f"  [FAIL] {label}: anchor not found")
            failed.append(label)
        else:
            s = s.replace(old, new, 1)
            print(f"  [ok]   {label}")
    return p, s

print("== src/auth.rs ==")
auth_p, auth_s = patch("src/auth.rs", [
    ("\nfn crypt_raw(", "\npub(crate) fn crypt_raw(", "crypt_raw visible to the crate"),
])

print("== release.yml ==")
rel_p, rel_s = patch(".github/workflows/release.yml", [
    ("for b in su login sudo visudo; do",
     "for b in su login sudo visudo passwd kyanite-account kyanite-firstrun; do",
     "static check covers the new binaries"),

    ("""            printf '0755 %s usr/bin/visudo\\n' "$(sha256sum "$BIN/visudo" | cut -d' ' -f1)"\n""",
     """            printf '0755 %s usr/bin/visudo\\n' "$(sha256sum "$BIN/visudo" | cut -d' ' -f1)"\n"""
     """            printf '4755 %s usr/bin/passwd\\n' "$(sha256sum "$BIN/passwd" | cut -d' ' -f1)"\n"""
     """            printf '0755 %s usr/bin/kyanite-account\\n'  "$(sha256sum "$BIN/kyanite-account"  | cut -d' ' -f1)"\n"""
     """            printf '0755 %s usr/bin/kyanite-firstrun\\n' "$(sha256sum "$BIN/kyanite-firstrun" | cut -d' ' -f1)"\n""",
     "MANIFEST lines"),

    ("""          sudo install -m 0755 -o root -g root "$BIN/visudo" "$STAGE/usr/bin/visudo"\n""",
     """          sudo install -m 0755 -o root -g root "$BIN/visudo" "$STAGE/usr/bin/visudo"\n"""
     """          sudo install -m 4755 -o root -g root "$BIN/passwd" "$STAGE/usr/bin/passwd"\n"""
     """          sudo install -m 0755 -o root -g root "$BIN/kyanite-account"  "$STAGE/usr/bin/kyanite-account"\n"""
     """          sudo install -m 0755 -o root -g root "$BIN/kyanite-firstrun" "$STAGE/usr/bin/kyanite-firstrun"\n"""
     """          # the account tools are one binary; the usual names are symlinks in /usr/sbin\n"""
     """          sudo install -d -m 0755 -o root -g root "$STAGE/usr/sbin"\n"""
     """          for t in useradd usermod userdel groupadd groupdel chpasswd; do\n"""
     """            sudo ln -s ../bin/kyanite-account "$STAGE/usr/sbin/$t"\n"""
     """          done\n""",
     "install the new binaries and the symlinks"),

    ("# su and sudo are the only setuid binaries. login and visudo run as root and are NOT setuid.",
     "# su, sudo and passwd are the only setuid binaries. Everything else runs as root and is NOT setuid.",
     "setuid comment"),
])

if failed:
    print("\nSome edits could not be applied; nothing was written.")
    sys.exit(1)
auth_p.write_text(auth_s)
rel_p.write_text(rel_s)
print("\nDone. Review with: git diff")
