#!/usr/bin/env python3
"""Adds sudo/visudo to .github/workflows/release.yml (idempotent). Run from the repo root."""
import pathlib, sys

p = pathlib.Path(".github/workflows/release.yml")
s = p.read_text()
failed = []

def sub(old, new, label, already=()):
    """Skip when `new` (or any of the `already` markers, for text a later patch rewrites) is present."""
    global s
    if new in s or any(m in s for m in already):
        print(f"  [skip] {label} (already applied)")
        return
    if old not in s:
        print(f"  [FAIL] {label}: anchor not found")
        failed.append(label)
        return
    s = s.replace(old, new, 1)
    print(f"  [ok]   {label}")

print("== release.yml ==")
sub("for b in su login; do", "for b in su login sudo visudo; do", "static check covers sudo and visudo",
    already=("su login sudo visudo",))

sub(
    """            printf '0755 %s usr/bin/login\\n' "$(sha256sum "$BIN/login" | cut -d' ' -f1)"\n""",
    """            printf '0755 %s usr/bin/login\\n' "$(sha256sum "$BIN/login" | cut -d' ' -f1)"\n"""
    """            printf '4755 %s usr/bin/sudo\\n'  "$(sha256sum "$BIN/sudo"  | cut -d' ' -f1)"\n"""
    """            printf '0755 %s usr/bin/visudo\\n' "$(sha256sum "$BIN/visudo" | cut -d' ' -f1)"\n""",
    "MANIFEST lines",
)

sub(
    """          # su is the only setuid binary. login runs as root from init and is NOT setuid.""",
    """          # su and sudo are the only setuid binaries. login and visudo run as root and are NOT setuid.""",
    "setuid comment",
    already=("# su, sudo and passwd are the only setuid binaries",),
)

sub(
    """          sudo install -m 0755 -o root -g root "$BIN/login" "$STAGE/usr/bin/login"\n""",
    """          sudo install -m 0755 -o root -g root "$BIN/login" "$STAGE/usr/bin/login"\n"""
    """          sudo install -m 4755 -o root -g root "$BIN/sudo"  "$STAGE/usr/bin/sudo"\n"""
    """          sudo install -m 0755 -o root -g root "$BIN/visudo" "$STAGE/usr/bin/visudo"\n""",
    "install sudo and visudo",
)

sub(
    "LICENSE README.md SECURITY.md MANIFEST \"$STAGE/usr/share/doc/kyanite-auth/\"",
    "LICENSE README.md SECURITY.md MANIFEST examples/sudoers \"$STAGE/usr/share/doc/kyanite-auth/\"",
    "ship examples/sudoers in the docs directory",
)

if failed:
    print("\nSome edits could not be applied; nothing was written.")
    sys.exit(1)
p.write_text(s)
print("\nDone. Review with: git diff .github/workflows/release.yml")
