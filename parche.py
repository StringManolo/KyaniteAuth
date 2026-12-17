#!/usr/bin/env python3
# fix_crypt_race.py
#
# crypt(3) devuelve un puntero a un buffer estático de proceso. Los binarios de
# produccion (su, login) son monohilo, pero `cargo test` corre los tests en un
# thread pool por defecto, y dos tests se pisan el buffer:
#   - sha512_reference_vector  (usa $6$saltstring$...)
#   - verify_roundtrip          (usa $6$somesalt$...)
# El panic muestra `$6$somesalt$...` en "left" porque verify_roundtrip
# sobrescribio el buffer antes de que sha512_reference_vector copiara el suyo.
#
# Este script:
#   1. Anade `-- --test-threads=1` a los dos workflows.
#   2. Serializa los tests que tocan crypt(3) tras un Mutex en src/auth.rs.
#   3. Corrige el comentario "single-threaded" de crypt_raw().
#
# Uso:  python3 fix_crypt_race.py [ruta-al-repo]

from __future__ import annotations
import sys
from pathlib import Path

REPO = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
if not (REPO / "Cargo.toml").is_file():
    sys.exit(f"ERROR: {REPO} no parece ser la raiz del repo (falta Cargo.toml)")


def patch(path: Path, replacements: list[tuple[str, str, str]]) -> None:
    """Aplica (old, new, label). Idempotente: si `new` ya esta, salta."""
    text = path.read_text()
    original = text
    for old, new, label in replacements:
        if new in text and old not in text:
            print(f"  [skip] {path.relative_to(REPO)}: ya parcheado ({label})")
            continue
        if old not in text:
            print(f"  [FAIL] {path.relative_to(REPO)}: no encuentro patron para {label}")
            print(f"         esperaba:\n{old!r}")
            sys.exit(1)
        text = text.replace(old, new, 1)
        print(f"  [ok]   {path.relative_to(REPO)}: {label}")
    if text != original:
        path.write_text(text)


# ---------------------------------------------------------------------------
# 1) Workflows: --test-threads=1
# ---------------------------------------------------------------------------
print("== Workflows ==")

patch(REPO / ".github/workflows/ci.yml", [
    (
        "      - name: Tests\n"
        "        run: cargo test --locked --target x86_64-unknown-linux-musl\n",
        "      - name: Tests\n"
        "        # crypt(3) usa un buffer estatico de proceso; serializa los tests.\n"
        "        run: cargo test --locked --target x86_64-unknown-linux-musl -- --test-threads=1\n",
        "ci.yml: test-threads=1",
    ),
])

patch(REPO / ".github/workflows/release.yml", [
    (
        "      - name: Run the tests (native target only)\n"
        "        if: matrix.rust_target == 'x86_64-unknown-linux-musl'\n"
        "        run: cargo test --locked --target ${{ matrix.rust_target }}\n",
        "      - name: Run the tests (native target only)\n"
        "        if: matrix.rust_target == 'x86_64-unknown-linux-musl'\n"
        "        # crypt(3) usa un buffer estatico de proceso; serializa los tests.\n"
        "        run: cargo test --locked --target ${{ matrix.rust_target }} -- --test-threads=1\n",
        "release.yml: test-threads=1",
    ),
])


# ---------------------------------------------------------------------------
# 2) src/auth.rs: corregir comentario SAFETY + Mutex en tests
# ---------------------------------------------------------------------------
print("== src/auth.rs ==")

patch(REPO / "src/auth.rs", [
    # --- comentario SAFETY en crypt_raw() ---
    (
        "    // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call.\n"
        "    // The process is single-threaded, so crypt's static result buffer is not shared.\n",
        "    // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call.\n"
        "    // crypt(3) returns a pointer into a process-wide static buffer. Production binaries\n"
        "    // (su, login) are single-threaded, so nothing can overwrite it between crypt()\n"
        "    // returning and the copy below. The test harness is NOT single-threaded by default;\n"
        "    // see CRYPT_LOCK in the test module.\n",
        "comentario SAFETY de crypt_raw()",
    ),

    # --- Mutex en el modulo de tests ---
    (
        "    use super::*;\n"
        "\n"
        "    fn sp(",
        "    use super::*;\n"
        "\n"
        "    // crypt(3) devuelve un puntero a un buffer estatico de proceso. Los\n"
        "    // binarios de produccion son monohilo, pero el harness de tests corre\n"
        "    // en un thread pool. Serializa todo test que llegue a crypt_raw().\n"
        "    use std::sync::Mutex;\n"
        "    static CRYPT_LOCK: Mutex<()> = Mutex::new(());\n"
        "\n"
        "    fn sp(",
        "Mutex CRYPT_LOCK en tests",
    ),

    # --- lock en sha512_reference_vector ---
    (
        "    #[test]\n"
        "    fn sha512_reference_vector() {\n"
        "        // Test vector from Ulrich Drepper's SHA-crypt specification.\n",
        "    #[test]\n"
        "    fn sha512_reference_vector() {\n"
        "        let _g = CRYPT_LOCK.lock().unwrap();\n"
        "        // Test vector from Ulrich Drepper's SHA-crypt specification.\n",
        "lock en sha512_reference_vector",
    ),

    # --- lock en verify_roundtrip ---
    (
        "    #[test]\n"
        "    fn verify_roundtrip() {\n"
        "        let hash = String::from_utf8(",
        "    #[test]\n"
        "    fn verify_roundtrip() {\n"
        "        let _g = CRYPT_LOCK.lock().unwrap();\n"
        "        let hash = String::from_utf8(",
        "lock en verify_roundtrip",
    ),

    # --- lock en password_with_nul_never_matches ---
    (
        "    #[test]\n"
        "    fn password_with_nul_never_matches() {\n"
        "        let hash = String::from_utf8(",
        "    #[test]\n"
        "    fn password_with_nul_never_matches() {\n"
        "        let _g = CRYPT_LOCK.lock().unwrap();\n"
        "        let hash = String::from_utf8(",
        "lock en password_with_nul_never_matches",
    ),
])

print("\nListo. Verifica con:")
print("  cargo fmt --all -- --check")
print("  cargo test --locked --target x86_64-unknown-linux-musl -- --test-threads=1")
print("  cargo test --locked --target x86_64-unknown-linux-musl   # deberia pasar igual")
