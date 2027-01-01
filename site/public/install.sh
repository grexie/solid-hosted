#!/usr/bin/env sh
set -eu

# Solid CLI & Plugins Installer — https://solid.grexie.com
# Usage: curl -fsSL https://solid.grexie.com/install.sh | sh

SOLID_HOME="${SOLID_HOME:-$HOME/.solid}"
BASE_URL="${SOLID_BASE_URL:-https://solid.grexie.com}"
REPO_URL="${SOLID_REPO_URL:-https://github.com/grexie/solid.git}"
# Checksum verification is enabled (fail-closed) by default.
# For maximum supply-chain integrity, verify SHA256SUMS against a pinned checksum or
# cosign signature before running; set SOLID_REQUIRE_CHECKSUM=0 ONLY for local dev mirrors.
REQUIRE_CHECKSUM="${SOLID_REQUIRE_CHECKSUM:-1}"

# Enforce HTTPS for all remote download & repository endpoints.
case "$BASE_URL" in
  https://*) ;;
  *) echo "error: SOLID_BASE_URL must use https:// (got: $BASE_URL)" >&2; exit 1 ;;
esac
case "$REPO_URL" in
  https://*) ;;
  *) echo "error: SOLID_REPO_URL must use https:// (got: $REPO_URL)" >&2; exit 1 ;;
esac

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    echo "error: sha256sum, shasum, or openssl is required to verify checksums" >&2
    exit 1
  fi
}

verify_sha256() {
  _file="$1"
  _artifact="$2"
  _sums="$3"
  if [ -f "$_sums" ]; then
    _expected="$(awk -v name="$_artifact" '$2 == name || $2 == ("*" name) || $2 == ("./" name) { print $1; exit }' "$_sums")"
    if [ -n "$_expected" ]; then
      _actual="$(sha256_file "$_file")"
      if [ "$_actual" != "$_expected" ]; then
        echo "error: SHA-256 mismatch for $_artifact (expected $_expected, got $_actual)" >&2
        exit 1
      fi
      printf '  verified sha256 (%s)\n' "$_artifact"
      return 0
    fi
  fi
  if [ "$REQUIRE_CHECKSUM" = "1" ]; then
    echo "error: SHA256SUMS entry missing for $_artifact and SOLID_REQUIRE_CHECKSUM=1" >&2
    exit 1
  fi
}

# Pre-extraction tar-slip & special-entry validator:
# Inspects archive paths and member types BEFORE `tar -xzf` touches disk, aborting on
# absolute paths, `..` traversal components, symlinks (l), hardlinks (h), devices (c/b),
# FIFOs (p), or any non-regular/non-directory member.
TAR_EXTRA_FLAGS=""
if tar --version 2>/dev/null | grep -qi "gnu tar"; then
  TAR_EXTRA_FLAGS="--warning=no-unknown-keyword"
fi

validate_tarball() {
  _archive="$1"
  # shellcheck disable=SC2086
  _bad_paths="$(tar $TAR_EXTRA_FLAGS -tzf "$_archive" | awk '
    /^\// { print "absolute path: " $0; exit }
    /(^|\/)\.\.(\/|$)/ { print "path traversal: " $0; exit }
  ')"
  if [ -n "$_bad_paths" ]; then
    echo "error: refusing unsafe archive $_archive ($_bad_paths)" >&2
    exit 1
  fi
  # shellcheck disable=SC2086
  _bad_types="$(tar $TAR_EXTRA_FLAGS -tvzf "$_archive" | awk '
    NF > 0 {
      t = substr($1, 1, 1)
      if (t != "-" && t != "d") {
        print "forbidden entry type (" t "): " $0
        exit
      }
    }
  ')"
  if [ -n "$_bad_types" ]; then
    echo "error: refusing archive $_archive with non-regular member ($_bad_types)" >&2
    exit 1
  fi
}

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *)             ARCH="$(uname -m)" ;;
esac

PLATFORM="${OS}-${ARCH}"
BIN_DIR="$HOME/.local/bin"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/solid-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$SOLID_HOME" "$BIN_DIR"
printf 'Installing solid (%s)...\n' "$PLATFORM"

CACHE_BUST="$(date +%s)"
SUMS_FILE="$TMP_DIR/SHA256SUMS"
curl --proto '=https' --tlsv1.2 -fsSL "$BASE_URL/downloads/SHA256SUMS?v=${CACHE_BUST}" -o "$SUMS_FILE" 2>/dev/null || rm -f "$SUMS_FILE"

# 1. Install `solid` binary (prebuilt tarball if available, else build from source)
DL_URL="$BASE_URL/downloads/solid-${PLATFORM}.tar.gz?v=${CACHE_BUST}"
HTTP_CODE="$(curl --proto '=https' --tlsv1.2 -sSL -w '%{http_code}' -o "$TMP_DIR/solid.tar.gz" "$DL_URL" 2>/dev/null || echo "000")"
if [ "$HTTP_CODE" = "200" ] && [ -s "$TMP_DIR/solid.tar.gz" ]; then
  verify_sha256 "$TMP_DIR/solid.tar.gz" "solid-${PLATFORM}.tar.gz" "$SUMS_FILE"
  validate_tarball "$TMP_DIR/solid.tar.gz"
  EXTRACT_BIN_DIR="$TMP_DIR/extract-bin"
  mkdir -p "$EXTRACT_BIN_DIR"
  # shellcheck disable=SC2086
  tar $TAR_EXTRA_FLAGS -xzf "$TMP_DIR/solid.tar.gz" -C "$EXTRACT_BIN_DIR"
  BIN_SRC="$(find "$EXTRACT_BIN_DIR" -maxdepth 2 -type f ! -type l -name solid | head -n 1)"
  if [ -z "$BIN_SRC" ] || [ -L "$BIN_SRC" ] || [ ! -f "$BIN_SRC" ]; then
    echo "error: solid binary missing or not a regular file in archive" >&2
    exit 1
  fi
  cp "$BIN_SRC" "$SOLID_HOME/solid"
  chmod 0755 "$SOLID_HOME/solid"
else
  rm -f "$TMP_DIR/solid.tar.gz"
  if [ "$HTTP_CODE" = "404" ]; then
    printf 'warning: no prebuilt solid CLI binary published for %s (HTTP 404); falling back to building from source with Cargo...\n' "$PLATFORM" >&2
  else
    printf 'warning: failed to download prebuilt solid CLI for %s (HTTP %s from %s); falling back to building from source with Cargo...\n' "$PLATFORM" "$HTTP_CODE" "$BASE_URL/downloads/solid-${PLATFORM}.tar.gz" >&2
  fi
  command -v cargo >/dev/null 2>&1 || { echo "error: Rust/Cargo required on $PLATFORM when prebuilt download is unavailable (https://rustup.rs)" >&2; exit 1; }
  SRC_DIR="$SOLID_HOME/src"
  if [ -d "$SRC_DIR/.git" ]; then
    git -C "$SRC_DIR" pull --ff-only -q origin master
  else
    rm -rf "$SRC_DIR"
    git clone --depth 1 -q "$REPO_URL" "$SRC_DIR"
  fi
  cargo build --quiet --manifest-path "$SRC_DIR/Cargo.toml" -p solid-cli --release
  cp "$SRC_DIR/target/release/solid" "$SOLID_HOME/solid"
  chmod 0755 "$SOLID_HOME/solid"
fi

# 2. Install all portable `.solid-plugin` plugins (22 languages + Grexie Pages)
#    Extract into $TMP_DIR and copy ONLY regular non-symlink `.solid-plugin` files!
if curl --proto '=https' --tlsv1.2 -fsSL "$BASE_URL/downloads/solid-plugins.tar.gz?v=${CACHE_BUST}" -o "$TMP_DIR/solid-plugins.tar.gz" 2>/dev/null; then
  verify_sha256 "$TMP_DIR/solid-plugins.tar.gz" "solid-plugins.tar.gz" "$SUMS_FILE"
  validate_tarball "$TMP_DIR/solid-plugins.tar.gz"
  EXTRACT_PLUGINS_DIR="$TMP_DIR/extract-plugins"
  mkdir -p "$EXTRACT_PLUGINS_DIR"
  # shellcheck disable=SC2086
  tar $TAR_EXTRA_FLAGS -xzf "$TMP_DIR/solid-plugins.tar.gz" -C "$EXTRACT_PLUGINS_DIR"
  for f in "$EXTRACT_PLUGINS_DIR"/*.solid-plugin; do
    [ -e "$f" ] || continue
    if [ -L "$f" ] || [ ! -f "$f" ]; then
      echo "error: refusing non-regular/symlink entry in plugins archive: $f" >&2
      exit 1
    fi
    base="$(basename "$f")"
    cp "$f" "$SOLID_HOME/$base"
    chmod 0644 "$SOLID_HOME/$base"
  done
else
  for p in typescript rust go c cpp swift java python cs vb ruby fortran haskell apl cobol kotlin zig erlang lua pascal ada prolog pages; do
    curl --proto '=https' --tlsv1.2 -fsSL "$BASE_URL/plugins/${p}.solid-plugin" -o "$TMP_DIR/${p}.solid-plugin"
    verify_sha256 "$TMP_DIR/${p}.solid-plugin" "${p}.solid-plugin" "$SUMS_FILE"
    cp "$TMP_DIR/${p}.solid-plugin" "$SOLID_HOME/${p}.solid-plugin"
    chmod 0644 "$SOLID_HOME/${p}.solid-plugin"
  done
fi

ln -sf "$SOLID_HOME/solid" "$BIN_DIR/solid"

case ":${PATH:-}:" in
  *":$BIN_DIR:"*|*":$SOLID_HOME:"*) ;;
  *)
    for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
      if [ -f "$rc" ] && ! grep -qF "$SOLID_HOME" "$rc" 2>/dev/null; then
        printf '\nexport PATH="%s:%s:$PATH"\n' "$BIN_DIR" "$SOLID_HOME" >> "$rc"
      fi
    done
    ;;
esac

VER="$("$SOLID_HOME/solid" --version 2>/dev/null || echo solid)"
COUNT="$(ls -1 "$SOLID_HOME"/*.solid-plugin 2>/dev/null | wc -l | tr -d ' ')"
PKG_COUNT="$(ls -1 "$SOLID_HOME"/pkg-*.solid-plugin 2>/dev/null | wc -l | tr -d ' ')"
LANG_COUNT="$((COUNT - PKG_COUNT))"
if [ "$PKG_COUNT" -gt 0 ]; then
  printf 'Installed %s + %s plugins (%s language/site + %s native packagers) -> %s (linked %s/solid)\n' "$VER" "$COUNT" "$LANG_COUNT" "$PKG_COUNT" "$SOLID_HOME" "$BIN_DIR"
else
  printf 'Installed %s + %s plugins -> %s (linked %s/solid)\n' "$VER" "$COUNT" "$SOLID_HOME" "$BIN_DIR"
fi
