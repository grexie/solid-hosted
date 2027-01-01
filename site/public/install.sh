#!/usr/bin/env sh
set -eu

# Solid CLI & Plugins Installer — https://solid.grexie.com
# Usage: curl -fsSL https://solid.grexie.com/install.sh | sh

SOLID_HOME="${SOLID_HOME:-$HOME/.solid}"
BASE_URL="${SOLID_BASE_URL:-https://solid.grexie.com}"
REPO_URL="${SOLID_REPO_URL:-https://github.com/grexie/solid.git}"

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

# 1. Install `solid` binary (prebuilt tarball if available, else build from source)
CACHE_BUST="$(date +%s)"
if curl -fsSL "$BASE_URL/downloads/solid-${PLATFORM}.tar.gz?v=${CACHE_BUST}" -o "$TMP_DIR/solid.tar.gz" 2>/dev/null; then
  tar -xzf "$TMP_DIR/solid.tar.gz" -C "$TMP_DIR"
  BIN_SRC="$(find "$TMP_DIR" -maxdepth 2 -type f -name solid | head -n 1)"
  mv "$BIN_SRC" "$SOLID_HOME/solid"
  chmod +x "$SOLID_HOME/solid"
else
  command -v cargo >/dev/null 2>&1 || { echo "error: Rust/Cargo required on $PLATFORM (https://rustup.rs)" >&2; exit 1; }
  SRC_DIR="$SOLID_HOME/src"
  if [ -d "$SRC_DIR/.git" ]; then
    git -C "$SRC_DIR" pull --ff-only -q origin master
  else
    rm -rf "$SRC_DIR"
    git clone --depth 1 -q "$REPO_URL" "$SRC_DIR"
  fi
  cargo build --quiet --manifest-path "$SRC_DIR/Cargo.toml" -p solid-cli --release
  cp "$SRC_DIR/target/release/solid" "$SOLID_HOME/solid"
  chmod +x "$SOLID_HOME/solid"
fi

# 2. Install all portable `.solid-plugin` plugins (22 languages + Grexie Pages)
if curl -fsSL "$BASE_URL/downloads/solid-plugins.tar.gz?v=${CACHE_BUST}" -o "$TMP_DIR/solid-plugins.tar.gz" 2>/dev/null; then
  tar -xzf "$TMP_DIR/solid-plugins.tar.gz" -C "$SOLID_HOME"
else
  for p in typescript rust go c cpp swift java python cs vb ruby fortran haskell apl cobol kotlin zig erlang lua pascal ada prolog pages; do
    curl -fsSL "$BASE_URL/plugins/${p}.solid-plugin" -o "$SOLID_HOME/${p}.solid-plugin"
  done
fi

ln -sf "$SOLID_HOME/solid" "$BIN_DIR/solid"

case ":${PATH:-}:" in
  *":$BIN_DIR:"*|*":$SOLID_HOME:"*) ;;
  *)
    for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
      if [ -f "$rc" ] && ! grep -q "$SOLID_HOME" "$rc" 2>/dev/null; then
        printf '\nexport PATH="$HOME/.local/bin:$HOME/.solid:$PATH"\n' >> "$rc"
      fi
    done
    ;;
esac

VER="$("$SOLID_HOME/solid" --version 2>/dev/null || echo solid)"
COUNT="$(ls -1 "$SOLID_HOME"/*.solid-plugin 2>/dev/null | wc -l | tr -d ' ')"
printf 'Installed %s + %s plugins -> %s (linked %s/solid)\n' "$VER" "$COUNT" "$SOLID_HOME" "$BIN_DIR"
