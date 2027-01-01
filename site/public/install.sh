#!/usr/bin/env sh
set -eu

# Solid CLI, Offline Linker & Plugins Installer — https://solid.grexie.com
#
# Usage:
#   curl -fsSL https://solid.grexie.com/install.sh | sh
#   curl -fsSL https://solid.grexie.com/install.sh | SOLID_VERSION=0.9.1 sh
#   curl -fsSL https://solid.grexie.com/install.sh | sh -s -- --version 0.9.1 --platforms linux/amd64,windows/arm64
#   sh install.sh --from ./solid-release-0.9.1 --version 0.9.1

SOLID_HOME="${SOLID_HOME:-$HOME/.solid}"
BASE_URL="${SOLID_BASE_URL:-https://solid.grexie.com}"
PINNED_VERSION="${SOLID_VERSION:-}"
EXTRA_PLATFORMS="${SOLID_PLATFORMS:-}"
FROM_DIR=""

# Pinned official Solid release Ed25519 verifying key (private key is never published).
SOLID_RELEASE_PUBKEY_HEX="cf43ca1ec3853a13fc33a2386d19519343760264feddb0b2070646127018fcbe"
SOLID_RELEASE_PUBKEY_PEM="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAz0PKHsOFOhP8M6I4bRlRk0N2AmT+3bCyBwZGEnAY/L4=
-----END PUBLIC KEY-----"

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      PINNED_VERSION="${2:-}"
      shift 2
      ;;
    --version=*)
      PINNED_VERSION="${1#--version=}"
      shift
      ;;
    --platforms)
      EXTRA_PLATFORMS="${2:-}"
      shift 2
      ;;
    --platforms=*)
      EXTRA_PLATFORMS="${1#--platforms=}"
      shift
      ;;
    --from)
      FROM_DIR="${2:-}"
      shift 2
      ;;
    --from=*)
      FROM_DIR="${1#--from=}"
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Solid installer (https://solid.grexie.com)
Options:
  --version <ver>       Install exact release version (or set SOLID_VERSION=<ver>)
  --platforms <list>    Also install additional packaging plugins (e.g. linux/arm64,windows/arm64 or all)
  --from <dir>          Install offline from a local directory containing verified versioned artefacts
EOF
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      exit 2
      ;;
  esac
done

if [ -z "$FROM_DIR" ]; then
  case "$BASE_URL" in
    https://*) ;;
    http://127.0.0.1:*|http://localhost:*) ;;
    *) echo "error: SOLID_BASE_URL must use https:// (got: $BASE_URL)" >&2; exit 1 ;;
  esac
fi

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

hex_to_bin() {
  _hex_file="$1"
  _bin_file="$2"
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys; open(sys.argv[2],"wb").write(bytes.fromhex(open(sys.argv[1]).read().strip()))' "$_hex_file" "$_bin_file"
  elif command -v xxd >/dev/null 2>&1; then
    tr -d ' \t\r\n' < "$_hex_file" | xxd -r -p > "$_bin_file"
  elif command -v perl >/dev/null 2>&1; then
    perl -ne 's/\s+//g; print pack("H*", $_)' "$_hex_file" > "$_bin_file"
  else
    echo "error: python3, xxd, or perl is required to decode Ed25519 signature hex" >&2
    exit 1
  fi
}

verify_sums_signature() {
  _sums="$1"
  _sig_hex="$2"
  _pub_pem="$TMP_DIR/release-pubkey.pem"
  _sig_bin="$TMP_DIR/sums.sig.bin"
  printf '%s\n' "$SOLID_RELEASE_PUBKEY_PEM" > "$_pub_pem"

  if command -v openssl >/dev/null 2>&1; then
    hex_to_bin "$_sig_hex" "$_sig_bin"
    if openssl pkeyutl -verify -pubin -inkey "$_pub_pem" -rawin -in "$_sums" -sigfile "$_sig_bin" >/dev/null 2>&1; then
      printf '  verified Ed25519 signature (%s)\n' "$(basename "$_sums")"
      return 0
    fi
  fi

  if command -v python3 >/dev/null 2>&1; then
    if python3 - "$_sums" "$_sig_hex" "$SOLID_RELEASE_PUBKEY_HEX" <<'PY'
import hashlib, sys
msg = open(sys.argv[1], "rb").read()
sig = bytes.fromhex(open(sys.argv[2]).read().strip())
pk = bytes.fromhex(sys.argv[3])
assert len(sig) == 64 and len(pk) == 32
q = 2**255 - 19
l = 2**252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, q - 2, q) % q
I = pow(2, (q - 1) // 4, q)
def xrec(y):
    xx = (y * y - 1) * pow(d * y * y + 1, q - 2, q) % q
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0:
        x = (x * I) % q
    if (x * x - xx) % q != 0:
        raise ValueError("not on curve")
    if x % 2 != 0:
        x = q - x
    return x
def dec_pt(b):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= q:
        raise ValueError("y>=q")
    x = xrec(y)
    if (x & 1) != ((b[31] >> 7) & 1):
        x = q - x
    return (x, y, 1, (x * y) % q)
def add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    A = ((y1 - x1) * (y2 - x2)) % q
    B = ((y1 + x1) * (y2 + x2)) % q
    C = (t1 * 2 * d * t2) % q
    D = (z1 * 2 * z2) % q
    E, F, G, H = (B - A) % q, (D - C) % q, (D + C) % q, (B + A) % q
    return ((E * F) % q, (G * H) % q, (F * G) % q, (E * H) % q)
def mul(P, e):
    R = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            R = add(R, P)
        P = add(P, P)
        e >>= 1
    return R
def eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % q == 0 and (P[1] * Q[2] - Q[1] * P[2]) % q == 0
By = 4 * pow(5, q - 2, q) % q
Bx = xrec(By)
if Bx & 1:
    Bx = q - Bx
B = (Bx, By, 1, (Bx * By) % q)
R = dec_pt(sig[:32])
A = dec_pt(pk)
S = int.from_bytes(sig[32:], "little")
if S >= l:
    raise ValueError("S>=l")
k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % l
if not eq(mul(B, S), add(R, mul(A, k))):
    raise ValueError("bad sig")
PY
    then
      printf '  verified Ed25519 signature (%s)\n' "$(basename "$_sums")"
      return 0
    fi
  fi

  echo "error: Ed25519 signature verification FAILED for $_sums (refusing untrusted release checksums)" >&2
  exit 1
}

verify_sha256() {
  _file="$1"
  _artifact="$2"
  _sums="$3"
  _expected="$(awk -v name="$_artifact" '$2 == name || $2 == ("*" name) || $2 == ("./" name) { print $1; exit }' "$_sums")"
  if [ -z "$_expected" ]; then
    echo "error: verified checksum file does not list '$_artifact'" >&2
    exit 1
  fi
  _actual="$(sha256_file "$_file")"
  if [ "$_actual" != "$_expected" ]; then
    echo "error: SHA-256 mismatch for $_artifact (expected $_expected, got $_actual)" >&2
    exit 1
  fi
  printf '  verified sha256 (%s)\n' "$_artifact"
}

# Pre-extraction tar-slip & special-entry validator (clean POSIX archives; zero warning suppression flags).
validate_tarball() {
  _archive="$1"
  _bad_paths="$(tar -tzf "$_archive" | awk '
    /^\// { print "absolute path: " $0; exit }
    /(^|\/)\.\.(\/|$)/ { print "path traversal: " $0; exit }
  ')"
  if [ -n "$_bad_paths" ]; then
    echo "error: refusing unsafe archive $_archive ($_bad_paths)" >&2
    exit 1
  fi
  _bad_types="$(tar -tvzf "$_archive" | awk '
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

fetch_artefact() {
  _name="$1"
  _dest="$2"
  if [ -n "$FROM_DIR" ]; then
    if [ ! -f "$FROM_DIR/$_name" ]; then
      echo "error: missing offline release artefact '$FROM_DIR/$_name'" >&2
      exit 1
    fi
    cp "$FROM_DIR/$_name" "$_dest"
    return 0
  fi
  case "$BASE_URL" in
    https://*)
      curl --proto '=https' --tlsv1.2 -fsSL "$BASE_URL/downloads/$_name" -o "$_dest"
      ;;
    *)
      curl -fsSL "$BASE_URL/downloads/$_name" -o "$_dest"
      ;;
  esac
}

atomic_install_file() {
  _src="$1"
  _dst="$2"
  _mode="$3"
  _tmp_dst="${_dst}.tmp.$$"
  cp "$_src" "$_tmp_dst"
  chmod "$_mode" "$_tmp_dst"
  mv -f "$_tmp_dst" "$_dst"
}

normalize_platform_slug() {
  _raw="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr '/_' '--')"
  case "$_raw" in
    linux-amd64|linux-x86-64) echo "linux-amd64" ;;
    linux-arm64|linux-aarch64) echo "linux-arm64" ;;
    darwin-amd64|darwin-x86-64|macos-amd64|macos-x86-64) echo "darwin-amd64" ;;
    darwin-arm64|macos-arm64) echo "darwin-arm64" ;;
    windows-amd64|windows-x86-64|win-amd64|win32-amd64) echo "windows-amd64" ;;
    windows-arm64|win-arm64|win32-arm64) echo "windows-arm64" ;;
    *) echo "error: unsupported platform '$1'" >&2; exit 1 ;;
  esac
}

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in
  arm64|aarch64) ARCH="arm64" ;;
  x86_64|amd64)  ARCH="amd64" ;;
  *)             ARCH="$(uname -m)" ;;
esac

PLATFORM="${OS}-${ARCH}"
BIN_DIR="${SOLID_BIN_DIR:-$HOME/.local/bin}"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/solid-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

mkdir -p "$SOLID_HOME" "$BIN_DIR"

# 1. Resolve exact release version (from --version / SOLID_VERSION, or /downloads/latest.json)
VERSION="$PINNED_VERSION"
if [ -z "$VERSION" ]; then
  if [ -n "$FROM_DIR" ]; then
    if [ -f "$FROM_DIR/latest.json" ]; then
      cp "$FROM_DIR/latest.json" "$TMP_DIR/latest.json"
    else
      echo "error: pass --version <ver> when installing from a local directory without latest.json" >&2
      exit 1
    fi
  else
    fetch_artefact "latest.json" "$TMP_DIR/latest.json"
  fi
  VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_DIR/latest.json" | head -n 1)"
  if [ -z "$VERSION" ]; then
    echo "error: could not parse version from latest.json" >&2
    exit 1
  fi
fi

printf 'Installing Solid %s (%s)...\n' "$VERSION" "$PLATFORM"

# 2. Fetch and strictly Ed25519-verify SHA256SUMS-<ver>.txt BEFORE trusting any artefact!
SUMS_NAME="SHA256SUMS-${VERSION}.txt"
SIG_NAME="SHA256SUMS-${VERSION}.txt.sig"
SUMS_FILE="$TMP_DIR/$SUMS_NAME"
SIG_FILE="$TMP_DIR/$SIG_NAME"

fetch_artefact "$SUMS_NAME" "$SUMS_FILE"
fetch_artefact "$SIG_NAME" "$SIG_FILE"
verify_sums_signature "$SUMS_FILE" "$SIG_FILE"

# 3. Install versioned `solid` CLI + standalone offline `solid-lld` linker
CLI_TARBALL="solid-${PLATFORM}-${VERSION}.tar.gz"
fetch_artefact "$CLI_TARBALL" "$TMP_DIR/$CLI_TARBALL"
verify_sha256 "$TMP_DIR/$CLI_TARBALL" "$CLI_TARBALL" "$SUMS_FILE"
validate_tarball "$TMP_DIR/$CLI_TARBALL"

EXTRACT_BIN_DIR="$TMP_DIR/extract-bin"
mkdir -p "$EXTRACT_BIN_DIR"
tar -xzf "$TMP_DIR/$CLI_TARBALL" -C "$EXTRACT_BIN_DIR"

BIN_SRC="$(find "$EXTRACT_BIN_DIR" -maxdepth 2 -type f ! -type l -name solid | head -n 1)"
if [ -z "$BIN_SRC" ] || [ -L "$BIN_SRC" ] || [ ! -f "$BIN_SRC" ]; then
  echo "error: solid binary missing or not a regular file in $CLI_TARBALL" >&2
  exit 1
fi
atomic_install_file "$BIN_SRC" "$SOLID_HOME/solid" 0755

LLD_SRC="$(find "$EXTRACT_BIN_DIR" -maxdepth 2 -type f ! -type l -name solid-lld | head -n 1 || true)"
if [ -n "$LLD_SRC" ] && [ -f "$LLD_SRC" ] && [ ! -L "$LLD_SRC" ]; then
  atomic_install_file "$LLD_SRC" "$SOLID_HOME/solid-lld" 0755
fi

# 4. Install versioned portable language & Grexie Pages plugins (`solid-plugins-<ver>.tar.gz`)
PLUGINS_TARBALL="solid-plugins-${VERSION}.tar.gz"
fetch_artefact "$PLUGINS_TARBALL" "$TMP_DIR/$PLUGINS_TARBALL"
verify_sha256 "$TMP_DIR/$PLUGINS_TARBALL" "$PLUGINS_TARBALL" "$SUMS_FILE"
validate_tarball "$TMP_DIR/$PLUGINS_TARBALL"

EXTRACT_PLUGINS_DIR="$TMP_DIR/extract-plugins"
mkdir -p "$EXTRACT_PLUGINS_DIR"
tar -xzf "$TMP_DIR/$PLUGINS_TARBALL" -C "$EXTRACT_PLUGINS_DIR"
for f in "$EXTRACT_PLUGINS_DIR"/*.solid-plugin; do
  [ -e "$f" ] || continue
  if [ -L "$f" ] || [ ! -f "$f" ]; then
    echo "error: refusing non-regular/symlink entry in $PLUGINS_TARBALL: $f" >&2
    exit 1
  fi
  base="$(basename "$f")"
  atomic_install_file "$f" "$SOLID_HOME/$base" 0644
done

# 5. Install host platform packaging plugin + any previously installed or requested target plugins
#    (keeps all installed target plugins strictly in lockstep with Solid $VERSION!).
TARGET_SLUGS="$PLATFORM"
for existing in "$SOLID_HOME"/pkg-*.solid-plugin; do
  [ -f "$existing" ] || continue
  ebase="$(basename "$existing" .solid-plugin)"
  eslug="${ebase#pkg-}"
  case " $TARGET_SLUGS " in
    *" $eslug "*) ;;
    *) TARGET_SLUGS="$TARGET_SLUGS $eslug" ;;
  esac
done

if [ -n "$EXTRA_PLATFORMS" ]; then
  if [ "$EXTRA_PLATFORMS" = "all" ]; then
    EXTRA_LIST="linux-amd64 linux-arm64 darwin-amd64 darwin-arm64 windows-amd64 windows-arm64"
  else
    EXTRA_LIST="$(printf '%s' "$EXTRA_PLATFORMS" | tr ',' ' ')"
  fi
  for p in $EXTRA_LIST; do
    nslug="$(normalize_platform_slug "$p")"
    case " $TARGET_SLUGS " in
      *" $nslug "*) ;;
      *) TARGET_SLUGS="$TARGET_SLUGS $nslug" ;;
    esac
  done
fi

for slug in $TARGET_SLUGS; do
  PKG_TARBALL="solid-pkg-${slug}-${VERSION}.tar.gz"
  PKG_FILE="pkg-${slug}.solid-plugin"
  fetch_artefact "$PKG_TARBALL" "$TMP_DIR/$PKG_TARBALL"
  verify_sha256 "$TMP_DIR/$PKG_TARBALL" "$PKG_TARBALL" "$SUMS_FILE"
  validate_tarball "$TMP_DIR/$PKG_TARBALL"
  EXTRACT_PKG_DIR="$TMP_DIR/extract-pkg-${slug}"
  mkdir -p "$EXTRACT_PKG_DIR"
  tar -xzf "$TMP_DIR/$PKG_TARBALL" -C "$EXTRACT_PKG_DIR"
  PKG_SRC="$EXTRACT_PKG_DIR/$PKG_FILE"
  if [ ! -f "$PKG_SRC" ] || [ -L "$PKG_SRC" ]; then
    echo "error: expected $PKG_FILE inside $PKG_TARBALL" >&2
    exit 1
  fi
  atomic_install_file "$PKG_SRC" "$SOLID_HOME/$PKG_FILE" 0644
done

ln -sf "$SOLID_HOME/solid" "$BIN_DIR/solid"

if [ "${SOLID_NO_MODIFY_PATH:-0}" != "1" ] && [ -z "${SOLID_BIN_DIR:-}" ]; then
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
fi

VER="$("$SOLID_HOME/solid" --version 2>/dev/null || echo "solid $VERSION")"
COUNT="$(ls -1 "$SOLID_HOME"/*.solid-plugin 2>/dev/null | wc -l | tr -d ' ')"
PKG_COUNT="$(ls -1 "$SOLID_HOME"/pkg-*.solid-plugin 2>/dev/null | wc -l | tr -d ' ')"
LANG_COUNT="$((COUNT - PKG_COUNT))"
printf 'Installed %s + %s plugins (%s language/site + %s platform packagers) -> %s (linked %s/solid)\n' \
  "$VER" "$COUNT" "$LANG_COUNT" "$PKG_COUNT" "$SOLID_HOME" "$BIN_DIR"
printf 'To add other target platforms later: solid plugins install pkg-windows-arm64\n'
