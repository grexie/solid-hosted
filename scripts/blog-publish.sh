#!/usr/bin/env bash
# Publish or update Solid Blog posts in the private S3 bucket using Grexie Vault.
#
# Security guarantees:
# - Zero hardcoded AWS credentials, secrets, or account IDs.
# - All AWS S3 calls execute via `vault --identity "${VAULT_IDENTITY:-solid-blog}" aws s3api ...`.
# - Validates frontmatter, slug, strict calendar date, images (<= 8 MiB, allowlisted extensions),
#   and XML/RSS 2.0 safety BEFORE any upload.
# - Uploads referenced images first, then the Markdown post, then conditionally updates `index.json`.
# - Create-only by default (`--if-none-match "*"`) so new posts never clobber existing posts.
# - Updates require `--update` and use conditional `--if-match <etag>` optimistic locking.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VAULT_IDENTITY="${VAULT_IDENTITY:-solid-blog}"
BUCKET="${SOLID_BLOG_BUCKET:-}"
MODE="create"
POST_ETAG=""
DRY_RUN=0
SYNC_README=0
ASSETS_DIR=""
POST_FILE=""

usage() {
  cat <<'EOF'
Usage:
  SOLID_BLOG_BUCKET=<bucket> ./scripts/blog-publish.sh [--dry-run] [--assets-dir <dir>] <post.md>
  SOLID_BLOG_BUCKET=<bucket> ./scripts/blog-publish.sh --update --etag '"<etag>"' [--dry-run] <post.md>
  SOLID_BLOG_BUCKET=<bucket> ./scripts/blog-publish.sh --sync-readme [--dry-run]

Options:
  --update             Update an existing published post (requires --etag)
  --etag <etag>        Expected current S3 ETag for conditional --if-match upload
  --assets-dir <dir>   Base directory containing images/<slug>/... (defaults to post's directory)
  --sync-readme        Upload blog/README.txt (internal bucket authoring guide)
  --dry-run            Validate and print S3 commands without uploading
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --update) MODE="update"; shift ;;
    --etag) POST_ETAG="${2:-}"; shift 2 ;;
    --assets-dir) ASSETS_DIR="${2:-}"; shift 2 ;;
    --sync-readme) SYNC_README=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Error: unknown option $1" >&2; usage >&2; exit 2 ;;
    *)
      if [[ -n "$POST_FILE" ]]; then
        echo "Error: specify a single post file per invocation." >&2
        exit 2
      fi
      POST_FILE="$1"
      shift
      ;;
  esac
done

if [[ -z "$BUCKET" && "$DRY_RUN" -eq 0 ]]; then
  echo "Error: SOLID_BLOG_BUCKET environment variable is required." >&2
  exit 2
fi
BUCKET="${BUCKET:-<SOLID_BLOG_BUCKET>}"

s3api() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] vault --identity %q aws s3api' "$VAULT_IDENTITY"
    for arg in "$@"; do
      printf ' %q' "$arg"
    done
    printf '\n'
    return 0
  fi
  vault --identity "$VAULT_IDENTITY" aws s3api "$@"
}

image_content_type() {
  local lower
  lower="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in
    *.png) echo "image/png" ;;
    *.jpg|*.jpeg) echo "image/jpeg" ;;
    *.webp) echo "image/webp" ;;
    *.gif) echo "image/gif" ;;
    *.avif) echo "image/avif" ;;
    *.svg) echo "image/svg+xml" ;;
    *) echo "application/octet-stream" ;;
  esac
}

if [[ "$SYNC_README" -eq 1 ]]; then
  README_PATH="${REPO_ROOT}/blog/README.txt"
  if [[ ! -f "$README_PATH" ]]; then
    echo "Error: ${README_PATH} not found." >&2
    exit 1
  fi
  echo "Syncing internal bucket guide README.txt -> s3://${BUCKET}/README.txt"
  s3api put-object \
    --bucket "$BUCKET" \
    --key "README.txt" \
    --body "$README_PATH" \
    --content-type "text/plain; charset=utf-8" \
    --cache-control "no-store"
  if [[ -z "$POST_FILE" ]]; then
    exit 0
  fi
fi

if [[ -z "$POST_FILE" ]]; then
  echo "Error: path to a Markdown post file is required." >&2
  usage >&2
  exit 2
fi

if [[ "$MODE" == "update" && -z "$POST_ETAG" ]]; then
  echo "Error: --update requires --etag '<current-etag>' for safe conditional upload." >&2
  exit 2
fi

if [[ -z "$ASSETS_DIR" ]]; then
  ASSETS_DIR="$(cd "$(dirname "$POST_FILE")" && pwd)"
fi

echo "Validating ${POST_FILE}..."
META_JSON="$(node "${SCRIPT_DIR}/blog-validate.mjs" --require-images --assets-dir "$ASSETS_DIR" --emit-meta "$POST_FILE")"
SLUG="$(node -e 'const m = JSON.parse(process.argv[1]); console.log(m.slug);' "$META_JSON")"
LOCAL_IMAGES="$(node -e 'const m = JSON.parse(process.argv[1]); for (const img of m.local_images || []) console.log(img);' "$META_JSON")"

if [[ -n "$LOCAL_IMAGES" ]]; then
  while IFS= read -r rel_img; do
    [[ -z "$rel_img" ]] && continue
    img_path="${ASSETS_DIR}/${rel_img}"
    ct="$(image_content_type "$rel_img")"
    echo "Uploading image ${rel_img} (${ct})..."
    if [[ "$MODE" == "create" ]]; then
      s3api put-object \
        --bucket "$BUCKET" \
        --key "$rel_img" \
        --body "$img_path" \
        --content-type "$ct" \
        --cache-control "public, max-age=3600" \
        --if-none-match "*"
    else
      s3api put-object \
        --bucket "$BUCKET" \
        --key "$rel_img" \
        --body "$img_path" \
        --content-type "$ct" \
        --cache-control "public, max-age=3600"
    fi
  done <<< "$LOCAL_IMAGES"
fi

POST_KEY="${SLUG}.md"
if [[ "$MODE" == "create" ]]; then
  echo "Creating new post s3://${BUCKET}/${POST_KEY} (--if-none-match \"*\")..."
  s3api put-object \
    --bucket "$BUCKET" \
    --key "$POST_KEY" \
    --body "$POST_FILE" \
    --content-type "text/markdown; charset=utf-8" \
    --cache-control "no-cache" \
    --if-none-match "*"
else
  echo "Updating existing post s3://${BUCKET}/${POST_KEY} (--if-match ${POST_ETAG})..."
  s3api put-object \
    --bucket "$BUCKET" \
    --key "$POST_KEY" \
    --body "$POST_FILE" \
    --content-type "text/markdown; charset=utf-8" \
    --cache-control "no-cache" \
    --if-match "$POST_ETAG"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CUR_INDEX="${TMP_DIR}/index.current.json"
NEXT_INDEX="${TMP_DIR}/index.next.json"
INDEX_ETAG=""

if [[ "$DRY_RUN" -eq 0 ]]; then
  if INDEX_ETAG="$(vault --identity "$VAULT_IDENTITY" aws s3api get-object \
      --bucket "$BUCKET" \
      --key "index.json" \
      "$CUR_INDEX" \
      --query ETag \
      --output text 2>/dev/null)"; then
    echo "Fetched existing index.json (ETag: ${INDEX_ETAG})"
  else
    INDEX_ETAG=""
    printf '[]\n' > "$CUR_INDEX"
    echo "No existing index.json found; will create new manifest (--if-none-match \"*\")."
  fi
else
  printf '[]\n' > "$CUR_INDEX"
fi

node "${SCRIPT_DIR}/blog-validate.mjs" \
  --require-images \
  --assets-dir "$ASSETS_DIR" \
  --merge-index "$CUR_INDEX" \
  --out-index "$NEXT_INDEX" \
  "$POST_FILE" >/dev/null

if [[ -n "$INDEX_ETAG" ]]; then
  echo "Updating index.json (--if-match ${INDEX_ETAG})..."
  s3api put-object \
    --bucket "$BUCKET" \
    --key "index.json" \
    --body "$NEXT_INDEX" \
    --content-type "application/json; charset=utf-8" \
    --cache-control "no-cache" \
    --if-match "$INDEX_ETAG"
else
  echo "Creating index.json (--if-none-match \"*\")..."
  s3api put-object \
    --bucket "$BUCKET" \
    --key "index.json" \
    --body "$NEXT_INDEX" \
    --content-type "application/json; charset=utf-8" \
    --cache-control "no-cache" \
    --if-none-match "*"
fi

echo "Done: https://solid.grexie.com/blog/${SLUG}/"
