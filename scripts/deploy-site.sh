#!/usr/bin/env bash
# Gated deployment entrypoint for the Solid Hosted website (`https://solid.grexie.com`).
# Enforces that all required CI checks on `grexie/solid-hosted` are green for the exact
# commit SHA being deployed before building or uploading any site artefact.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DRY_RUN=0
SHA=""
REPO="${SOLID_CI_REPO:-grexie/solid-hosted}"

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --sha)     SHA="$2"; shift 2 ;;
    --repo)    REPO="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run] [--sha <commit>] [--repo <owner/repo>]"
      exit 0
      ;;
    *) echo "error: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

cd "$REPO_ROOT"
if [ -z "$SHA" ]; then
  if [ "$DRY_RUN" -eq 0 ] && [ -n "$(git status --porcelain)" ]; then
    echo "error: refusing to deploy dirty working tree; commit and push so CI verifies the exact commit." >&2
    exit 1
  fi
  SHA="$(git rev-parse HEAD)"
fi

# Mandatory CI release gate — fails non-zero if any required check failed, was cancelled, or has not finished.
bash "${SCRIPT_DIR}/ci-release-gate.sh" --repo "$REPO" --sha "$SHA"

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[dry-run] CI release gate passed for ${REPO}@${SHA}; site deployment is authorised."
  exit 0
fi

echo "==> Building solid-hosted website (.solid) for ${REPO}@${SHA} ..."
SOLID_BIN="${SOLID_BIN:-solid}"
OUT_SOLID="${REPO_ROOT}/dist/solid-site-${SHA:0:12}.solid"
mkdir -p "${REPO_ROOT}/dist"
"$SOLID_BIN" build --pages "${REPO_ROOT}/site" --name solid-site -o "$OUT_SOLID"
echo "==> Built verified site bundle: ${OUT_SOLID}"
echo "==> Upload ${OUT_SOLID} to Solid Hosted app_solid-site via authenticated MCP / deploy pipeline."
