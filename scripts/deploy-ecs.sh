#!/usr/bin/env bash
# Gated deployment entrypoint for Solid Hosted ECS services (`solid-daemon`, `solid-bastion`, `solid-vnet`).
# Enforces that all required CI checks on `grexie/solid-hosted` are green for the exact
# commit SHA being deployed before building, pushing to ECR, or updating ECS task definitions.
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
  echo "[dry-run] CI release gate passed for ${REPO}@${SHA}; ECS deployment is authorised."
  exit 0
fi

echo "==> CI gate passed for ${REPO}@${SHA}."
echo "==> Proceed with Vault-authenticated ECR build/push and CloudFormation/ECS rollout for commit ${SHA}."
