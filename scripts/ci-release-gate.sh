#!/usr/bin/env bash
# Release & Deployment CI Gate for grexie/solid-hosted.
# Refuses to proceed unless ALL required CI checks for the exact target commit SHA
# have completed with conclusion == "success" (blocks on failure, cancelled, queued,
# in_progress, or missing check runs).
set -euo pipefail

REPO="${SOLID_CI_REPO:-grexie/solid-hosted}"
SHA=""
REQUIRED_CHECKS=(
  "Workspace Security & Control-Plane Tests"
  "Validate Solid Blog Drafts & Scripts (Zero Prod Secrets)"
  "Solid Hosted Rust Test Suite"
  "Live RSS 2.0 & Blog Smoke Validation (main)"
)

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="$2"; shift 2 ;;
    --sha)  SHA="$2"; shift 2 ;;
    *) echo "error: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

if [ -z "$SHA" ]; then
  SHA="$(git rev-parse HEAD)"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required for ci-release-gate.sh" >&2
  exit 1
fi

echo "==> Checking CI release gate for ${REPO}@${SHA} ..."

if [ -n "${GH_TOKEN:-}" ] || [ -n "${GITHUB_TOKEN:-}" ]; then
  TOKEN="${GH_TOKEN:-${GITHUB_TOKEN}}"
  RESP="$(curl -fsSL \
    -H "Accept: application/vnd.github+json" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    "https://api.github.com/repos/${REPO}/commits/${SHA}/check-runs?per_page=100")"
elif command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  RESP="$(gh api "repos/${REPO}/commits/${SHA}/check-runs?per_page=100")"
else
  RESP="$(curl -fsSL \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    "https://api.github.com/repos/${REPO}/commits/${SHA}/check-runs?per_page=100")"
fi

RESP="$RESP" python3 - "$REPO" "$SHA" "${REQUIRED_CHECKS[@]}" <<'PY'
import json, os, sys

repo = sys.argv[1]
sha = sys.argv[2]
required = sys.argv[3:]
data = json.loads(os.environ["RESP"])
runs = data.get("check_runs", [])

# Keep the most recent run per check name (highest id)
latest_by_name = {}
for r in runs:
    name = r.get("name", "")
    prev = latest_by_name.get(name)
    if prev is None or int(r.get("id", 0)) > int(prev.get("id", 0)):
        latest_by_name[name] = r

failures = []
for req in required:
    r = latest_by_name.get(req)
    if r is None:
        failures.append(f"MISSING: '{req}' has not run for {sha}")
    else:
        st = r.get("status")
        conc = r.get("conclusion")
        url = r.get("html_url", "")
        if st != "completed" or conc != "success":
            failures.append(f"BLOCKED: '{req}' status={st} conclusion={conc} ({url})")
        else:
            print(f"  [PASS] {req} ({url})")

if failures:
    print(f"\nERROR: CI release gate BLOCKED deployment of {repo}@{sha}:", file=sys.stderr)
    for f in failures:
        print(f"  - {f}", file=sys.stderr)
    sys.exit(1)

print(f"\nOK: All {len(required)} required CI checks passed for {repo}@{sha}.")
PY
