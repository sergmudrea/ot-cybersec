#!/usr/bin/env bash
# init-repo.sh — initialise the ot-cybersec repo locally and push to GitHub.
# Run from inside the ot-cybersec/ folder. Requires: git, and gh (optional, to create the remote).
set -euo pipefail

OWNER="sergmudrea"
REPO="ot-cybersec"
VISIBILITY="private"   # change to "public" if you want it public

git init -b main
git add .
git commit -m "Initial commit: OT/ICS defense-in-depth playbook (L0–L6)"

if command -v gh >/dev/null 2>&1; then
  # Creates the GitHub repo under your account and pushes.
  gh repo create "${OWNER}/${REPO}" --"${VISIBILITY}" --source=. --remote=origin --push
  echo "Created and pushed to https://github.com/${OWNER}/${REPO}"
else
  echo "gh not found. Create the repo on GitHub manually, then run:"
  echo "  git remote add origin https://github.com/${OWNER}/${REPO}.git"
  echo "  git push -u origin main"
fi
