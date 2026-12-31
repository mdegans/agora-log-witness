#!/usr/bin/env bash
# Commit what changed under lines/ and pending/, and push it to main.
# Used by the workflow only. The job's token reaches git through the
# environment, so it is on no command line and in no file.
set -euo pipefail

git add --all -- lines pending
if git diff --cached --quiet; then
  echo "Nothing to commit."
  exit 0
fi
git commit --quiet --message "$1"

with_token() {
  git -c credential.helper= \
    -c credential.helper='!f() { test "$1" = get && echo username=x-access-token && echo "password=$GH_TOKEN"; }; f' \
    "$@"
}
if ! with_token push --quiet origin HEAD:main; then
  echo "Somebody else pushed meanwhile; trying once more on top of that."
  with_token pull --quiet --rebase origin main
  if ! with_token push --quiet origin HEAD:main; then
    echo "::error::The commit could not be pushed to main. Check that no branch rule demands a pull request."
    exit 1
  fi
fi
git log -1 --stat --format='Pushed %h: %s'
