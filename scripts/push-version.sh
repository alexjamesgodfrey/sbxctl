#!/usr/bin/env bash
# Put the release's commit on main (.github/workflows/release.yml). When main moved since it was
# checked out, that is merged in first and the push tried again. A conflict (someone set the
# version themselves) stops the release, with nothing pushed.
set -euo pipefail
for try in 1 2 3 4 5; do
  if git push origin HEAD:main; then exit 0; fi
  echo "main moved meanwhile (try $try): merging it" >&2
  git fetch origin main
  git merge --no-edit -m "Merge main, which moved while it was released" FETCH_HEAD
done
echo "main moved five times in a row: run the release again" >&2
exit 1
