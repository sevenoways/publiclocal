#!/bin/sh
# Verifies that every version and date in the repository agrees with the
# release being made. Run by scripts/release.sh and by the Release workflow.
set -eu
cd "$(dirname "$0")/.."
v=${1:?usage: scripts/check-release.sh X.Y.Z}
v=${v#v}
echo "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "check-release: not a version: $v" >&2; exit 1; }
fail=0
check() { # file, pattern, description
  grep -Eq "$2" "$1" || { echo "check-release: $1: $3" >&2; fail=1; }
}
check vscode/package.json "\"version\": \"$v\"" "extension version is not $v"
check browser-extension/manifest.json "\"version\": \"$v\"" "browser extension version is not $v"
check packaging/scoop/publiclocal.json "\"version\": \"$v\"" "scoop manifest version is not $v"
check packaging/scoop/publiclocal.json "v$v/publiclocal_$v" "scoop manifest URLs are not v$v"
month=$(date -u +"%B %Y")
check site/index.html "Last updated [0-9]+ $month" "footer date is not this month"
check site/docs.html "Updated [0-9]+ $month" "docs stamp is not this month"
check site/sitemap.xml "<lastmod>$(date -u +%Y-%m)" "sitemap lastmod is not this month"
if git grep -q "Co-Authored-By: Claude" -- ':!scripts/check-release.sh' 2>/dev/null; then
  echo "check-release: a file carries an AI co-author line" >&2; fail=1
fi
[ "$fail" = 0 ] && echo "check-release: $v looks consistent"
exit $fail
