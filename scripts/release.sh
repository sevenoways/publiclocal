#!/bin/sh
# Prepares a release: bumps every version and date the repository carries,
# checks they agree, and tags. Usage: scripts/release.sh 1.6.0
set -eu
cd "$(dirname "$0")/.."
v=${1:?usage: scripts/release.sh X.Y.Z}
case "$v" in v*) v=${v#v} ;; esac
echo "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "not a version: $v" >&2; exit 1; }
today=$(date -u +%Y-%m-%d)
pretty=$(date -u +"%-d %B %Y" 2>/dev/null || date -u +"%e %B %Y" | sed 's/^ //')
major=${v%%.*}; minor=${v#*.}; minor=${minor%%.*}

# Site: the footer, the docs stamp, structured data and the sitemap.
sed -i.bak -E "s/Last updated [0-9]+ [A-Za-z]+ [0-9]{4}/Last updated $pretty/" site/index.html
sed -i.bak -E "s/Updated [0-9]+ [A-Za-z]+ [0-9]{4} · v[0-9.]+/Updated $pretty · v$major.$minor/" site/docs.html
sed -i.bak -E "s/\"dateModified\":\"[0-9-]+\"/\"dateModified\":\"$today\"/g" site/docs.html site/ngrok-alternative.html site/recipes/*.html site/verify/*.html 2>/dev/null || true
sed -i.bak -E "s#<lastmod>[0-9-]+</lastmod>#<lastmod>$today</lastmod>#g" site/sitemap.xml
# Extension manifests and package managers.
sed -i.bak -E "s/\"version\": \"[0-9.]+\"/\"version\": \"$v\"/" vscode/package.json browser-extension/manifest.json packaging/scoop/publiclocal.json
sed -i.bak -E "s#v[0-9.]+/publiclocal_[0-9.]+#v$v/publiclocal_$v#g" packaging/scoop/publiclocal.json
find . -name '*.bak' -not -path './node_modules/*' -delete
(cd vscode && npm version "$v" --no-git-tag-version --allow-same-version >/dev/null 2>&1 || true)

scripts/check-release.sh "$v"
git add site vscode/package.json vscode/package-lock.json browser-extension/manifest.json packaging/scoop/publiclocal.json
git commit -q -m "Release $v" || true
git tag "v$v"
echo "Tagged v$v. Push with: git push origin main v$v"
