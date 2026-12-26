#!/usr/bin/env bash
# Releases a version: scripts/release.sh 1.2.3 [--dry-run]
#
# Turns the "Не выпущено" section of CHANGELOG.md (and "Unreleased" of
# CHANGELOG.en.md) into the section of the new version, points
# docker-compose.yml at the new images, commits, pushes main and creates the
# GitHub release with the Russian section as its notes. The tag makes CI
# build and publish the images.
#
# --dry-run prints the release notes and changes nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:-}
dry=${2:-}
unreleased='## Не выпущено'
die() { echo "release: $*" >&2; exit 1; }

[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "usage: scripts/release.sh X.Y.Z [--dry-run]"
[[ -z $dry || $dry == --dry-run ]] || die "unknown argument: $dry"
command -v gh >/dev/null || die "the gh CLI is required"

# The text between the unreleased heading and the next version heading.
notes=$(awk -v h="$unreleased" '
  $0 == h { on = 1; next }
  on && /^## / { exit }
  on { print }' CHANGELOG.md | sed -e '/./,$!d' | sed -e ':a' -e '/^\n*$/{$d;N;ba' -e '}')
[[ -n ${notes//[[:space:]]/} ]] || die "the \"$unreleased\" section of CHANGELOG.md is empty: describe the changes first"
# The English changelog is kept in step: its section must be filled in too.
notes_en=$(awk '
  $0 == "## Unreleased" { on = 1; next }
  on && /^## / { exit }
  on { print }' CHANGELOG.en.md)
[[ -n ${notes_en//[[:space:]]/} ]] || die "the \"## Unreleased\" section of CHANGELOG.en.md is empty: translate the changes first"

body="$notes

## Обновление

\`\`\`sh
git pull
docker compose pull && docker compose up -d
\`\`\`

Если вы собираете образы сами, добавьте \`-f docker-compose.build.yml --build\`.

## Образы

\`\`\`
ghcr.io/zqpmv/berth-panel:$version
ghcr.io/zqpmv/berth-caddy:$version
\`\`\`"

if [[ $dry == --dry-run ]]; then
  printf 'Berth %s\n\n%s\n' "$version" "$body"
  exit 0
fi

[[ $(git branch --show-current) == main ]] || die "switch to main first"
# Untracked files do not get into the release commit and do not block it.
[[ -z $(git status --porcelain --untracked-files=no) ]] || die "the working tree has uncommitted changes"
git fetch -q origin main --tags
[[ $(git rev-parse HEAD) == $(git rev-parse origin/main) ]] || die "main differs from origin/main: pull or push first"
! git rev-parse -q --verify "refs/tags/v$version" >/dev/null || die "tag v$version already exists"
# What is released must have passed CI.
ci=$(gh run list --workflow ci.yml --branch main --commit "$(git rev-parse HEAD)" --limit 1 --json conclusion --jq '.[0].conclusion // "none"')
[[ $ci == success ]] || die "CI for the current commit is \"$ci\", not success"

today=$(date +%Y-%m-%d)
awk -v h="$unreleased" -v v="$version" -v d="$today" '
  $0 == h { print h; print ""; print "## " v " — " d; next }
  { print }' CHANGELOG.md > CHANGELOG.md.new && mv CHANGELOG.md.new CHANGELOG.md
awk -v v="$version" -v d="$today" '
  $0 == "## Unreleased" { print; print ""; print "## " v " — " d; next }
  { print }' CHANGELOG.en.md > CHANGELOG.en.md.new && mv CHANGELOG.en.md.new CHANGELOG.en.md
sed -i -E "s#(ghcr\.io/zqpmv/berth-(panel|caddy)):[0-9]+\.[0-9]+\.[0-9]+#\1:$version#" docker-compose.yml
[[ $(grep -c "ghcr.io/zqpmv/berth-.*:$version\$" docker-compose.yml) == 2 ]] || die "docker-compose.yml: expected two images at $version"

git commit -qam "Release $version"
git push -q origin main
gh release create "v$version" --target "$(git rev-parse HEAD)" --title "Berth $version" --notes "$body"
echo "Released v$version. The images appear once the tag's CI run finishes: gh run watch"
