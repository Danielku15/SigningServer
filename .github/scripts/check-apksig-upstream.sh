#!/usr/bin/env bash
# Prints the upstream commits of apksig which were not reviewed yet as Markdown list. No output means no changes.
set -euo pipefail

repository=https://android.googlesource.com/platform/tools/apksig
state="$(dirname "$0")/../../SigningServer.Android/apksig-upstream.txt"
branch=$(sed -n 's/^branch=//p' "$state" | tr -d '\r')
reviewed=$(sed -n 's/^commit=//p' "$state" | tr -d '\r')

clone=$(mktemp -d)
trap 'rm -rf "$clone"' EXIT
timeout 300 git clone --quiet --bare --filter=blob:none --single-branch --branch "$branch" "$repository" "$clone/apksig.git"
git -C "$clone/apksig.git" log --no-merges --date=short \
  --format="* %ad [%h]($repository/+/%H) \`%s\`" "$reviewed..$branch" -- src/main
