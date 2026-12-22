#!/usr/bin/env bash
set -euo pipefail

destination="${1:?usage: $0 <notices directory>}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$destination"
cp "$repo_root/LICENSE" "$destination/CLAIRVEIL_LICENSE"
cp "$repo_root/NOTICE" "$destination/CLAIRVEIL_NOTICE"
goroot="$(go env GOROOT)"
runtime_license="$goroot/LICENSE"
[[ -f "$runtime_license" ]] || runtime_license="$(dirname "$goroot")/LICENSE"
[[ -f "$runtime_license" ]] || { echo "Go runtime license is missing." >&2; exit 1; }
cp "$runtime_license" "$destination/GO_RUNTIME_LICENSE"
gobind_runtime_package="golang.org/x/mobile/bind/seq"
shopt -s nocaseglob
cd "$repo_root/native/auditfieldprover"
go list -tags=clairveil_wallet -mod=readonly -deps -f '{{with .Module}}{{.Path}}|{{.Dir}}{{end}}' . "$gobind_runtime_package" | sort -u | while IFS='|' read -r module directory; do
  [[ -n "$directory" ]] || continue
  name="${module//\//_}"
  for license in "$directory"/LICENSE* "$directory"/LICENCE* "$directory"/COPYING* "$directory"/NOTICE* "$directory"/PATENTS*; do
    [[ -f "$license" ]] || continue
    cp "$license" "$destination/${name}_$(basename "$license")"
  done
done
