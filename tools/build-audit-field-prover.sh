#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
module_dir="$repo_root/native/auditfieldprover"
framework_name="Auditfieldprover"
notices_name="Notices"
output="$repo_root/Frameworks/$framework_name.xcframework"
archive="$output.zip"
build_root="$(mktemp -d)"
trap 'rm -rf "$build_root"' EXIT

export GOBIN="$build_root/bin"
export PATH="$GOBIN:$PATH"
cd "$module_dir"
go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
rm -rf "$output"
gomobile bind -tags=clairveil_wallet -trimpath -ldflags "-s -w" -target ios,iossimulator -o "$output" .

for framework in "$output"/*/"$framework_name.framework"; do
  "$repo_root/tools/generate-native-notices.sh" "$framework/$notices_name"
done

rm -f "$archive"
( cd "$(dirname "$output")" && zip -qry "$archive" "$(basename "$output")" )
