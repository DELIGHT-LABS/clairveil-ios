#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

release="$(sed -n 's/^## \([0-9][0-9.]*\)$/\1/p' CHANGELOG.md | head -n 1)"
if [ -z "$release" ]; then
  echo "CHANGELOG.md has no release heading" >&2
  exit 1
fi

test_lines="$(mktemp)"
trap 'rm -f "$test_lines"' EXIT
find Tests -name '*.swift' -exec cat {} + | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | sort -u > "$test_lines"

failures=0
while IFS= read -r document; do
  block=0
  manifest=0
  number=0
  while IFS= read -r line; do
    number=$((number + 1))
    case "$line" in
      '```swift')
        block=1
        manifest=0
        continue
        ;;
      '```')
        block=0
        continue
        ;;
    esac
    [ "$block" -eq 1 ] || continue
    trimmed="$(printf '%s' "$line" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -n "$trimmed" ] || continue
    case "$trimmed" in
      *'.package(url:'*)
        manifest=1
        if [[ "$trimmed" != *"from: \"$release\""* ]]; then
          echo "$document:$number: dependency does not name release $release" >&2
          failures=$((failures + 1))
        fi
        continue
        ;;
    esac
    [ "$manifest" -eq 0 ] || continue
    if ! grep -Fxq -- "$trimmed" "$test_lines"; then
      echo "$document:$number: line appears in no test file: $trimmed" >&2
      failures=$((failures + 1))
    fi
  done < "$document"
done < <(find . -maxdepth 1 -name 'README*.md'; find Sources -path '*.docc/*.md')

if [ "$failures" -ne 0 ]; then
  exit 1
fi
