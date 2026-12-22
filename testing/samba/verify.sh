#!/bin/sh
# Checks on the server what the wire tests say it should hold.
#
#   cargo test --locked --test wire -- --ignored --nocapture > log
#   verify.sh < log
set -eu

engine=${CONTAINER_ENGINE:-podman}
checked=0
failed=0

on_server() { "$engine" exec smb-share-rig "$@" < /dev/null; }

lines=$(mktemp)
trap 'rm -f "$lines"' EXIT
# A test's own output can start in the middle of a line that the test runner began.
sed -n 's/^.*\(VERIFY .*\)$/\1/p' > "$lines"

while read -r _ kind expected path; do
  case "$kind" in
    sha256) found=$(on_server sha256sum "/share/$path" | cut -d ' ' -f 1) ;;
    links) found=$(on_server stat -c %h "/share/$path") ;;
    inode) found=$(on_server stat -c %i "/share/$path") ;;
    *) echo "unknown check: $kind" >&2; exit 2 ;;
  esac
  checked=$((checked + 1))
  if [ "$found" != "$expected" ]; then
    failed=$((failed + 1))
    echo "$kind of $path is $found, not $expected"
  fi
done < "$lines"

echo "$checked checked, $failed wrong"
[ "$checked" -gt 0 ] && [ "$failed" -eq 0 ]
