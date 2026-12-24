#!/bin/sh
# Checks on the server what the wire tests say it should hold.
#
#   SMB_SHARE_PASS_DIR=<folder given to up.sh> verify.sh <variant> < log
set -eu

. "$(dirname "$0")/variants.sh"
variant "$wanted"
checked=0
failed=0

on_server() { "$engine" exec "$container" "$@" < /dev/null; }

lines=$(mktemp)
trap 'rm -f "$lines"' EXIT
# A test's own output can start in the middle of a line that the test runner began.
sed -n 's/^.*\(VERIFY .*\)$/\1/p' > "$lines"

while read -r _ kind expected path; do
  if [ "$kind" = inode ] && [ "$file_ids" = own ]; then
    echo "inode of $path is not checked: this server gives files ids of its own"
    continue
  fi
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
