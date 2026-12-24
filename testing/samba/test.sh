#!/bin/sh
# Runs the wire tests against one server that up.sh started, or against all of them in turn, then
# checks on each server what the tests say it should hold.
#
#   SMB_SHARE_PASS_DIR=<folder given to up.sh> test.sh <variant>|all
#
# What a run printed is kept in <folder>/<variant>.log.
set -eu

. "$(dirname "$0")/variants.sh"

failed=
for each in $wanted; do
  variant "$each"
  log=$pass_dir/$name.log
  echo "== $name"
  (cd "$repo" &&
    SMB_SHARE_ADDR=127.0.0.1:$port \
    SMB_SHARE_PASS_FILE=$pass_file \
    SMB_SHARE_DIALECT=$dialect \
    SMB_SHARE_ENCRYPTION=$encryption \
    SMB_SHARE_GUESTS=$guests \
      cargo test --locked --test wire -- --ignored --nocapture) > "$log" 2>&1 ||
    failed="$failed $name"
  grep -oE 'CONNECTION .*|test result.*' "$log" || true
  "$here/verify.sh" "$name" < "$log" || failed="$failed $name(verify)"
done

[ -z "$failed" ] || { echo "failed:$failed" >&2; exit 1; }
