#!/bin/sh
# Removes the containers and password files that up.sh made, and each image nothing uses any more.
#
#   SMB_SHARE_PASS_DIR=<folder given to up.sh> down.sh <variant>|all
set -eu

. "$(dirname "$0")/variants.sh"

for each in $wanted; do
  variant "$each"
  "$engine" rm -f --ignore "$container" > /dev/null
  if "$engine" image exists "$image" &&
    [ -z "$("$engine" ps -a -q --filter "ancestor=$image")" ]; then
    "$engine" rmi "$image" > /dev/null
  fi
  rm -f "$pass_file"
done
