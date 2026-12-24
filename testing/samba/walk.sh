#!/bin/sh
# Empties `media` on one server that up.sh started, or on all of them, and puts a few folders of
# small files there for a person to look through.
#
#   SMB_SHARE_PASS_DIR=<folder given to up.sh> walk.sh <variant>|all
#
# What the wire tests need is gone after this: down.sh and up.sh bring it back.
set -eu

. "$(dirname "$0")/variants.sh"

for each in $wanted; do
  variant "$each"
  echo "== $name"
  "$engine" exec -i -u rig "$container" sh -eu -s <<'EOF'
find /share -mindepth 1 -delete
cd /share
put() {
  mkdir -p "$(dirname "$1")"
  yes "$1" | head -c "$2" > "$1"
}
put Documents/Notes.txt 2048
put Documents/Letter.txt 4096
put Music/Track.txt 3072
put 'Películas/Año nuevo – 千.txt' 5120
find . -type f -exec ls -l {} +
EOF
done
