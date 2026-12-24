#!/bin/sh
# Removes the container, its image and the password file that up.sh made.
set -eu

engine=${CONTAINER_ENGINE:-podman}
pass_file=${SMB_SHARE_PASS_FILE:?set it to the file given to up.sh}

"$engine" rm -f --ignore smb-share-rig > /dev/null
if "$engine" image exists smb-share-rig; then
  "$engine" rmi smb-share-rig > /dev/null
fi
rm -f "$pass_file"
