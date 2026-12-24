#!/bin/sh
# Builds and starts the Samba server the wire tests run against, on 127.0.0.1 only.
#
#   SMB_SHARE_PASS_FILE=<file outside the repository> up.sh [signed|encrypted]
#
# A random password is written to the file, readable by its owner only.
set -eu

here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
engine=${CONTAINER_ENGINE:-podman}
port=${SMB_SHARE_PORT:-14452}
mode=${1:-signed}
pass_file=${SMB_SHARE_PASS_FILE:?set it to a file outside the repository}

case "$mode" in
  signed) config=/etc/samba/smb.conf ;;
  encrypted) config=/etc/samba/smb-encrypted.conf ;;
  *) echo "unknown mode: $mode (signed or encrypted)" >&2; exit 2 ;;
esac

mkdir -p "$(dirname "$pass_file")"
pass_dir=$(cd "$(dirname "$pass_file")" && pwd -P)
case "$pass_dir/" in
  "$repo"/*) echo "the password file must be outside the repository" >&2; exit 2 ;;
esac

rm -f "$pass_file"
(umask 077 && od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$pass_file")

"$engine" build -t smb-share-rig "$here"
"$engine" run -d --name smb-share-rig \
  -p "127.0.0.1:$port:445" \
  --tmpfs /small:rw,size=8m,mode=0777 \
  smb-share-rig "$config" > /dev/null

{ cat "$pass_file"; echo; cat "$pass_file"; echo; } |
  "$engine" exec -i smb-share-rig smbpasswd -s -a rig

until "$engine" exec smb-share-rig nc -z 127.0.0.1 445; do
  if [ "$("$engine" inspect -f '{{.State.Running}}' smb-share-rig)" != true ]; then
    echo "the server stopped:" >&2
    "$engine" logs smb-share-rig >&2
    exit 1
  fi
done

# Sets the read-only attribute as a client does, since the crate only clears it.
"$engine" exec -u rig smb-share-rig sh -c 'mkdir /share/seed && echo bytes > /share/seed/read-only'
{ echo "username = rig"; printf 'password = '; cat "$pass_file"; echo; } |
  "$engine" exec -i smb-share-rig \
    smbclient //127.0.0.1/media -A /dev/stdin -c 'setmode seed/read-only +r'

# 5 GiB and 16 bytes, sparse: a marker just past 4 GiB and another at the very end.
"$engine" exec -u rig smb-share-rig sh -ec '
  mkdir /share/large
  truncate -s 5368709136 /share/large/file
  printf "past four gib 01" |
    dd of=/share/large/file bs=16 seek=4294967297 oflag=seek_bytes conv=notrunc status=none
  printf "the last bytes 2" |
    dd of=/share/large/file bs=16 seek=5368709120 oflag=seek_bytes conv=notrunc status=none
'

echo "smb-share-rig is up on 127.0.0.1:$port, $mode"
