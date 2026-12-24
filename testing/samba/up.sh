#!/bin/sh
# Builds and starts one of the Samba servers the wire tests run against, or all of them, on
# 127.0.0.1 only. variants.sh lists them.
#
#   SMB_SHARE_PASS_DIR=<folder outside the repository> up.sh <variant>|all
#
# Each server's user is `rig`, with a random password in <folder>/<variant>.pass, readable by its
# owner only.
set -eu

. "$(dirname "$0")/variants.sh"

in_container() { "$engine" exec -i "$container" "$@"; }

start() {
  variant "$1"
  if "$engine" container exists "$container"; then
    echo "$container is there already: down.sh $name removes it" >&2
    exit 1
  fi
  "$engine" build --build-arg "ALPINE=$alpine" -t "$image" "$here"

  rm -f "$pass_file"
  (umask 077 && od -An -N24 -tx1 /dev/urandom | tr -d ' \n' > "$pass_file")

  "$engine" run -d --name "$container" --no-healthcheck \
    -p "127.0.0.1:$port:445" \
    --tmpfs /small:rw,size=8m,mode=0777 \
    "$image" "$name" > /dev/null

  { cat "$pass_file"; echo; cat "$pass_file"; echo; } | in_container smbpasswd -s -a rig

  until in_container nc -z 127.0.0.1 445 < /dev/null; do
    if [ "$("$engine" inspect -f '{{.State.Running}}' "$container")" != true ]; then
      echo "the server stopped:" >&2
      "$engine" logs "$container" >&2
      exit 1
    fi
  done

  "$engine" exec -u rig "$container" sh /etc/samba/seed.sh
  # Sets the read-only attribute as a client does, since the server keeps it in its own form.
  # Where no client can open a share, there is nobody to set it for.
  if [ "$dialect $encryption" != "2.1 always" ]; then
    { echo "username = rig"; printf 'password = '; cat "$pass_file"; echo; } |
      in_container smbclient //127.0.0.1/media -A /dev/stdin -c 'setmode seed/read-only +r'
  fi

  echo "$container is up on 127.0.0.1:$port, Samba $(in_container smbd --version < /dev/null)"
}

for each in $wanted; do
  start "$each"
done
