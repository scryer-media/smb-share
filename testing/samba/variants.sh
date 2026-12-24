# Sourced by the other scripts: what each variant is, and what a client finds there.
#
#   alpine      the Alpine release, which decides the Samba version
#   port        the port on 127.0.0.1
#   dialect     what is negotiated: 2.1, 3.0, 3.0.2 or 3.1.1
#   encryption  off, offered (when the client asks) or always (whether it asks or not)
#   signing     fast when this Samba has AES-GMAC for a client that speaks 3.1.1, or slow
#   guests      yes when there is a share for guests
#   anonymous   what a client gets that signs in as nobody: let-in, no-share (a session, and no
#               share for it), no-session, or encrypted (answers it has no key to read)
#   opens       no when nobody can open a share, which is so where encryption is required and the
#               dialect has none
#   file_ids    inode, or own when the server makes up a file's id from the time it was made
variants='default-423 default-418 default-412 smb21 smb21-encrypted smb30 smb302
  smb311-signed smb311-encrypted smb311-desired guest guest-signed'

variant() {
  guests=no anonymous=no-share opens=yes
  case "$1" in
    default-423)      alpine=3.24 port=14460 dialect=3.1.1 encryption=offered ;;
    default-418)      alpine=3.19 port=14461 dialect=3.1.1 encryption=offered ;;
    default-412)      alpine=3.12 port=14462 dialect=3.1.1 encryption=offered ;;
    smb21)            alpine=3.12 port=14463 dialect=2.1   encryption=off ;;
    smb21-encrypted)  alpine=3.24 port=14464 dialect=2.1   encryption=always anonymous=no-session opens=no ;;
    smb30)            alpine=3.19 port=14465 dialect=3.0   encryption=always anonymous=no-session ;;
    smb302)           alpine=3.12 port=14466 dialect=3.0.2 encryption=always anonymous=encrypted ;;
    smb311-signed)    alpine=3.24 port=14467 dialect=3.1.1 encryption=off ;;
    smb311-encrypted) alpine=3.24 port=14468 dialect=3.1.1 encryption=always anonymous=no-session ;;
    smb311-desired)   alpine=3.19 port=14469 dialect=3.1.1 encryption=always ;;
    guest)            alpine=3.24 port=14470 dialect=3.1.1 encryption=offered guests=yes anonymous=let-in ;;
    guest-signed)     alpine=3.19 port=14471 dialect=3.1.1 encryption=off guests=yes anonymous=let-in ;;
    *) echo "unknown variant: $1; there are: all" $variants >&2; exit 2 ;;
  esac
  case "$alpine" in
    3.12) file_ids=own ;;
    *) file_ids=inode ;;
  esac
  case "$alpine" in
    3.19) signing=fast ;;
    *) signing=slow ;;
  esac
  name=$1
  container=weaver-smb-$1
  image=weaver-smb-samba:alpine-$alpine
  pass_file=$pass_dir/$1.pass
}

# Docker has no `exists`, so both engines are asked in a way that they share. An engine that does
# not answer ends the script: it says nothing about the container.
container_exists() {
  found=$("$engine" ps -a -q --filter "name=^$container\$") || exit 1
  [ -n "$found" ]
}
image_exists() { "$engine" image inspect "$image" > /dev/null 2>&1; }

in_container() { "$engine" exec -i "$container" "$@"; }

# A test clears the attribute and removes the file, so each run needs it put back.
put_read_only_file() {
  "$engine" exec -u rig "$container" \
    sh -c 'mkdir -p /share/seed && cd /share/seed && rm -f read-only && echo bytes > read-only'
  # Sets the read-only attribute as a client does, since the server keeps it in its own form.
  # Where no client can open a share, there is nobody to set it for.
  if [ "$opens" = yes ]; then
    { echo "username = rig"; printf 'password = '; cat "$pass_file"; echo; } |
      in_container smbclient //127.0.0.1/media -A /dev/stdin -c 'setmode seed/read-only +r'
  fi
}

# CONTAINER_ENGINE names the engine: podman, or docker. Unset, it is Podman where that is installed.
engine=${CONTAINER_ENGINE:-}
if [ -z "$engine" ]; then
  engine=podman
  command -v podman > /dev/null || ! command -v docker > /dev/null || engine=docker
fi
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
mkdir -p "${SMB_SHARE_PASS_DIR:?set it to a folder outside the repository, for the password files}"
pass_dir=$(cd "$SMB_SHARE_PASS_DIR" && pwd -P)
case "$pass_dir/" in
  "$repo"/*) echo "the password files must be outside the repository" >&2; exit 2 ;;
esac

wanted=${1:?name a variant, or all}
[ "$wanted" != all ] || wanted=$variants
