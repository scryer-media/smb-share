#!/bin/sh
# Runs the wire tests against a server that is there already, such as a Windows computer: once on a
# share that is signed, and once on a share that the server encrypts by itself.
#
#   SMB_EXTERNAL_ADDR=<address:port> SMB_EXTERNAL_USER=<user> SMB_EXTERNAL_PASS_FILE=<file> \
#   SMB_EXTERNAL_PLAIN=<share> SMB_EXTERNAL_ENCRYPTED=<share> SMB_EXTERNAL_READONLY=<share> \
#   SMB_EXTERNAL_LOG_DIR=<folder outside the repository> test.sh [plain|encrypted] [test ...]
#
# The user may write to the first two shares and only read the third. All three are empty, and
# nobody else uses them. Without an argument both runs are made, and with names only those tests.
#
# These may be left out:
#
#   SMB_EXTERNAL_SSH        what runs a command on a Windows server as an administrator, such as
#                           `ssh admin@server`. It puts the files there that some tests need, checks
#                           what the server holds afterwards, and empties the first two shares.
#   SMB_EXTERNAL_DIALECT    what is negotiated: 3.1.1
#   SMB_EXTERNAL_SIGNING    fast when the server signs with AES-GMAC, or slow: fast
#   SMB_EXTERNAL_ANONYMOUS  what a client gets that signs in as nobody, as testing/samba/variants.sh
#                           has it: no-session
#
# What is not run is named, with the reason. What a run printed is kept in <folder>/<run>.log.
set -eu

here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
: "${SMB_EXTERNAL_ADDR:?}" "${SMB_EXTERNAL_USER:?}" "${SMB_EXTERNAL_PASS_FILE:?}"
: "${SMB_EXTERNAL_PLAIN:?}" "${SMB_EXTERNAL_ENCRYPTED:?}" "${SMB_EXTERNAL_READONLY:?}"
mkdir -p "${SMB_EXTERNAL_LOG_DIR:?}"
log_dir=$(cd "$SMB_EXTERNAL_LOG_DIR" && pwd -P)
case "$log_dir/" in
  "$repo"/*) echo "the logs must be outside the repository" >&2; exit 2 ;;
esac
ssh=${SMB_EXTERNAL_SSH:-}

case "${1:-}" in
  plain | encrypted) runs=$1; shift ;;
  *) runs='plain encrypted' ;;
esac

skipped=
skip() {
  echo "SKIPPED $1: $2"
  skipped="$skipped --skip $1"
}

# Runs one function of windows.ps1 there. The script goes in by standard input, as it is longer
# than a command may be.
on_server() {
  status=0
  said=$({ cat "$here/windows.ps1"; printf '%s\n' "$1"; } |
    $ssh 'powershell -NoProfile -Command "& ([ScriptBlock]::Create([Console]::In.ReadToEnd()))"') ||
    status=$?
  printf '%s\n' "$said" | tr -d '\r'
  return "$status"
}

repeat() { printf "$1%.0s" $(seq 1 "$2"); }

# The names in testing/samba/seed.sh, as a list for PowerShell.
names() {
  for name in \
    'Ünïcödé – año/Été à Paris.mkv' '映画/千と千尋の神隠し.mkv' 'Фильмы/Сталкер.mkv' \
    'أفلام/فيلم.mkv' 'emoji 🎬/clip 🎞.mkv' "$(printf 'decomposed/e\314\201te\314\201.mkv')" \
    "long/$(repeat a 251).mkv" "long/$(repeat 映 85)" \
    "deep/$(repeat "$(repeat d 50)/" 12)file.mkv"; do
    printf "'%s'," "$(printf %s "$name" | base64 | tr -d '\n')"
  done | sed 's/,$//'
}

skip a_case_sensitive_share_tells_names_apart 'it needs a share whose names differ by case'
skip a_full_share_is_no_room 'it needs a share of a few mebibytes'
listed=
if [ -n "$ssh" ]; then
  listed=$(on_server Show-Shares)
else
  for test in a_read_only_file_stays_until_it_is_cleared \
    names_of_any_script_and_length_are_listed_and_opened \
    offsets_past_four_gibibytes_reach_the_right_bytes; do
    skip "$test" 'SMB_EXTERNAL_SSH puts its files there'
  done
  skip only_visible_disk_shares_are_listed 'SMB_EXTERNAL_SSH says which there are'
  echo 'SKIPPED the check of what the server holds: SMB_EXTERNAL_SSH makes it'
fi

failed=
for run in $runs; do
  case "$run" in
    plain) share=$SMB_EXTERNAL_PLAIN encryption=offered ;;
    encrypted) share=$SMB_EXTERNAL_ENCRYPTED encryption=share ;;
  esac
  log=$log_dir/$run.log
  echo "== $run"
  if [ -n "$ssh" ]; then
    on_server "Assert-Empty '$share'; Add-Seed '$share' @($(names))"
  fi
  (cd "$repo" &&
    SMB_SHARE_ADDR=$SMB_EXTERNAL_ADDR \
    SMB_SHARE_USER=$SMB_EXTERNAL_USER \
    SMB_SHARE_PASS_FILE=$SMB_EXTERNAL_PASS_FILE \
    SMB_SHARE_NAME=$share \
    SMB_SHARE_LOCKED=$SMB_EXTERNAL_READONLY \
    SMB_SHARE_NAMES=$share/names \
    SMB_SHARE_LISTED=$listed \
    SMB_SHARE_DIALECT=${SMB_EXTERNAL_DIALECT:-3.1.1} \
    SMB_SHARE_ENCRYPTION=$encryption \
    SMB_SHARE_SIGNING=${SMB_EXTERNAL_SIGNING:-fast} \
    SMB_SHARE_GUESTS=no \
    SMB_SHARE_ANONYMOUS=${SMB_EXTERNAL_ANONYMOUS:-no-session} \
      cargo test --locked --test wire -- --ignored --nocapture $skipped "$@") > "$log" 2>&1 ||
    failed="$failed $run"
  grep -E '^test |CONNECTION |test result' "$log" || true
  if [ -n "$ssh" ]; then
    checks=$(sed -n "s/'/''/g; s/^.*VERIFY \\(.*\\)\$/'\\1'/p" "$log" | paste -s -d , -)
    if [ -n "$checks" ]; then
      on_server "Test-Held '$share' @($checks)" || failed="$failed $run(held)"
    fi
    on_server "Clear-Share '$share'" || failed="$failed $run(clear)"
  fi
done

[ -z "$failed" ] || { echo "failed:$failed" >&2; exit 1; }
