#!/bin/sh
# Runs in the container, as the user of the shares.
set -eu

mkdir /share/seed
echo bytes > /share/seed/read-only

# 5 GiB and 16 bytes, sparse: a marker just past 4 GiB and another at the very end.
mkdir /share/large
truncate -s 5368709136 /share/large/file
printf "past four gib 01" |
  dd of=/share/large/file bs=16 seek=4294967297 oflag=seek_bytes conv=notrunc status=none
printf "the last bytes 2" |
  dd of=/share/large/file bs=16 seek=5368709120 oflag=seek_bytes conv=notrunc status=none

repeat() { printf "$1%.0s" $(seq 1 "$2"); }

# Each file under /names holds "found" and a line end.
put() {
  mkdir -p "/names/$(dirname "$1")"
  echo found > "/names/$1"
}
put 'Ünïcödé – año/Été à Paris.mkv'
put '映画/千と千尋の神隠し.mkv'
put 'Фильмы/Сталкер.mkv'
put 'أفلام/فيلم.mkv'
put 'emoji 🎬/clip 🎞.mkv'
# The first letter is an e and a combining accent.
put "$(printf 'decomposed/e\314\201te\314\201.mkv')"
# 255 bytes, the most a name has on the server: once in Latin letters, once in Japanese ones.
put "long/$(repeat a 251).mkv"
put "long/$(repeat 映 85)"
# 12 folders with names of 50 letters each.
put "deep/$(repeat "$(repeat d 50)/" 12)file.mkv"
