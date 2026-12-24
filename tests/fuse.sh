#!/bin/sh
# Mount the sample disks and check them through the kernel. Run as root on Linux:
#   tests/fuse.sh /path/to/aromnt /dir/with/disk0.img+disk1.img
set -eu
bin=$1 img=$2
m=$(mktemp -d)
before=$(cat "$img"/disk*.img | sha256sum)
"$bin" mount --deleted "$m" "$img"/disk0.img "$img"/disk1.img >"$m.log" 2>&1 & pid=$!
i=0
until grep -q " $m fuse" /proc/mounts; do
  i=$((i + 1)); [ $i -lt 100 ] && kill -0 $pid || { cat "$m.log"; exit 1; }
  sleep 0.1
done
fail() { echo "FAIL: $*"; cat "$m.log"; kill $pid; exit 1; }
same() { [ "$1" = "$2" ] || fail "$3: got '$1', want '$2'"; }

same "$(ls "$m" | tr '\n' ' ')" "_deleted _disks _raw hd1 hd2 " "top level"
same "$(ls "$m/hd1/dir" | wc -l | tr -d ' ')" 200 "directory size"
same "$(readlink "$m/hd1/link")" dir/hello symlink
same "$(ls "$m/_deleted/hd1" "$m/_deleted/hd2" | grep _)" "$(printf '%s\n' "$m/_deleted/hd1:" 6_big "$m/_deleted/hd2:" 18_single)" "deleted files"
same "$(cat "$m/_deleted/hd2/18_single" | wc -c | tr -d ' ')" 100000 "deleted file size"
same "$(sha256sum <"$m/_deleted/hd1/6_big")" "$("$bin" cat 'hd1:#6' "$img"/disk0.img "$img"/disk1.img | sha256sum)" "deleted file contents"
same "$(stat -c '%a %u %g %s %Y' "$m/hd1/hello")" "644 201 1 5000 1700000002" stat
same "$(stat -c %s "$m/hd2/huge")" 4294968296 "size over 4 GiB"
for f in hd1:/hello hd2:/large hd2:/double; do
  a=$("$bin" cat "$f" "$img"/disk0.img "$img"/disk1.img | sha256sum)
  same "$(sha256sum <"$m/$(echo $f | tr -d :)")" "$a" "$f contents"
done
for d in disk0 disk1; do cmp "$img/$d.img" "$m/_disks/$d.img" || fail "$d differs"; done
# The raw image must reopen as the same filesystem.
"$bin" ls hd1:/ "$m/_raw/hd1.img" | grep -q hello || fail "raw image"
for c in "touch $m/hd1/new" "rm -f $m/hd1/hello" "sh -c 'echo x >>$m/hd1/hello'" "mkdir $m/hd1/d" "chmod 777 $m/hd1/hello"; do
  if eval "$c" 2>/dev/null; then fail "write succeeded: $c"; fi
done
grep " $m fuse" /proc/mounts | grep -q 'ro,nosuid,nodev,noexec' || fail "mount options: $(grep "$m" /proc/mounts)"
kill -INT $pid; wait $pid || fail "exit status after SIGINT"
grep -q " $m " /proc/mounts && fail "still mounted after SIGINT"
same "$(cat "$img"/disk*.img | sha256sum)" "$before" "evidence hash"
echo "PASS: $(uname -m), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"
