#!/bin/sh
# Check --easy with loop devices. Run as root on Linux; attaches loop devices and
# mounts in /mnt:   tests/easy.sh /path/to/aromnt /dir/with/disk0.img+disk1.img
set -eu
bin=$1 img=$2
w=$(mktemp -d) loops='' made=''
fail() { echo "FAIL: $*"; cat "$w/out" 2>/dev/null; exit 1; }
cleanup() {
  for m in /mnt/aix-vg1 /mnt/aix-vg2 "$w/live"; do umount "$m" 2>/dev/null || true; done
  for l in $loops; do losetup -d "$l"; done
  [ -z "$made" ] || rm -rf "$made"
  rm -rf "$w"
}
trap cleanup EXIT
loop() { l=$(losetup -f --show "$1"); loops="$loops $l"; }
ro() { [ "$(blockdev --getro "$1")" = "$2" ] || fail "$3"; }

cp "$img/disk0.img" "$img/disk1.img" "$w"
unset YARA_RULES_PATH CSAM_WEBHOOK_URL || true
# Stands in for TruffleHog, unless TRUFFLEHOG_PATH names the real one.
if [ -z "${TRUFFLEHOG_PATH:-}" ]; then
  cat >"$w/trufflehog" <<'EOF'
#!/bin/sh
case " $* " in *" --help "*) echo "--[no-]no-ignore-tag"; exit ;; esac
case " $* " in *" --no-verification "*) ;; *) exit 9 ;; esac
for f; do
  if [ -f "$f" ] && grep -qa "postgres://" "$f"; then
    echo '{"SourceMetadata":{"Data":{"Filesystem":{"file":"'"$f"'","line":2}}},"DetectorName":"Postgres","Raw":"Example-Only"}'
  fi
done
EOF
  chmod +x "$w/trufflehog"; export TRUFFLEHOG_PATH="$w/trufflehog"
fi
before=$(cat "$w"/disk*.img | sha256sum)
loop "$w/disk0.img"; a=$l
# This disk has 1 MiB of something else in front.
truncate -s 1M "$w/late.img"; cat "$w/disk1.img" >>"$w/late.img"
loop "$w/late.img"; b=$l
# A Linux filesystem in use here, on a disk that still has an old AIX label.
# Give live.img, an ext4 image, where mkfs.ext4 is not available.
if [ -f "$img/live.img" ]; then cp "$img/live.img" "$w"; else
  truncate -s 64M "$w/live.img"; mkfs.ext4 -q "$w/live.img"
fi
printf _LVM | dd of="$w/live.img" bs=512 seek=7 conv=notrunc 2>/dev/null
loop "$w/live.img"; c=$l
mkdir "$w/live"; mount "$c" "$w/live"
# A disk with nothing from AIX on it.
truncate -s 64M "$w/other.img"; loop "$w/other.img"; d=$l

"$bin" --easy --output "$w/o1" >"$w/out" 2>&1 || fail "exit status"
mv "$w/o1"/aromnt-report-*/ "$w/r1"
ro "$a" 1 "AIX disk 1 is writable"
ro "$b" 1 "AIX disk 2 is writable"
ro "$c" 0 "a disk in use was changed"
ro "$d" 0 "a non-AIX disk was changed"
touch "$w/live/x" || fail "the live filesystem is no longer writable"
grep -q "^$c: in use" "$w/r1/report.txt" || fail "busy disk not reported"
grep -q "^$b: .*starting at byte 0x100000, set read-only" "$w/r1/report.txt" || fail "offset disk not found"
grep -q "^aromnt:.* /mnt/aix-vg1 fuse.*ro,nosuid,nodev,noexec" /proc/mounts || fail "not mounted"
[ "$(sha256sum </mnt/aix-vg1/hd1/hello)" = "$("$bin" cat hd1:/hello "$a" "$b" 2>/dev/null | sha256sum)" ] || fail contents
[ "$(cd /mnt/aix-vg1/_deleted && echo *)" = "hd1 hd2" ] || fail "deleted files not mounted"
grep -q single "$w/r1/aix-vg1/deleted-hd2.txt" || fail "deleted list"
if touch /mnt/aix-vg1/hd1/new 2>/dev/null; then fail "write succeeded"; fi

# Again: keeps the mount, makes a new report.
# With a TruffleHog that is not allowed to see the files, as a snap can be.
mkdir "$w/snap"
cat >"$w/snap/trufflehog" <<'EOF'
#!/bin/sh
echo '{"level":"info-0","msg":"finished scanning","chunks":0,"bytes":0,"verified_secrets":0}' >&2
EOF
chmod +x "$w/snap/trufflehog"
TRUFFLEHOG_PATH="$w/snap/trufflehog" "$bin" --easy --output "$w/o2" >"$w/out" 2>&1 || fail "second run"
mv "$w/o2"/aromnt-report-*/ "$w/r2"
[ "$(grep -c '^aromnt:' /proc/mounts)" = 1 ] || fail "mounted twice"
grep -q "already mounted on /mnt/aix-vg1" "$w/out" || fail "second run did not notice the mount"

grep -q "TruffleHog.*FAILED.*could not read.*snap connect" "$w/r2/report.txt" || fail "blind TruffleHog not noticed"

# Images of the AIX disks, and only those.
t0=$(date +%s%N)
"$bin" --easy --image "$w/i" --output "$w/o5" >"$w/out" 2>&1 || fail "imaging"
whole=$((($(date +%s%N) - t0) / 1000000)) # milliseconds that a run takes here
mv "$w/o5"/aromnt-report-*/ "$w/r5"
xz -dc "$w/i/${a#/dev/}.img.xz" | cmp "$a" - || fail "image 1 differs"
xz -dc "$w/i/${b#/dev/}.img.xz" | cmp "$b" - || fail "image 2 differs"
[ "$(find "$w/i" -type f | wc -l)" = 3 ] || fail "extra files with the images"
(cd "$w/i" && sha256sum -c --strict MANIFEST.sha256 >/dev/null) || fail "image checksums"
sum=$(sha256sum <"$a" | cut -d' ' -f1)
[ "$(grep -c "SHA-256 of .*$sum" "$w/i/MANIFEST.sha256")" = 3 ] || fail "hashes before, of and after"
grep -q "block device: ${a#/dev/} (7:" "$w/i/MANIFEST.sha256" || fail "image not attributed"
grep -q "^0|aix-vg1/hd1:/hello|4|r/rrw-r--r--|" "$w/r5/signs/timeline.body" || fail "timeline"
grep -q "^SIGNS OF" "$w/r5/signs/signs.txt" "$w/r5/report.txt" || fail "signs"
# The findings name the place, and not the value.
grep -q "A1 - Social.*hd1.*live.*/hello.*$a" "$w/r5/pii/findings.tsv" || fail "live PII"
grep -q "D1 - Username.*hd2.*deleted.*18_single" "$w/r5/pii/findings.tsv" || fail "deleted PII"
grep -q "TruffleHog: Postgres.*hd3.*(the volume itself).*$a" "$w/r5/pii/findings.tsv" || fail "TruffleHog"
grep -q "TruffleHog credential scan: run (.*trufflehog) on files and 1 volumes.*NOT tested$" "$w/r5/report.txt" || fail "TruffleHog note"
[ ! -e "$w/r5/pii/tmp" ] || fail "temporary files left"
grep -q "A1 - Social.*raw.*hd3.*raw.*(the volume itself).*$a" "$w/r5/pii/findings.tsv" || fail "raw volume"
grep -q "D1 - Username.*raw.*hd2.*(free space)" "$w/r5/pii/findings.tsv" || fail "free space"
grep -q "clears or removes logs (byte" "$w/r5/signs/signs.txt" || fail "command in raw data"
grep -q "in raw data.*clears or removes logs.*	raw	" "$w/r5/signs/signs.tsv" || fail "state of raw data"
off=$(sed -n 's/^A1 - .*hd3[^0-9]*\([0-9]*\).*/\1/p' "$w/r5/pii/raw_matches.tsv")
dd if=/mnt/aix-vg1/_raw/hd3.img bs=1 skip="$off" count=20 2>/dev/null | grep -q 219-09 || fail "offset"
grep -q "^/mnt/aix-vg1/hd1$" "$w/r5/report.txt" || fail "browse list"
if grep -rqE "219-09|Example-Only" "$w/r5"; then fail "the report shows a value"; fi
# The archive opens with ordinary tools and is complete.
mkdir "$w/x"; tar -xJf "$w"/o5/aromnt-report-*.tar.xz -C "$w/x" || fail "archive"
mv "$w"/x/aromnt-report-* "$w/x/r5"
(cd "$w/x/r5" && sha256sum -c MANIFEST.sha256 >/dev/null) || fail "archive contents"
cmp "$w/i/MANIFEST.sha256" "$w/x/r5/images/MANIFEST.sha256" || fail "image manifest in the archive"
grep -q "| ${a#/dev/}.img.xz | $a |.*$sum | [0-9a-f]* | yes" "$w/x/r5/AGENTS.md" || fail "AGENTS.md"
# The same again: images are kept, in any run, and a finished run is left as it is.
kept=$(cd "$w/i" && ls -l --time-style=full-iso && cat MANIFEST.sha256)
"$bin" --easy --image "$w/i" --output "$w/o6" >"$w/out" 2>&1 || fail "images were there"
[ "$(cd "$w/i" && ls -l --time-style=full-iso && cat MANIFEST.sha256)" = "$kept" ] || fail "images changed"
grep -q "has it already" "$w/out" || fail "kept images not reported"
tar -xJOf "$w"/o6/*.tar.xz --wildcards '*/AGENTS.md' | grep -q "$sum .*yes" || fail "kept images not in the archive"
if tar -tJf "$w"/o6/*.tar.xz | grep -q "[.]state"; then fail "state in the archive"; fi
all=$(cd "$w/o6" && find . -type f ! -path "*/.state/*" -exec sha256sum {} + | sort)
"$bin" --easy --image "$w/i" --output "$w/o6" >"$w/out" 2>&1 || fail "finished run"
grep -q "NOTHING LEFT TO DO" "$w/out" || fail "did a finished run again"
[ "$(cd "$w/o6" && find . -type f ! -path "*/.state/*" -exec sha256sum {} + | sort)" = "$all" ] || fail "finished run changed"
# The values, on request, can be added to a finished report. They are not in it or in the archive.
"$bin" --easy --image "$w/i" --output "$w/o6" --pii-values >"$w/out" 2>&1 || fail "masked values"
v=$(echo "$w"/o6/aromnt-report-*-PII-VALUES-masked.tsv)
[ "$(stat -c %a "$v")" = 600 ] || fail "mode of the values"
grep -q "text	A1 - Social.*hd1	live	.*/hello	[0-9]*	11	[*]\{3\}-[*][*]-[0-9]\{4\}	$a" "$v" || fail "masked value of a file"
grep -q "raw	A1 - Social.*hd3	raw.*[*]\{3\}-[*][*]-[0-9]\{4\}	" "$v" || fail "masked raw value"
grep -q "D1 - Username.*hd2	deleted" "$v" || fail "value in a deleted file"
if grep -qE "219-09|Example-Only" "$v"; then fail "value not masked"; fi
grep -q "NOTHING LEFT TO DO" "$w/out" || fail "values made a new run"
"$bin" --easy --image "$w/i" --output "$w/o6" --pii-values=full >"$w/out" 2>&1 || fail "full values"
grep -q "219-09-" "$w"/o6/*-PII-VALUES-FULL.tsv || fail "full value missing"
grep -q "Example-Only" "$w"/o6/*-PII-VALUES-FULL.tsv || fail "full credential missing"
if grep -rqE "219-09|Example-Only" "$w"/o6/aromnt-report-*/ "$w/out"; then fail "a value outside its file"; fi
for f in "$w"/o6/aromnt-report-*/pii/findings.tsv; do
  want=$(awk -F'\t' '$3 == "text" || $3 == "raw" { n += $5 } END { print n }' "$f")
  [ "$(($(wc -l <"$v") - 1))" = "$want" ] || fail "number of values"
done
"$bin" --easy --fresh --no-pii --image "$w/i" --output "$w/o6" >"$w/out" 2>&1 || fail "fresh"
[ "$(find "$w/o6" -name report.txt | wc -l)" = 2 ] || fail "--fresh made no new report"

# Stopped at any moment, the same command goes on and gets the same results.
n=0; stops=0
while :; do
  n=$((n + 1)); [ $n -lt 40 ] || fail "never finished"
  if timeout -s KILL "$(awk "BEGIN { print $whole * $n / 12000 }")" "$bin" --easy --image "$w/j" --output "$w/o8" --pii-values >"$w/out" 2>&1; then break; fi
  grep -q "^error:" "$w/out" && fail "going on after a stop"
  stops=$((stops + 1))
done
[ $stops -gt 1 ] || fail "was not stopped"
[ "$(find "$w/o8" -name report.txt | wc -l)" = 1 ] || fail "a new report for each stop"
grep -q "^Stopped and continued" "$w"/o8/*/report.txt || fail "stops not reported"
[ "$(find "$w/j" -type f | wc -l)" = 3 ] || fail "files left with the images"
(cd "$w/j" && sha256sum -c --strict MANIFEST.sha256 >/dev/null) || fail "resumed image checksums"
for f in "${a#/dev/}" "${b#/dev/}"; do cmp "$w/i/$f.img.xz" "$w/j/$f.img.xz" || fail "resumed image differs"; done
for f in pii/findings.tsv pii/raw_matches.tsv signs/signs.tsv; do
  cmp "$w/r5/$f" "$w"/o8/aromnt-report-*/$f || fail "resumed $f differs"
done
cmp "$v" "$w"/o8/*-PII-VALUES-masked.tsv || fail "values of a resumed run differ"
if tar -tJf "$w"/o8/*.tar.xz | grep -q VALUES; then fail "values in the archive"; fi
# An image that 0.8.0 left half done, without notes, and one of another disk with the same name.
mkdir "$w/k"; head -c 4400000 "$w/i/${a#/dev/}.img.xz" >"$w/k/${a#/dev/}.img.xz.partial"
echo other >"$w/k/${b#/dev/}.img.xz"
"$bin" --easy --image "$w/k" --output "$w/o9" >"$w/out" 2>&1 || fail "old partial image"
cmp "$w/i/${a#/dev/}.img.xz" "$w/k/${a#/dev/}.img.xz" || fail "old partial image differs"
[ "$(cat "$w/k/${b#/dev/}.img.xz")" = other ] || fail "overwrote another file"
cmp "$w/i/${b#/dev/}.img.xz" "$w/k/${b#/dev/}-2.img.xz" || fail "second name"
grep -q "estimate for all searches and images: about .* min (at [0-9:]* " "$w"/o9/*/run.log || fail "no estimate in the log"

# Only our mounts, and an account of what is in the way.
if "$bin" unmount "$w/live" >"$w/out" 2>&1; then fail "unmounted something else"; fi
(cd /mnt/aix-vg1/hd1 && exec sleep 30) & s=$!
sleep 1
if "$bin" unmount >"$w/out" 2>&1; then fail "unmounted while in use"; fi
grep -q "in use by sleep (process $s)" "$w/out" || fail "user not named"
kill $s; wait $s 2>/dev/null || true
"$bin" unmount aix-vg1 >"$w/out" 2>&1 || fail "unmount"
if grep -q "^aromnt" /proc/mounts || [ -e /mnt/aix-vg1 ]; then fail "mount left behind"; fi
grep -q " $w/live " /proc/mounts || fail "unmounted another filesystem"
# Named images instead of discovery; must not reuse a directory with files in it.
mkdir /mnt/aix-vg1; touch /mnt/aix-vg1/keep
# Without --output, results go to the default directory. Never touch one that was there before.
if [ -e /mnt/forensic_data ]; then set -- --output "$w/o3"; else made=/mnt/forensic_data; set --; fi
"$bin" --easy "$w/disk0.img" "$w/disk1.img" "$@" >"$w/out" 2>&1 || fail "images"
ls "${made:-$w/o3}"/aromnt-report-*/report.txt >/dev/null || fail "default output directory"
[ -e /mnt/aix-vg2/hd1/hello ] && [ -e /mnt/aix-vg1/keep ] || fail "mounted over existing files"
"$bin" umount >"$w/out" 2>&1 || fail "unmount all"
# The compressed images can be mounted as they are.
"$bin" --easy "$w"/i/*.img.xz --output "$w/o7" >"$w/out" 2>&1 || fail "compressed images"
[ "$(sha256sum </mnt/aix-vg2/hd1/hello)" = "$("$bin" cat hd1:/hello "$a" "$b" 2>/dev/null | sha256sum)" ] || fail "contents of compressed images"
"$bin" umount >"$w/out" 2>&1 || fail "unmount images"
# Or only mounted, beside the disks they are of, with the images themselves as plain ones.
"$bin" --easy --no-pii --no-hunt --no-raw --no-package --output "$w/ob" >"$w/out" 2>&1 || fail "disks beside images"
"$bin" --mount-images "$w/i" --verify >"$w/out" 2>&1 || fail "mount images"
grep -q "All 2 images match" "$w/out" || fail "images not checked"
[ "$(grep -c '^aromnt:' /proc/mounts)" = 2 ] || fail "disks and images not both mounted"
at=$(sed -n 's,^\(/mnt/aix-vg[0-9]*\)/_disks .*,\1,p' "$w/out")
[ "$(sha256sum <"$at/hd1/hello")" = "$(sha256sum </mnt/aix-vg2/hd1/hello)" ] || fail "file in a mounted image"
cmp "$a" "$at/_disks/${a#/dev/}.img" || fail "plain image 1"
cmp "$b" "$at/_disks/${b#/dev/}.img" || fail "plain image 2"
[ ! -e /mnt/aix-vg2/_disks ] || fail "_disks for real disks"
if touch "$at/_disks/x" 2>/dev/null; then fail "wrote to _disks"; fi
"$bin" --mount-images "$w/i" >"$w/out" 2>&1 || fail "mount images again"
[ "$(grep -c '^aromnt:' /proc/mounts)" = 2 ] || fail "images mounted twice"
"$bin" umount >"$w/out" 2>&1 || fail "unmount disks and images"
# Not if one was changed.
mkdir "$w/l"; cp "$w"/i/* "$w/l"
printf x | dd of="$w/l/${a#/dev/}.img.xz" bs=1 seek=5000 conv=notrunc 2>/dev/null
if "$bin" --mount-images "$w/l" --verify >"$w/out" 2>&1; then fail "mounted a changed image"; fi
grep -q "nothing was mounted: .*${a#/dev/}.img.xz: NOT the SHA-256" "$w/out" || fail "changed image not named"
if grep -q "^aromnt" /proc/mounts; then fail "mounted in spite of that"; fi
# A directory stands for its images in --easy too.
"$bin" --easy "$w/i" --no-pii --no-hunt --no-raw --no-package --output "$w/oc" >"$w/out" 2>&1 || fail "directory of images"
"$bin" umount >"$w/out" 2>&1 || fail "unmount directory of images"
rm /mnt/aix-vg1/keep; rmdir /mnt/aix-vg1
# A filesystem that cannot be read is a failure, and what is needed to find out why is kept.
cp "$w/disk0.img" "$w/broken.img"
at=$(grep -obUa J2FS "$w/broken.img" | head -1 | cut -d: -f1)
printf '\011' | dd of="$w/broken.img" bs=1 seek=$((at - 32768 + 32 * 4096 + 1024 + 7)) conv=notrunc 2>/dev/null
if "$bin" --easy "$w/broken.img" --output "$w/oa" >"$w/out" 2>&1; then fail "unreadable filesystem ignored"; fi
grep -q "WARNING: 1 OF [0-9]* FILESYSTEMS COULD NOT BE READ" "$w"/oa/*/report.txt || fail "unreadable filesystem not reported"
grep -q "^00008000 4a324653" "$w"/oa/*/aix-*/unreadable-hd*.txt || fail "no diagnosis"
grep -q "^aromnt [0-9.]*: no way found" "$w"/oa/*/aix-*/unreadable-hd*.txt || fail "no reason in the diagnosis"
"$bin" umount >"$w/out" 2>&1 || fail "unmount broken"
if "$bin" --easy "$w/other.img" --output "$w/o4" >"$w/out" 2>&1; then fail "accepted a non-AIX disk"; fi
[ "$(cat "$w"/disk*.img | sha256sum)" = "$before" ] || fail "evidence changed"
echo "PASS: easy mode, $(uname -m), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"
