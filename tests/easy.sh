#!/bin/sh
# Check --easy with loop devices. Run as root on Linux; attaches loop devices and
# mounts in /mnt:   tests/easy.sh /path/to/aromnt /dir/with/disk0.img+disk1.img
set -eu
bin=$1 img=$2
w=$(mktemp -d) loops=
fail() { echo "FAIL: $*"; cat "$w/out" 2>/dev/null; exit 1; }
cleanup() {
  for m in /mnt/aix-vg1 /mnt/aix-vg2 "$w/live"; do umount "$m" 2>/dev/null || true; done
  for l in $loops; do losetup -d "$l"; done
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

"$bin" --easy --report-dir "$w/r1" >"$w/out" 2>&1 || fail "exit status"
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
"$bin" --easy --report-dir "$w/r2" >"$w/out" 2>&1 || fail "second run"
[ "$(grep -c '^aromnt:' /proc/mounts)" = 1 ] || fail "mounted twice"
grep -q "already mounted on /mnt/aix-vg1" "$w/out" || fail "second run did not notice the mount"

# Images of the AIX disks, and only those.
"$bin" --easy --image "$w/i" --report-dir "$w/r5" >"$w/out" 2>&1 || fail "imaging"
cmp "$a" "$w/i/${a#/dev/}.img" || fail "image 1 differs"
cmp "$b" "$w/i/${b#/dev/}.img" || fail "image 2 differs"
(cd "$w/i" && sha256sum -c ./*.sha256 >/dev/null) || fail "image checksums"
sum=$(sha256sum <"$a" | cut -d' ' -f1)
[ "$(grep -c "SHA-256 of .*$sum" "$w/i/${a#/dev/}.img.info.txt")" = 3 ] || fail "hashes before, of and after"
grep -q "block device: ${a#/dev/} (7:" "$w/i/${a#/dev/}.img.info.txt" || fail "image not attributed"
grep -q "^0|aix-vg1/hd1:/hello|4|r/rrw-r--r--|" "$w/r5/signs/timeline.body" || fail "timeline"
grep -q "^SIGNS OF" "$w/r5/signs/signs.txt" "$w/r5/report.txt" || fail "signs"
# The findings name the place, and not the value.
grep -q "A1 - Social.*hd1.*live.*/hello.*$a" "$w/r5/pii/findings.tsv" || fail "live PII"
grep -q "D1 - Username.*hd2.*deleted.*18_single" "$w/r5/pii/findings.tsv" || fail "deleted PII"
grep -q "TruffleHog: Postgres.*hd3.*(the volume itself).*$a" "$w/r5/pii/findings.tsv" || fail "TruffleHog"
grep -q "TruffleHog credential scan: run on files and 1 volumes.*NOT tested$" "$w/r5/report.txt" || fail "TruffleHog note"
[ ! -e "$w/r5/pii/tmp" ] || fail "temporary files left"
if grep -rqE "219-09|Example-Only" "$w/r5"; then fail "the report shows a value"; fi
# The archive opens with ordinary tools and is complete.
mkdir "$w/x"; tar -xJf "$w/i/r5.tar.xz" -C "$w/x" || fail "archive"
(cd "$w/x/r5" && sha256sum -c MANIFEST.sha256 >/dev/null) || fail "archive contents"
cmp "$a" "$w/x/r5/images/${a#/dev/}.img" || fail "image in the archive"
grep -q "| images/${a#/dev/}.img | $a |.*$sum | yes" "$w/x/r5/AGENTS.md" || fail "AGENTS.md"
if "$bin" --easy --image "$w/i" --report-dir "$w/r6" >"$w/out" 2>&1; then fail "overwrote images"; fi
grep -q "not overwriting" "$w/out" || fail "wrong reason"

umount /mnt/aix-vg1
# Named images instead of discovery; must not reuse a directory with files in it.
touch /mnt/aix-vg1/keep
"$bin" --easy "$w/disk0.img" "$w/disk1.img" --report-dir "$w/r3" >"$w/out" 2>&1 || fail "images"
[ -e /mnt/aix-vg2/hd1/hello ] && [ -e /mnt/aix-vg1/keep ] || fail "mounted over existing files"
umount /mnt/aix-vg2; rm /mnt/aix-vg1/keep; rmdir /mnt/aix-vg1 /mnt/aix-vg2
if "$bin" --easy "$w/other.img" --report-dir "$w/r4" >"$w/out" 2>&1; then fail "accepted a non-AIX disk"; fi
[ "$(cat "$w"/disk*.img | sha256sum)" = "$before" ] || fail "evidence changed"
echo "PASS: easy mode, $(uname -m), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"
