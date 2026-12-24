#!/bin/sh
# Check `aromnt upload` against a stand-in for S3. Run as root on Linux with python3:
#   tests/upload.sh /path/to/aromnt /dir/with/disk0.img+disk1.img
set -eu
bin=$1 img=$2 here=$(cd "$(dirname "$0")" && pwd)
w=$(mktemp -d) pids=
fail() { echo "FAIL: $*"; cat "$w/out" 2>/dev/null; tail -20 "$w/s3/log" 2>/dev/null; exit 1; }
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  "$bin" unmount >/dev/null 2>&1 || true
  rm -rf "$w"
}
trap cleanup EXIT
mkdir "$w/s3" "$w/home" "$w/case 1"; d="$w/case 1"
python3 "$here/s3.py" "$w/s3" 0.4 >"$w/port" 2>"$w/s3.err" & pids="$pids $!"
until [ -s "$w/port" ]; do kill -0 $! || { cat "$w/s3.err"; exit 1; }; sleep 0.1; done
# Nothing of the real environment may be used.
unset AWS_PROFILE AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_REGION AWS_DEFAULT_REGION AROMNT_S3_BUCKET
export HOME="$w/home" AWS_EC2_METADATA_DISABLED=true
AWS_ENDPOINT_URL="http://127.0.0.1:$(cat "$w/port")"; export AWS_ENDPOINT_URL
old() { touch -d '2 minutes ago' "$@"; }

echo a >"$d/a.txt"; old "$d/a.txt"
if "$bin" upload "$d" >"$w/out" 2>&1; then fail "no bucket"; fi
grep -q "set AROMNT_S3_BUCKET" "$w/out" || fail "variable not named"
export AROMNT_S3_BUCKET=test-bucket
if "$bin" upload "$d" >"$w/out" 2>&1; then fail "no credentials"; fi
grep -q "no usable AWS credentials" "$w/out" || fail "missing credentials not explained"
[ ! -e "$w/s3/log" ] || fail "asked S3 without credentials"
# From a file, and later from the environment and a program.
mkdir "$HOME/.aws"
printf '[default]\naws_access_key_id = test-key\naws_secret_access_key = x\n' >"$HOME/.aws/credentials"

# A real run with images and report in one directory, and what must not be sent.
"$bin" --easy "$img/disk0.img" "$img/disk1.img" --image "$d" --output "$d" --pii-values >"$w/out" 2>&1 || fail "easy"
"$bin" unmount >/dev/null 2>&1 || fail "unmount"
r=$(cd "$d" && echo aromnt-report-*.tar.xz); r=${r%.tar.xz}
mkdir -p "$d/aromnt-report-stopped/.state"; echo '["starts", ["x"]]' >"$d/aromnt-report-stopped/.state/run"
echo half >"$d/aromnt-report-stopped/report.txt"; echo part >"$d/sdz.img.xz.partial"
ln -s /etc/passwd "$d/link"
find "$d" -type f -exec touch -d '2 minutes ago' {} +
"$bin" upload --preview "$d" >"$w/out" 2>&1 || fail "preview"
grep -q 'PLAN "case 1/disk0.img.xz" [0-9]* bytes' "$w/out" || fail "plan"
[ ! -e "$w/s3/log" ] || fail "preview asked S3"
"$bin" upload "$d" >"$w/out" 2>&1 || fail "upload"
for f in a.txt disk0.img.xz disk1.img.xz MANIFEST.sha256 "$r.tar.xz" "$r.tar.xz.sha256" "$r/report.txt" "$r/pii/findings.tsv"; do
  cmp "$d/$f" "$w/s3/case 1/$f" || fail "$f"
  grep -qF "SENT \"case 1/$f\"" "$w/out" || fail "$f not reported"
done
[ -z "$(cd "$w/s3" && find . | grep -E 'VALUES|partial|stopped|link|/[.][a-z]')" ] || fail "sent too much"
grep -q "LEFT OUT .*stopped: this run is not finished" "$w/out" || fail "unfinished run not reported"
grep -q "LEFT OUT .*VALUES.*personal data" "$w/out" || fail "values not reported"
[ "$(stat -c %a "$d"/.aromnt-upload-*)" = 600 ] || fail "mode of the notes"
if grep -q test-bucket "$d"/.aromnt-upload-*; then fail "bucket name in the evidence"; fi

# Again: nothing. Without the notes: the same objects are recognised.
"$bin" upload "$d" >"$w/out" 2>&1 || fail "again"
grep -q "^0 sent, 0 bytes, 0 need review" "$w/out" || fail "sent twice"
rm "$d"/.aromnt-upload-*
AWS_SHARED_CREDENTIALS_FILE=/none AWS_ACCESS_KEY_ID=test-key AWS_SECRET_ACCESS_KEY=x "$bin" upload "$d" >"$w/out" 2>&1 || fail "without notes"
grep -q '^SAME "case 1/disk0.img.xz"' "$w/out" || fail "not recognised"
grep -q "^0 sent" "$w/out" || fail "sent again without notes"
# Ours is replaced when it grows; what others put there is not.
echo more >>"$d/a.txt"; old "$d/a.txt"
mkdir "$w/other"; echo mine >"$w/other/x"; old "$w/other/x"
"$bin" upload "$w/other" >"$w/out" 2>&1 || fail "another directory"
rm "$w"/other/.aromnt-upload-*; echo changed >"$w/other/x"; old "$w/other/x"
if "$bin" upload "$d" "$w/other" >"$w/out" 2>&1; then fail "conflict ignored"; fi
cmp "$d/a.txt" "$w/s3/case 1/a.txt" || fail "own file not updated"
grep -q '^REVIEW "other/x"' "$w/out" && [ "$(cat "$w/s3/other/x")" = mine ] || fail "replaced another object"

# In parts, killed on the way, and resumed. Checked against the manifest.
mkdir "$w/big"; head -c 230000000 /dev/urandom >"$w/big/sda.img.xz"
(cd "$w/big" && sha256sum sda.img.xz >MANIFEST.sha256); old "$w"/big/*
cat >"$HOME/credentials.sh" <<'END'
#!/bin/sh
echo '{"Version":1,"AccessKeyId":"test-key","SecretAccessKey":"x"}'
END
chmod +x "$HOME/credentials.sh"; rm "$HOME/.aws/credentials"
printf '[default]\ncredential_process = %s\n' "$HOME/credentials.sh" >"$HOME/.aws/config"
"$bin" upload "$w/big" >"$w/out" 2>&1 & p=$!
until grep -q '^\["part ' "$w"/big/.aromnt-upload-* 2>/dev/null; do kill -0 $p || fail "part upload"; sleep 0.02; done
kill -KILL $p; wait $p 2>/dev/null || true
[ ! -e "$w/s3/big/sda.img.xz" ] || fail "was not stopped"
kept=$(grep -c '^\["part ' "$w"/big/.aromnt-upload-*); : >"$w/s3/log"
"$bin" upload "$w/big" >"$w/out" 2>&1 || fail "resume"
grep -q "going on" "$w/out" || fail "resume not reported"
[ "$(grep -c '^UploadPart ' "$w/s3/log")" = $((7 - kept)) ] || fail "sent parts again"
cmp "$w/big/sda.img.xz" "$w/s3/big/sda.img.xz" || fail "resumed upload differs"
# An image that is not what the manifest says.
cp "$w/big/sda.img.xz" "$w/big/sdb.img.xz"
sed 's/^..../0000/; s/sda/sdb/' "$w/big/MANIFEST.sha256" >>"$w/big/MANIFEST.sha256.new"
cat "$w/big/MANIFEST.sha256.new" >>"$w/big/MANIFEST.sha256"; rm "$w/big/MANIFEST.sha256.new"; old "$w"/big/*
if "$bin" upload "$w/big" >"$w/out" 2>&1; then fail "damaged image"; fi
grep -q '^REVIEW "big/sdb.img.xz" (NOT SENT' "$w/out" && [ ! -e "$w/s3/big/sdb.img.xz" ] || fail "sent a damaged image"
rm "$w/big/sdb.img.xz"

# Watching: what is finished later is sent, and what is not finished is not.
mkdir "$w/live"; echo 1 >"$w/live/one"; echo x >"$w/live/two.img.xz.partial"; old "$w"/live/*
"$bin" upload --watch "$w/live" >"$w/out" 2>&1 & p=$!; pids="$pids $p"
wait_for() { n=0; until [ -e "$1" ]; do n=$((n + 1)); [ $n -lt 300 ] || fail "not sent: $1"; sleep 0.1; done; }
wait_for "$w/s3/live/one"
[ ! -e "$w/s3/live/two.img.xz.partial" ] || fail "sent an incomplete image"
mv "$w/live/two.img.xz.partial" "$w/live/two.img.xz"
wait_for "$w/s3/live/two.img.xz"
if "$bin" upload "$w/live" >"$w/out2" 2>&1; then fail "two at once"; fi
kill $p; wait $p 2>/dev/null || true
# Nothing at all if there is such a file.
mkdir "$w/stop" "$w/stop/pii"; echo x >"$w/stop/y"; echo x >"$w/stop/pii/csam_matches.log"; old "$w/stop/y"
if "$bin" upload "$w/stop" >"$w/out" 2>&1; then fail "sent what must not be"; fi
grep -q "NOTHING IS SENT" "$w/out" && [ ! -e "$w/s3/stop" ] || fail "sent what must not be"
[ ! -s "$w/s3.err" ] || { cat "$w/s3.err"; fail "stand-in for S3"; }
echo "PASS: upload, $(uname -m), $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"
