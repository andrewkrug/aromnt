#!/bin/sh
# Show the JFS2 structures of a real AIX volume, to correct aromnt's reader. Only reads.
#   curl -fsSL https://raw.githubusercontent.com/andrewkrug/aromnt/main/scripts/jfs2-probe.sh | sudo sh
# Prints filesystem structures, which include names in the root directory, but no file contents
# other than lines of AIX's own j2 header files if they are there. Nothing is sent anywhere.
set -eu
py=$(command -v python3 || echo /usr/libexec/platform-python)
[ -x "$py" ] || { echo "needs python3"; exit 1; }
out=$(mktemp /tmp/jfs2-probe.XXXXXX)
# The program is on descriptor 3, as standard input may be this script.
"$py" -I /dev/fd/3 "$@" 3<<'EOF' | tee "$out"
import glob, re, struct, sys

def mounts():
    for l in open("/proc/mounts"):
        f = l.split()
        if f[0].startswith("aromnt"):
            yield f[1].replace("\\040", " ")

imgs = sys.argv[1:] or sorted(p for m in mounts() for p in glob.glob(m + "/_raw/hd4.img"))
if not imgs:
    sys.exit("no hd4.img found: mount first with aromnt --easy, or give an image")
path = imgs[0]
f = open(path, "rb")
size = f.seek(0, 2)

def rd(o, n):
    if o < 0 or o + n > size:
        return b""
    f.seek(o)
    return f.read(n)

def w(b, o):
    return struct.unpack_from(">I", b, o)[0]

def show(title, b, base=0):
    print("--", title)
    for o in range(0, len(b), 32):
        r = b[o:o + 32]
        if any(r):
            print("%03x " % (base + o) + " ".join(r[i:i + 4].hex() for i in range(0, len(r), 4)))

print(path, size)
show("superblock", rd(0x8000, 256))
print("-- slots 0x9000-0xf000, first 32 bytes")
for o in range(0x9000, 0xF000, 512):
    b = rd(o, 32)
    if any(b):
        print("%05x " % o + " ".join(b[i:i + 4].hex() for i in range(0, 32, 4)))
show("0xd000", rd(0xD000, 512))
area = rd(0xD000, 512) + rd(0x9000, 0x6000)

def pairs(p):
    """Offsets of descriptors of a 4-block extent: 32 inodes."""
    r = []
    for o in range(0, len(p) - 7, 8):
        x, y = w(p, o), w(p, o + 4)
        if (x & 0xFFFFFF == 4 or x >> 8 == 4) and 0 < y < size // 4096:
            r.append((o, y))
    return r

done = False
seen = set()
for o in range(0, len(area), 4):
    for v in (w(area, o), w(area, o) + 1):
        if v in seen or not 0 < v < size // 4096 - 1:
            continue
        seen.add(v)
        p = rd(v * 4096, 4096)
        for at, y in pairs(p)[:3]:
            r = rd(y * 4096 + 1024, 512)
            if done or not r or not any(w(r, k) & 0xF000 == 0x4000 for k in range(16, 128, 4)):
                continue
            done = True
            print("-- inode map page %d (from %#x), first extent at +%#x: block %d" % (v, 0xD000 + o if o < 512 else 0x9000 + o - 512, at, y))
            show("map page start", p[:128])
            show("map page extents", p[at:at + 64], at)
            for n in range(3, 9):
                show("inode slot %d" % n, rd(y * 4096 + n * 512, 288))
            show("inode slot 2", r)
            for k in range(128, 512, 4):
                d = rd(w(r, k) * 4096, 4096) if w(r, k) else b""
                if b"etc" in d and b"usr" in d:
                    show("root directory page, block %d (from +%#x)" % (w(r, k), k), d[:320])
                    break
if not done:
    print("inode map not found")

# IBM's own description, if the AIX system had it installed.
usr = path.replace("hd4.img", "hd2.img")
if usr != path:
    g = open(usr, "rb")
    at, left = 0, b""
    want = {b"struct dinode": 90, b"struct iag": 50}
    print("-- searching hd2 for AIX's j2 headers", file=sys.stderr)
    while want:
        b = g.read(16 << 20)
        if not b:
            break
        t = left + b
        for s in list(want):
            for m in re.finditer(re.escape(s) + rb"\s*\{", t):
                part = t[m.start():m.start() + 12000]
                if b"di_number" in part or b"inoext" in part:
                    print("--", s.decode())
                    for l in part.split(b"\n")[:want[s]]:
                        l = re.sub(rb"\s+", b" ", l).strip()
                        if l and not l.startswith(b"*"):
                            print(l[:110].decode("latin-1"))
                    del want[s]
                    break
        left = t[-12000:]
    if want:
        print("-- headers not found:", ", ".join(s.decode() for s in want))
EOF
echo "Saved in $out"
