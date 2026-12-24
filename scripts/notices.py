#!/usr/bin/env python3
"""Regenerate THIRD-PARTY.txt from the crates in Cargo.lock that reach the Linux binary.

usage: scripts/notices.py MUSL_COPYRIGHT_FILE > THIRD-PARTY.txt
"""
import collections, json, os, subprocess, sys

MIT = """MIT License

Copyright (c) {by}

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""

meta = json.loads(subprocess.check_output([
    "cargo", "metadata", "--format-version", "1", "--locked",
    "--filter-platform", "x86_64-unknown-linux-musl"]))
texts = collections.defaultdict(list)
listing = []
for p in sorted((p for p in meta["packages"] if p["source"]), key=lambda p: (p["name"], p["version"])):
    who = f"{p['name']} {p['version']}"
    listing.append(f"  {who:<32} {p['license']}")
    d = os.path.dirname(p["manifest_path"])
    found = [f for f in sorted(os.listdir(d)) if f.upper().startswith(("LICEN", "COPYING", "NOTICE", "UNLIC"))]
    # Where a choice is offered, MIT is taken; its text is the notice that must be kept.
    mit = [f for f in found if "MIT" in f.upper()]
    keep = [f for f in found if not mit or not ("APACHE" in f.upper() or "BSD" in f.upper() or "UNLIC" in f.upper())]
    if not keep:
        # Some crates name their license and leave out its text.
        if "Apache-2.0" in p["license"]:
            texts[open("LICENSE", encoding="utf-8").read().strip()].append(who)
        elif p["license"] == "MIT":
            by = ", ".join(a.split(" <")[0] for a in p["authors"]) or f"the {p['name']} authors"
            texts[MIT.format(by=by)].append(who)
        else:
            sys.exit(f"no license file in {who} ({p['license']})")
    for f in keep:
        texts[open(os.path.join(d, f), encoding="utf-8").read().strip()].append(who)
print("aromnt binaries include the following components, or were built with them.\n")
print("\n".join(listing))
print("  Rust standard library            MIT OR Apache-2.0 (The Rust Project contributors)")
print("  musl libc                        MIT")
for t, who in texts.items():
    print("\n" + "=" * 78 + "\n" + ", ".join(who) + "\n" + "=" * 78 + "\n\n" + t)
print("\n" + "=" * 78 + "\nmusl libc\n" + "=" * 78 + "\n\n" + open(sys.argv[1], encoding="utf-8").read().strip())
