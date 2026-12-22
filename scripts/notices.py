#!/usr/bin/env python3
"""Regenerate THIRD-PARTY.txt from the crates in Cargo.lock that reach the Linux binary.

usage: scripts/notices.py MUSL_COPYRIGHT_FILE > THIRD-PARTY.txt
"""
import collections, json, os, subprocess, sys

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
        sys.exit(f"no license file in {who}")
    for f in keep:
        texts[open(os.path.join(d, f), encoding="utf-8").read().strip()].append(who)
print("aromnt binaries include the following components, or were built with them.\n")
print("\n".join(listing))
print("  Rust standard library            MIT OR Apache-2.0 (The Rust Project contributors)")
print("  musl libc                        MIT")
for t, who in texts.items():
    print("\n" + "=" * 78 + "\n" + ", ".join(who) + "\n" + "=" * 78 + "\n\n" + t)
print("\n" + "=" * 78 + "\nmusl libc\n" + "=" * 78 + "\n\n" + open(sys.argv[1], encoding="utf-8").read().strip())
