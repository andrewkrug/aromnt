#!/bin/sh
# Build fully static Linux binaries into dist/. Needs only Docker.
# The target machine needs nothing beyond the kernel's fuse module.
set -eu
cd "$(dirname "$0")"
mkdir -p dist
# Rust 1.100.1. Pinned so that a release can be rebuilt with the same compiler.
image=rust@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819
docker run --rm -v "$PWD":/src -v aromnt-cargo:/usr/local/cargo/registry -v aromnt-target:/target \
  -w /src -e CARGO_TARGET_DIR=/target "$image" sh -euc '
    targets="${*:-x86_64-unknown-linux-musl aarch64-unknown-linux-musl}"
    rustup -q target add $targets
    # rust-lld and the bundled musl make a C cross-toolchain unnecessary.
    export RUSTFLAGS="-C linker=rust-lld -C linker-flavor=ld.lld"
    for t in $targets; do
      cargo build --release --locked --target "$t"
      cp "/target/$t/release/aromnt" "dist/aromnt-${t%%-*}"
    done' sh "$@"
ls -l dist
