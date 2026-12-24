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
    # For the C and assembly in ring (TLS): clang builds for any target, given its headers.
    dpkg --add-architecture amd64; dpkg --add-architecture arm64
    apt-get -qq update
    apt-get -qq -y install --no-install-recommends clang llvm >/dev/null 2>&1
    (cd /tmp && apt-get -qq download musl-dev:amd64 musl-dev:arm64 && for d in musl-dev_*.deb; do dpkg-deb -x "$d" /musl; done)
    # rust-lld and the bundled musl make a C cross-toolchain unnecessary.
    export RUSTFLAGS="-C linker=rust-lld -C linker-flavor=ld.lld"
    for t in $targets; do
      v=$(echo "$t" | tr - _); a=${t%%-*}
      export "CC_$v=clang" "AR_$v=llvm-ar" "CFLAGS_$v=-nostdlibinc -isystem /musl/usr/include/$a-linux-musl"
      cargo build --release --locked --target "$t"
      cp "/target/$t/release/aromnt" "dist/aromnt-${t%%-*}"
    done' sh "$@"
ls -l dist
