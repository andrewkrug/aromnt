#!/bin/sh
# Turn the binaries from build.sh into tarballs, RPMs and SHA256SUMS in dist/.
set -eu
cd "$(dirname "$0")/.."
ver=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
for a in x86_64 aarch64; do [ -f "dist/aromnt-$a" ] || { echo "run ./build.sh first" >&2; exit 1; }; done
docker run --rm -v "$PWD":/src -w /src registry.access.redhat.com/ubi9/ubi sh -euc '
  ver=$1
  rm -f dist/*.rpm dist/*.tar.gz dist/SHA256SUMS
  dnf -q -y install rpm-build >/dev/null
  for a in x86_64 aarch64; do
    rpmbuild --quiet -bb --target "$a" --define "ver $ver" --define "src /src" \
      --define "_rpmdir /tmp/rpm" packaging/aromnt.spec
    n=aromnt-$ver-$a; s=/tmp/$n; mkdir -p "$s/docs" "$s/contrib"
    cp "dist/aromnt-$a" "$s/aromnt"
    cp README.md LICENSE THIRD-PARTY.txt CHANGELOG.md "$s"; cp docs/*.md "$s/docs"; cp contrib/*.pl "$s/contrib"
    tar -C /tmp --owner=0 --group=0 --numeric-owner -czf "dist/$n.tar.gz" "$n"
  done
  cp /tmp/rpm/*/*.rpm dist/
  cd dist && sha256sum *.tar.gz *.rpm > SHA256SUMS' sh "$ver"
cat dist/SHA256SUMS
