#!/bin/sh
# Install the latest aromnt release:
#   curl -fsSL https://raw.githubusercontent.com/andrewkrug/aromnt/main/install.sh | bash
# Uses the RPM where rpm and dnf or yum exist, otherwise copies the binary to /usr/local/bin.
# AROMNT_VERSION=0.1.0 selects a version.
set -eu

die() { echo "aromnt install: $*" >&2; exit 1; }

# In a function, so that a download cut short runs nothing.
main() {
  repo=https://github.com/andrewkrug/aromnt
  [ "$(uname -s)" = Linux ] || die "Linux only"
  case $(uname -m) in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "no build for $(uname -m)" ;;
  esac
  for c in curl sha256sum; do command -v "$c" >/dev/null || die "$c is needed"; done
  if [ "$(id -u)" = 0 ]; then sudo=; else
    command -v sudo >/dev/null || die "run as root, or install sudo"
    sudo=sudo
  fi

  ver=${AROMNT_VERSION:-}
  if [ -z "$ver" ]; then
    url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$repo/releases/latest") || die "cannot reach $repo"
    case $url in */tag/v*) ver=${url##*/tag/v} ;; *) die "no release found" ;; esac
  fi
  ver=${ver#v}

  if command -v rpm >/dev/null && { command -v dnf || command -v yum; } >/dev/null; then
    file=aromnt-$ver-1.$arch.rpm
  else
    file=aromnt-$ver-$arch.tar.gz
    command -v tar >/dev/null && command -v gzip >/dev/null || die "tar and gzip are needed"
  fi

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  echo "Downloading $file"
  for f in "$file" SHA256SUMS; do
    curl -fsSL -o "$tmp/$f" "$repo/releases/download/v$ver/$f" || die "cannot download $f for version $ver"
  done
  (cd "$tmp" && awk -v f="$file" '$2 == f' SHA256SUMS >sum && [ -s sum ] && sha256sum -c sum >/dev/null) ||
    die "checksum mismatch for $file; nothing was installed"

  case $file in
    *.rpm)
      $sudo rpm -U --replacepkgs --oldpackage "$tmp/$file"
      bin=/usr/bin/aromnt
      ;;
    *)
      tar -xzf "$tmp/$file" -C "$tmp"
      $sudo mkdir -p /usr/local/bin
      $sudo install -m 0755 "$tmp/aromnt-$ver-$arch/aromnt" /usr/local/bin/aromnt
      bin=/usr/local/bin/aromnt
      ;;
  esac
  echo "Installed $("$bin" --version) at $bin"
}

main
