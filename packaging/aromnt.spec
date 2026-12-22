# Packages the static binary made by build.sh. Use scripts/package.sh.
%global debug_package %{nil}
%global __strip /bin/true
# gzip, so that RHEL 7 and 8 can read a package built on 9.
%global _binary_payload w9.gzdio

Name:     aromnt
Version:  %{ver}
Release:  1
Summary:  Read-only access to AIX disks for forensic analysis
License:  GPL-2.0-or-later

%description
Mounts AIX LVM volumes with JFS2 or JFS filesystems read-only on Linux, and
recovers deleted files from them. Experimental.

%install
install -Dpm0755 %{src}/dist/aromnt-%{_target_cpu} %{buildroot}%{_bindir}/aromnt
for f in README.md LICENSE THIRD-PARTY.txt CHANGELOG.md docs/FORMATS.md docs/VALIDATION.md; do
  install -Dpm0644 %{src}/$f %{buildroot}/usr/share/doc/aromnt/$(basename $f)
done
install -Dpm0644 -t %{buildroot}/usr/share/aromnt %{src}/contrib/*.pl

%files
%{_bindir}/aromnt
/usr/share/doc/aromnt
/usr/share/aromnt
