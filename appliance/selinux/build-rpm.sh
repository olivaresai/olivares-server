#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# build-rpm.sh OUT: build olivares-selinux and olivares-appliance-selinux from olivares-selinux.spec with the policy
# builds of the recipe lock and its policy builder's transaction (rpm-build, make, bzip2, checkpolicy and every package
# dnf installs or upgrades with them), and copy the two noarch packages into OUT. dnf installs those files alone, with
# every repository disabled, so a build tool that is not pinned fails the build. Run as root in the pinned almalinux:10
# container, whose own python3 and curl fetch the files; the tree may be mounted read-only.
set -euo pipefail
out=${1:?usage: build-rpm.sh OUT}
here=$(cd "$(dirname "$0")" && pwd)
pins= work=
trap 'rm -rf -- "${pins:-}" "${work:-}"' EXIT
pins=$(mktemp -d)
work=$(mktemp -d)
bash "$here/fetch-pinned.sh" "$pins" selinux-policy selinux-policy-targeted selinux-policy-devel @policy-builder
rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10
dnf -y -q --disablerepo='*' --setopt=install_weak_deps=False --setopt=localpkg_gpgcheck=1 install "$pins"/*.rpm >/dev/null
rpm -q selinux-policy-devel checkpolicy rpm-build
rpmbuild -bb --define "_topdir $work/rpmbuild" --define "_sourcedir $here" "$here/olivares-selinux.spec" >/dev/null
for package in olivares-selinux olivares-appliance-selinux; do
  built=("$work"/rpmbuild/RPMS/noarch/"$package"-[0-9]*.noarch.rpm)
  [ "${#built[@]}" -eq 1 ] && [ -f "${built[0]}" ] || { echo "build-rpm.sh: rpmbuild left no single $package package" >&2; exit 1; }
  cp -- "${built[0]}" "$out/"
done
