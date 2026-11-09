#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares.AI
# SPDX-License-Identifier: AGPL-3.0-only
# The hosted SELinux check of the appliance module, run as root in the pinned almalinux:10 container by the
# appliance-selinux workflow: generator output, unit tests, SELint, the module equals its rows (cil), and the
# policy installed with the module grants every row and none of denied.tsv (policy). The policy and its tools are
# the builds of the recipe lock; SELint and its EPEL libraries are pinned below.
set -euo pipefail
cd "$(dirname "$0")/../.."

lock=appliance/images/toolchain/almalinux10/input-lock.json
pins=$(mktemp -d)
work=$(mktemp -d)
SELINT_VERSION=1.5.1

dnf -y -q install python3 curl >/dev/null
# name, url and sha256 of the policy builds, from the lock: one source of truth with the image recipe.
python3 - "$lock" <<'PY' | while read -r sha url; do
import json, sys
lock = json.load(open(sys.argv[1]))
packages = {**lock["distribution"]["system_packages"], **lock["image_packages"]}
for name in ("selinux-policy", "selinux-policy-targeted", "selinux-policy-devel", "container-selinux"):
    print(packages[name]["sha256"], packages[name]["url"])
PY
  curl -fsSL --retry 3 -o "$pins/${url##*/}" "$url"
  echo "$sha  $pins/${url##*/}" | sha256sum -c -
done
# SELint's own libraries are EPEL 10's (AlmaLinux has neither); SELint is the upstream release tarball.
while read -r sha url; do
  curl -fsSL --retry 3 -o "$pins/${url##*/}" "$url"
  echo "$sha  $pins/${url##*/}" | sha256sum -c -
done <<PINS
2fb74fdf35ea5137148803a7a9c3cb85ba5d8f76e13be175facda8b5a6a86850 https://dl.fedoraproject.org/pub/epel/10/Everything/x86_64/Packages/l/libconfuse-3.3-13.el10_0.x86_64.rpm
dfa37f3099de4447a03b61be09d0de6d377579175eb6863ef431cf0a5e67c886 https://dl.fedoraproject.org/pub/epel/10/Everything/x86_64/Packages/l/libconfuse-devel-3.3-13.el10_0.x86_64.rpm
64440d20799a957a31d3fd65aae59e8671f33271877dbd25ed29b8df0d460149 https://dl.fedoraproject.org/pub/epel/10/Everything/x86_64/Packages/u/uthash-devel-2.3.0-8.el10_0.noarch.rpm
f41c069f394e578580c6d3f592d993588a5b02dbc1e973f13eb4064eaddfefd4 https://github.com/SELinuxProject/selint/releases/download/v$SELINT_VERSION/selint-$SELINT_VERSION.tar.gz
PINS

dnf -y -q --setopt=install_weak_deps=False install "$pins"/selinux-policy-*.rpm "$pins"/container-selinux-*.rpm \
  policycoreutils policycoreutils-python-utils setools-console rpm-build dnf-plugins-core git-core make bzip2 gawk
rpm -q selinux-policy selinux-policy-targeted selinux-policy-devel container-selinux setools-console
grep -x 'SELINUXTYPE=targeted' /etc/selinux/config
dnf -y -q --setopt=install_weak_deps=False --enablerepo=crb install gcc pcre2-devel \
  "$pins"/libconfuse-3.3-*.rpm "$pins"/libconfuse-devel-*.rpm "$pins"/uthash-devel-*.rpm
tar -xzf "$pins/selint-$SELINT_VERSION.tar.gz" -C "$work"
(cd "$work/selint-$SELINT_VERSION" && ./configure --without-check --prefix=/usr/local >/dev/null && make -j2 >/dev/null && make install >/dev/null)

python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
python3 appliance/selinux/generate.py --check

mkdir -p "$work/module" "$work/baseline"
cp appliance/selinux/olivares.te appliance/selinux/olivares.fc appliance/selinux/olivares.if "$work/module/"
python3 appliance/selinux/generate.py --declarations-only --out "$work/baseline"
for dir in "$work/module" "$work/baseline"; do
  make -C "$dir" NAME=targeted -f /usr/share/selinux/devel/Makefile olivares.pp >/dev/null
  /usr/libexec/selinux/hll/pp "$dir/olivares.pp" "$dir/olivares.cil"
done

/usr/local/bin/selint --version
/usr/local/bin/selint --context=/usr/share/selinux/devel/include --level=W --summary --fail \
  appliance/selinux/olivares.te appliance/selinux/olivares.if appliance/selinux/olivares.fc
python3 appliance/selinux/compare_rules.py cil --module "$work/module/olivares.cil" --baseline "$work/baseline/olivares.cil"

semodule -X 200 -i "$work/module/olivares.pp"
semodule -lfull | grep -E '^200 olivares[[:space:]]'
policy=$(find /etc/selinux/targeted/policy -name 'policy.*' | sort -V | tail -n 1)
timeout --verbose --kill-after=10s 4m python3 appliance/selinux/compare_rules.py policy --policy "$policy"
