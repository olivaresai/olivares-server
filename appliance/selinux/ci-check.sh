#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# The hosted SELinux check of the two modules, olivares and olivares_appliance, run as root in the pinned almalinux:10
# container by the appliance-selinux workflow: generator output, unit tests, the labels the manifest expects of the base
# policy's own paths, SELint, each module equals its rows (cil), and the packages as rpm installs them: olivares-selinux
# alone, as the product's rpm pulls it, grants every row of olivares and none of the denied accesses it can name, adds
# only the port records no other record holds, and names the others; with olivares_appliance the policy grants every row
# and none of denied.tsv; olivares-appliance-selinux makes its records; erasing both leaves no module and no record. The
# policy and its tools are the builds of the recipe lock; SELint and its EPEL libraries are pinned below.
set -euo pipefail
cd "$(dirname "$0")/../.."

pins= work=   # cleared before the trap: an exit before the assignment removes nothing of the caller's
trap 'rm -rf -- "${pins:-}" "${work:-}"' EXIT
pins=$(mktemp -d)
work=$(mktemp -d)
SELINT_VERSION=1.5.1

dnf -y -q install python3 curl >/dev/null
# The policy builds of the lock: one source of truth with the image recipe.
# passt-selinux and passt: olivares-selinux requires them (the session route runs pasta in its own domain).
bash appliance/selinux/fetch-pinned.sh "$pins" selinux-policy selinux-policy-targeted selinux-policy-devel container-selinux \
  setools-console python3-setools passt passt-selinux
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
  "$pins"/setools-console-*.rpm "$pins"/python3-setools-*.rpm "$pins"/passt-0*.rpm "$pins"/passt-selinux-*.rpm \
  policycoreutils policycoreutils-python-utils libselinux-utils rpm-build dnf-plugins-core git-core make bzip2 gawk
rpm -q selinux-policy selinux-policy-targeted selinux-policy-devel container-selinux setools-console passt passt-selinux
grep -x 'SELINUXTYPE=targeted' /etc/selinux/config
dnf -y -q --setopt=install_weak_deps=False --enablerepo=crb install gcc pcre2-devel \
  "$pins"/libconfuse-3.3-*.rpm "$pins"/libconfuse-devel-*.rpm "$pins"/uthash-devel-*.rpm
tar -xzf "$pins/selint-$SELINT_VERSION.tar.gz" -C "$work"
(cd "$work/selint-$SELINT_VERSION" && ./configure --without-check --prefix=/usr/local >/dev/null && make -j2 >/dev/null && make install >/dev/null)

python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
python3 appliance/selinux/generate.py --check
# The labels the manifest expects of the base policy's own paths are the ones the pinned policy's file contexts give a
# fresh image: a relabeled program would keep its row's grant in force and its access refused (compare_rules labels).
python3 appliance/selinux/compare_rules.py labels

modules=(olivares olivares_appliance)
mkdir -p "$work/module" "$work/baseline"
for m in "${modules[@]}"; do cp "appliance/selinux/$m.te" "appliance/selinux/$m.fc" "appliance/selinux/$m.if" "$work/module/"; done
python3 appliance/selinux/generate.py --declarations-only --out "$work/baseline"
for dir in "$work/module" "$work/baseline"; do
  make -C "$dir" NAME=targeted -f /usr/share/selinux/devel/Makefile olivares.pp olivares_appliance.pp >/dev/null
  for m in "${modules[@]}"; do /usr/libexec/selinux/hll/pp "$dir/$m.pp" "$dir/$m.cil"; done
done

/usr/local/bin/selint --version
for m in "${modules[@]}"; do
  /usr/local/bin/selint --context=/usr/share/selinux/devel/include --level=W --summary --fail \
    "appliance/selinux/$m.te" "appliance/selinux/$m.if" "appliance/selinux/$m.fc"
  python3 appliance/selinux/compare_rules.py cil --name "$m" --module "$work/module/$m.cil" --baseline "$work/baseline/$m.cil"
done

# The packages, built from the spec as the image recipe builds them.
rpmbuild -bb --define "_topdir $work/rpmbuild" --define "_sourcedir $PWD/appliance/selinux" \
  appliance/selinux/olivares-selinux.spec >/dev/null
product_rpm=$(ls "$work"/rpmbuild/RPMS/noarch/olivares-selinux-[0-9]*.noarch.rpm)
appliance_rpm=$(ls "$work"/rpmbuild/RPMS/noarch/olivares-appliance-selinux-[0-9]*.noarch.rpm)
current_policy() { find /etc/selinux/targeted/policy -name 'policy.*' | sort -V | tail -n 1; }
# The local port records, one "type proto port" line each, sorted.
records() { semanage port -l -C -n | awk '{ for (i = 3; i <= NF; i++) { p = $i; sub(",", "", p); print $1, $2, p } }' | sort; }
fail() { echo "ci-check: $*" >&2; exit 1; }

# olivares-selinux alone, as the product's rpm pulls it: the product's module, its four port records (8444 and 11434
# lie only in the unreserved range; 7443 and 7444, the paid node listeners, C151/C152), and the four ports the base policy
# holds named on stderr and left to it.
rpm -i "$product_rpm" 2>"$work/product.err" || { cat "$work/product.err" >&2; fail "olivares-selinux did not install"; }
cat "$work/product.err" >&2
# The package ships CIL, which the host compiles with its own libsepol (a .pp carries the builder's version).
semodule -lfull | grep -E '^200 olivares[[:space:]]+cil[[:space:]]*$' || fail "olivares-selinux did not install its module as CIL"
! semodule -lfull | grep -E ' olivares_appliance[[:space:]]' || fail "olivares-selinux installed the appliance's module"
product_records=$(printf '%s\n' 'olivares_grpc_port_t tcp 8444' 'olivares_model_runtime_port_t tcp 11434' \
  'olivares_node_port_t tcp 7443' 'olivares_node_port_t tcp 7444' | sort)
[ "$(records)" = "$product_records" ] || fail "olivares-selinux left the records: $(records)"
for held in 'tcp 8443 already belongs to http_port_t, which keeps it; the engine reaches it through the boolean olivares_engine_bind_http' \
            'tcp 1234 already belongs to monopd_port_t, which keeps it; the engine reaches it through the boolean olivares_engine_connect_local_models' \
            'tcp 8000 already belongs to soundd_port_t, which keeps it; the engine reaches it through the boolean olivares_engine_connect_local_models' \
            'tcp 8080 already belongs to http_cache_port_t, which keeps it; the engine reaches it through the boolean olivares_engine_connect_local_models'; do
  grep -qF "olivares-selinux: $held" "$work/product.err" || fail "olivares-selinux did not name: $held"
done
# The pinned policy's own types of the runtimes' ports, which olivares_engine_connect_local_models names.
for record in 'monopd_port_t tcp 1234' 'soundd_port_t tcp 8000' 'http_cache_port_t tcp 8080'; do
  # grep reads the whole list (no -q): an early exit would end awk by SIGPIPE, which pipefail reports as a failure.
  semanage port -l -n | awk '{ for (i = 3; i <= NF; i++) { p = $i; sub(",", "", p); print $1, $2, p } }' | grep -x "$record" >/dev/null ||
    fail "the pinned policy has no record $record"
done
# Both booleans' states: compare_rules reads each boolean's default (PROD-70, PROD-54: on), checks every conditional
# row with its boolean on and every denied row in each state the booleans give (N-PROD-PORT, N-*-LOCAL-*).
timeout --verbose --kill-after=10s 4m python3 appliance/selinux/compare_rules.py policy --only olivares --policy "$(current_policy)"

# Both modules, as the store holds them before the appliance's package turns its boolean off: every row, every denial.
semodule -X 200 -i "$work/module/olivares_appliance.pp"
semodule -lfull | grep -E '^200 olivares_appliance[[:space:]]'
timeout --verbose --kill-after=10s 4m python3 appliance/selinux/compare_rules.py policy --policy "$(current_policy)"
semodule -X 200 -r olivares_appliance

# olivares-appliance-selinux: its five records beside the product's node ports, and the boolean off; erasing it gives them back, erasing olivares-selinux
# then removes the product's records and module.
rpm -i "$appliance_rpm"
semodule -lfull | grep -E '^200 olivares_appliance[[:space:]]+cil[[:space:]]*$' || fail "olivares-appliance-selinux did not install its module as CIL"
[ "$(records)" = "$(printf '%s\n' 'olivares_app_admin_port_t tcp 81' 'olivares_console_port_t tcp 8443' \
  'olivares_grpc_port_t tcp 8444' 'olivares_model_runtime_port_t tcp 11434' 'olivares_model_runtime_port_t tcp 1234' \
  'olivares_model_runtime_port_t tcp 8000' 'olivares_model_runtime_port_t tcp 8080' \
  'olivares_node_port_t tcp 7443' 'olivares_node_port_t tcp 7444' | sort)" ] ||
  fail "olivares-appliance-selinux left the records: $(records)"
for b in olivares_engine_bind_http olivares_engine_connect_local_models; do
  semanage boolean -E | grep -F "$b" | grep -Eq -- '(-0|--off)' || fail "olivares-appliance-selinux did not turn $b off"
done
rpm -e olivares-appliance-selinux
[ "$(records)" = "$product_records" ] || fail "erasing olivares-appliance-selinux left the records: $(records)"
! semodule -lfull | grep -E ' olivares_appliance[[:space:]]' || fail "erasing olivares-appliance-selinux left its module"
rpm -e olivares-selinux
[ -z "$(records)" ] || fail "erasing olivares-selinux left the records: $(records)"
! semodule -lfull | grep -E ' olivares(_appliance)?[[:space:]]' || fail "erasing olivares-selinux left its module"
echo "ci-check: both modules installed, checked and erased"
