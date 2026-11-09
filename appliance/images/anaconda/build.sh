#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares.AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
# Build one native Anaconda installer from a signed Olivares RPM repository (the delivery the KIWI build reads: RPMs, repodata,
# delivery.json and the repository key). The key is checked as the KIWI build checks it, against the release fingerprint of
# package-repository-key.json, or PACKAGE_KEY_FINGERPRINT for a qualification delivery. Docker's four RPMs, the files the lock
# pins, join the ISO's repository so the optional apps' runtime installs from the ISO, as it does in the KIWI image.
set -euo pipefail
if [ "$#" -ne 3 ]; then
  printf 'usage: %s server|desktop RPM_REPO OUTPUT.iso\n' "$0" >&2
  exit 2
fi
edition=$1
repo=$(realpath "$2")
output=$(realpath -m "$3")
case "$edition" in
  server|desktop) ;;
  *) printf 'unknown edition: %s\n' "$edition" >&2; exit 2 ;;
esac
ks=$(realpath "$(dirname "$0")/$edition.ks")
[ -f "$ks" ] || { printf 'missing Kickstart: %s\n' "$ks" >&2; exit 2; }
[ -d "$repo" ] || { printf 'missing RPM repository: %s\n' "$repo" >&2; exit 2; }
root=$(realpath "$(dirname "$0")/../../..")
kiwi=$root/appliance/images/kiwi
lock=$root/appliance/images/toolchain/almalinux10/input-lock.json
fingerprint=${PACKAGE_KEY_FINGERPRINT:-$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_fingerprint"])' "$kiwi/package-repository-key.json")}
python3 -I "$kiwi/delivery_check.py" --package-dir "$repo" --expected-fingerprint "$fingerprint" >/dev/null
outdir=$(dirname "$output")
mkdir -p "$outdir"
# The delivery stays as delivered: the ISO's repository is a copy that createrepo_c re-indexes with Docker's RPMs in it.
stage=$(mktemp -d "$outdir/stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT
cp -a "$repo/." "$stage/"
python3 -I -c 'import json, sys
sys.path.insert(0, sys.argv[1])
import container_runtime
for path in container_runtime.stage(json.load(open(sys.argv[2]))["container_runtime"], sys.argv[3], sys.argv[4]):
    print(path)' "$kiwi" "$lock" "$kiwi/RPM-GPG-KEY-docker" "$stage" > "$stage/.docker-rpms"
docker_rpms=()
while read -r rpm; do docker_rpms+=(--rpm "$rpm"); done < "$stage/.docker-rpms"
rm "$stage/.docker-rpms"
python3 -I "$root/scripts/rpm-payload-sign.py" --verify-with "$kiwi/RPM-GPG-KEY-docker" "${docker_rpms[@]}"
image=almalinux:10@sha256:ba31c3299856068f77bc10574cad51b0a4f6a3dafb882668656e1639bee63db6
docker run --rm --privileged \
  -v "$stage:/work/olivares" -v "$ks:/work/olivares.ks:ro" -v "$outdir:/work/out" "$image" \
  bash -c 'set -euo pipefail
    dnf -y install lorax lorax-lmc-novirt xorriso isomd5sum createrepo_c
    createrepo_c /work/olivares
    curl -fsSL --retry 3 --retry-all-errors -o /work/out/boot.iso https://repo.almalinux.org/almalinux/10.2/isos/x86_64/AlmaLinux-10.2-x86_64-boot.iso
    printf "%s  %s\n" b3f865468075bcada8f208d830289302c67529789d668041d24e8d6fc697ba6a /work/out/boot.iso | sha256sum -c -
    mkksiso --ks /work/olivares.ks --add /work/olivares /work/out/boot.iso /work/out/installer.iso
    rm /work/out/boot.iso
    chown -R "$(stat -c %u:%g /work/out)" /work/olivares'
if [ ! -f "$outdir/installer.iso" ]; then
  printf 'mkksiso left no installer\n' >&2
  exit 1
fi
if [ "$outdir/installer.iso" != "$output" ]; then
  mv "$outdir/installer.iso" "$output"
fi
