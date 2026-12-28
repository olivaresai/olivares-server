#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
# Build one native Anaconda installer from a signed Olivares RPM repository (the delivery the KIWI build reads: RPMs, repodata,
# delivery.json and the repository key). The key is checked as the KIWI build checks it, against the release fingerprint of
# package-repository-key.json, or PACKAGE_KEY_FINGERPRINT for a qualification delivery. Docker's four RPMs, the files the lock
# pins, join the ISO's repository so the optional apps' runtime installs from the ISO, as it does in the KIWI image.
# The delivery's key verifies the packages at build time only. The installed system trusts its channel's key: CHANNEL
# (release or rc-test) and CHANNEL_KEY, the channel's public key file, which kiwi/channel_key.py checks against the
# fingerprint package-repository-key.json pins for the channel before anything is built. It travels as a file of its own
# at the ISO's root, /RPM-GPG-KEY-olivares-package-repository, which the kickstart's %post installs; a build without both,
# with another channel, another key or a file of more than one key stops here. The channel's repository file and licensing
# origin go with its key (channel_key.py checks the three agree): the ISO's root also carries the record the installed
# system is checked against (/olivares-channel), the check (/olivares-channel-route.sh, kiwi/channel_route.sh) and, for a
# channel that names a licensing endpoint, its repository file (/olivares-channel.repo); the kickstart's %post installs
# and checks them.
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
channel=${CHANNEL:-}
case "$channel" in
  release|rc-test) ;;
  *) printf 'CHANNEL is release or rc-test, not %s: the installed system trusts its channel'"'"'s key\n' "${channel:-nothing}" >&2; exit 2 ;;
esac
[ -n "${CHANNEL_KEY:-}" ] || { printf 'no CHANNEL_KEY: the %s channel'"'"'s package-repository key must reach the build\n' "$channel" >&2; exit 2; }
channel_key=$(realpath "$CHANNEL_KEY")
channel_route=$(python3 -I "$kiwi/channel_key.py" "$channel" "$channel_key")
read -r channel_fingerprint channel_baseurl channel_endpoint channel_repository <<< "$channel_route"
printf 'channel: %s, trusted key %s, repository %s, licensing endpoint %s\n' "$channel" "$channel_fingerprint" \
  "$channel_baseurl" "$channel_endpoint"
# The AlmaLinux metadata the job read once, when the job names it: the installers then resolve from the same copy as the
# image, and never from a second read of a tree that updates in place (snapshot.py).
tree_metadata=()
if [ -n "${APPLIANCE_TREE_METADATA:-}" ]; then
  [ -d "$APPLIANCE_TREE_METADATA" ] || {
    printf 'APPLIANCE_TREE_METADATA names no directory: %s\n' "$APPLIANCE_TREE_METADATA" >&2; exit 2; }
  tree_metadata=(-v "$(realpath "$APPLIANCE_TREE_METADATA"):/work/tree-metadata:ro" -e TREE_METADATA=/work/tree-metadata)
fi
fingerprint=${PACKAGE_KEY_FINGERPRINT:-$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_fingerprint"])' "$kiwi/package-repository-key.json")}
python3 -I "$kiwi/delivery_check.py" --package-dir "$repo" --expected-fingerprint "$fingerprint" >/dev/null
here=$(dirname "$ks")
read -r BOOT_URL BOOT_SHA256 < <(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import artifacts; print(artifacts.BOOT_URL, artifacts.BOOT_SHA256)' "$here")
export BOOT_URL BOOT_SHA256
outdir=$(dirname "$output")
mkdir -p "$outdir"
# The delivery stays as delivered: the ISO's repository is a copy that createrepo_c re-indexes with Docker's RPMs in it.
stage=$(mktemp -d "$outdir/stage.XXXXXX")
readback=$(mktemp "$outdir/product-readback.XXXXXXXX")
channel_files=$(mktemp -d "$outdir/channel.XXXXXXXX")
trap 'rm -rf -- "$stage" "$channel_files"; rm -f -- "$readback"' EXIT
# The medium carries a private copy of the key, checked again: the bytes installed are the bytes that passed.
trusted=$channel_files/RPM-GPG-KEY-olivares-package-repository
cp "$channel_key" "$trusted"
[ "$(python3 -I "$kiwi/channel_key.py" "$channel" "$trusted")" = "$channel_route" ] || {
  printf 'the %s channel key changed after its check\n' "$channel" >&2; exit 1; }
printf '%s %s %s %s %s\n' "$channel" "$channel_fingerprint" "$(sha256sum "$trusted" | cut -d' ' -f1)" "$channel_baseurl" \
  "$channel_endpoint" > "$channel_files/olivares-channel"
cp "$kiwi/channel_route.sh" "$channel_files/olivares-channel-route.sh"
if [ "$channel_endpoint" != - ]; then
  cp "$channel_repository" "$channel_files/olivares-channel.repo"
fi
chmod 0644 "$channel_files"/*
chmod 0755 "$channel_files"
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
# The relock can create a local recipe commit. The reviewed product pin still identifies the CLI in the RPM.
export EDITION SOURCE_COMMIT RECIPE_COMMIT VERSION
EDITION=$edition
RECIPE_COMMIT=${APPLIANCE_RECIPE_COMMIT:-$(git -C "$root" rev-parse --verify HEAD 2>/dev/null || true)}
SOURCE_COMMIT=${APPLIANCE_PRODUCT_COMMIT-$RECIPE_COMMIT}
VERSION=${VERSION-}
python3 -I "$kiwi/rpm_identity.py" "$repo" "$VERSION" "$SOURCE_COMMIT" > "$readback"
. "$root/appliance/images/host/confined-builder.sh"
docker run --rm "${CONFINED_BUILDER_ARGS[@]}" "${CONFINED_BUILDER_LOOP_ARGS[@]}" -e BOOT_URL -e BOOT_SHA256 -e EDITION -e VERSION -e SOURCE_COMMIT -e RECIPE_COMMIT \
  -v "$stage:/work/olivares:ro" -v "$ks:/work/olivares.ks:ro" -v "$outdir:/work/out" \
  -v "$here:/work/anaconda:ro" -v "$kiwi:/work/kiwi:ro" -v "$lock:/work/input-lock.json:ro" \
  -v "$root/appliance/logos/assets:/work/logos:ro" \
  -v "$readback:/work/product-readback.json:ro" -v "$root/RELEASE-VERSION:/work/RELEASE-VERSION:ro" \
  -v "$channel_files:/work/channel:ro" "${tree_metadata[@]}" "$image" \
  "$CONFINED_BUILDER_ENTRY" bash -c 'set -euo pipefail
    python3 /work/anaconda/snapshot.py /work/kiwi/almalinux-repositories.json /work/pinned ${TREE_METADATA:+"$TREE_METADATA"}
    python3 /work/anaconda/builder.py
    bash /work/anaconda/media.sh /work/olivares.ks /work/olivares /work/media
    python3 /work/anaconda/product_img.py /work/media/product.img "$EDITION" "$VERSION" /work/logos
    channel_files=()
    for file in /work/channel/*; do
      cp "$file" /work/media/
      channel_files+=(--add "/work/media/${file##*/}")
    done
    python3 /work/anaconda/inventory.py /work/media /work/input-lock.json "$VERSION" "$SOURCE_COMMIT" \
      --recipe-commit "$RECIPE_COMMIT" --release-file /work/RELEASE-VERSION --rpm-readback /work/product-readback.json
    curl -fsSL --retry 3 --retry-all-errors -o /work/out/boot.iso "$BOOT_URL"
    printf "%s  %s\n" "$BOOT_SHA256" /work/out/boot.iso | sha256sum -c -
    xorriso -osirrox on -indev /work/out/boot.iso -extract /EFI/BOOT/grub.cfg /work/efi-grub.cfg -extract /boot/grub2/grub.cfg /work/bios-grub.cfg
    python3 /work/anaconda/product_img.py --brand-grub "$EDITION" /work/efi-grub.cfg /work/bios-grub.cfg
    xorriso -indev /work/out/boot.iso -outdev /work/out/boot-branded.iso -boot_image any replay -map /work/media/product.img /images/product.img -map /work/efi-grub.cfg /EFI/BOOT/grub.cfg -map /work/bios-grub.cfg /boot/grub2/grub.cfg
    cp /work/out/boot-branded.iso /work/out/boot.iso
    rm /work/out/boot-branded.iso
    boot_cmdline=()
    # The Server installer is text-only (server.ks sets `text`); disabling Plymouth on the installer kernel command line
    # keeps plymouth-start.service skipped by ConditionKernelCommandLine=!plymouth.enable=0 instead of racing simpledrm
    # teardown when the PCI DRM driver claims card0 on headless virtual hardware.
    [ "$EDITION" != server ] || boot_cmdline=(-c "plymouth.enable=0 rd.plymouth=0")
    mkksiso --ks /work/olivares.ks "${boot_cmdline[@]}" --add /work/media/BaseOS --add /work/media/AppStream --add /work/media/olivares --add /work/media/package-lock.json "${channel_files[@]}" /work/out/boot.iso /work/out/installer.iso
    xorriso -osirrox on -indev /work/out/installer.iso -extract /package-lock.json /work/embedded-lock.json
    # The ISO carries the lock the media was built from, its product branding image and its channel files as they were
    # checked. The builder has coreutils, not diffutils.
    [ "$(sha256sum < /work/media/package-lock.json)" = "$(sha256sum < /work/embedded-lock.json)" ] || { echo "the installer carries another package lock than its media" >&2; exit 1; }
    xorriso -osirrox on -indev /work/out/installer.iso -extract /images/product.img /work/embedded-product.img
    [ "$(sha256sum < /work/media/product.img)" = "$(sha256sum < /work/embedded-product.img)" ] || { echo "the installer carries another product.img than its media" >&2; exit 1; }
    for file in /work/channel/*; do
      xorriso -osirrox on -indev /work/out/installer.iso -extract "/${file##*/}" "/work/embedded-${file##*/}"
      [ "$(sha256sum < "$file")" = "$(sha256sum < "/work/embedded-${file##*/}")" ] || { echo "the installer carries another ${file##*/} than the one its channel gave" >&2; exit 1; }
    done
    xorriso -osirrox on -indev /work/out/installer.iso -extract /EFI/BOOT/grub.cfg /work/embedded-efi-grub.cfg -extract /boot/grub2/grub.cfg /work/embedded-bios-grub.cfg
    python3 /work/anaconda/product_img.py --check-grub "$EDITION" /work/embedded-efi-grub.cfg /work/embedded-bios-grub.cfg
    rm /work/out/boot.iso
    cp /work/media/*nevras.txt /work/media/package-lock.json /work/out/
    chown -R "$(stat -c %u:%g /work/out)" /work/out'
if [ ! -f "$outdir/installer.iso" ]; then
  printf 'mkksiso left no installer\n' >&2
  exit 1
fi
if [ "$outdir/installer.iso" != "$output" ]; then
  mv "$outdir/installer.iso" "$output"
fi

for inventory in package-nevras.txt source-nevras.txt builder-nevras.json package-lock.json; do
  mv "$outdir/$inventory" "$output.$inventory"
done
python3 -I "$here/artifacts.py" "$output" "$edition" --epoch "${SOURCE_DATE_EPOCH:-$(date +%s)}"
stat -c "installer bytes: %s" "$output"
