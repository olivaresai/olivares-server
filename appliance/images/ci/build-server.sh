#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Runs inside host/run.sh. Keep the installer verdict even when the KIWI battery fails; the boot check then boots the
# KIWI disk image it built (formats.json names it) with no seed, and fails its first-admin-on-disk-image check when none
# was built.
# EVIDENCE_OVERLAY, the optional third argument, is the candidate's sealed installed evidence (the Community candidate's
# olivares-evidence-*.tar.gz, of the engine VERIFIED_RPM packages; VERSION names that candidate): both images then install
# it from the signed delivery (qualification-delivery.sh EVIDENCE_OVERLAY), and its SHA-256 joins the build's evidence.
set -euo pipefail
usage='usage: build-server.sh WORK_DIRECTORY VERIFIED_RPM [EVIDENCE_OVERLAY]'
[ "$#" -ge 2 ] && [ "$#" -le 3 ] || { echo "$usage" >&2; exit 2; }
work=${1:?$usage}
export PRODUCT_RPM=${2:?$usage}
unset EVIDENCE_OVERLAY
if [ "$#" -eq 3 ]; then
  export EVIDENCE_OVERLAY=$3
  [ -f "$EVIDENCE_OVERLAY" ] && [ ! -L "$EVIDENCE_OVERLAY" ] || { echo "build-server.sh: no overlay file $EVIDENCE_OVERLAY" >&2; exit 2; }
  sha256sum "$EVIDENCE_OVERLAY" > "$work/evidence/installed-evidence.sha256"
fi
# The Community Server updates from the published repository: its images trust the release channel's key, whatever key
# signed this qualification delivery.
export CHANNEL=release CHANNEL_KEY=appliance/images/kiwi/channel-keys/release.asc
# Build from committed pins. Refresh moved repository pins in a reviewed pin change. The AlmaLinux trees update in place, so
# this job reads their metadata once: the builder, the image and the installer all take this copy, checked against the pins.
export APPLIANCE_TREE_METADATA=$work/tree-metadata
python3 -I appliance/images/toolchain/almalinux10/read_trees.py "$APPLIANCE_TREE_METADATA"
bash appliance/images/kiwi/qualification-delivery.sh "$work/delivery"
cp "$work/delivery/packages/delivery.json" "$work/evidence/delivery.json"
status=0
python3 appliance/images/kiwi/attempt.py --base almalinux10 --edition server --accelerator kvm \
  --package-dir "$work/delivery/packages" --qualification-key "$work/delivery/qualification-key.asc" \
  --channel "$CHANNEL" --channel-key "$CHANNEL_KEY" \
  --evidence "$work/evidence/kiwi" --target-dir "$work/images" || status=$?
printf '%s\n' "$status" > "$work/evidence/kiwi-status.txt"
export PACKAGE_KEY_FINGERPRINT
PACKAGE_KEY_FINGERPRINT=$(cat "$work/delivery/qualification-key.fingerprint")
bash appliance/images/anaconda/build.sh server "$work/delivery/packages" "$work/installer.iso"
sha256sum "$work/installer.iso" > "$work/evidence/installer.sha256"
# The guest installs with no outbound network (boot-check's default): an ISO that needs the internet fails here.
python3 appliance/images/anaconda/boot-check.py --iso "$work/installer.iso" \
  --sha256 "$(cut -d ' ' -f1 "$work/evidence/installer.sha256")" --work "$work/evidence/boot" \
  --disk "$work/images/olivares-appliance-server-amd64.qcow2" --channel-key "$CHANNEL_KEY"
