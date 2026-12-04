#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# fetch-pinned.sh DEST NAME...: download each named package of the AlmaLinux recipe lock
# (appliance/images/toolchain/almalinux10/input-lock.json) into DEST and verify its sha256 there, so the policy is
# built and checked with exactly the policy builds the image installs. The name @policy-builder stands for every
# package of the lock's policy_builder_packages: the build tools' whole transaction on the pinned almalinux:10 image.
# Run in the pinned almalinux:10 container.
set -euo pipefail
dest=${1:?usage: fetch-pinned.sh DEST NAME...}; shift
lock=$(cd "$(dirname "$0")/../images/toolchain/almalinux10" && pwd)/input-lock.json
python3 - "$lock" "$@" <<'PY' | while read -r sha url; do
import json, sys
lock = json.load(open(sys.argv[1]))
builder = lock["distribution"]["policy_builder_packages"]
packages = {**lock["distribution"]["system_packages"], **lock["image_packages"], **builder}
for name in sys.argv[2:]:
    for one in (sorted(builder) if name == "@policy-builder" else [name]):
        print(packages[one]["sha256"], packages[one]["url"])
PY
  curl -fsSL --retry 3 -o "$dest/${url##*/}" "$url"
  echo "$sha  $dest/${url##*/}" | sha256sum -c - >/dev/null
done
