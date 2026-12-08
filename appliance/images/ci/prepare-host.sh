#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
# The recipe uses Go and Docker. Android, .NET and Haskell SDKs are unused.
df -B1 "$PWD"
sudo du -sh /usr/local/lib/android /usr/share/dotnet /opt/ghc 2>/dev/null || true
sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc
printf '%s\n' 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
sudo udevadm settle --timeout=15
if [[ -e /dev/kvm && ! ( -r /dev/kvm && -w /dev/kvm ) ]]; then
  sudo chmod 0666 /dev/kvm
fi
if [[ ! ( -r /dev/kvm && -w /dev/kvm ) ]]; then
  echo "prepare-host: /dev/kvm is absent or not read/write after udev reload" >&2
  ls -la /dev/kvm >&2 || true
  printf 'prepare-host: vmx/svm flags count: %s\n' "$(grep -cE 'vmx|svm' /proc/cpuinfo || true)" >&2
  exit 1
fi
df -B1 "$PWD"
available=$(df -B1 --output=avail "$PWD" | tail -1)
(( available >= 15000000000 ))
