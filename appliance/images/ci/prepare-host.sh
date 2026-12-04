#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
# The recipe uses Go and Docker. Android, .NET and Haskell SDKs are unused.
df -B1 "$PWD"
sudo du -sh /usr/local/lib/android /usr/share/dotnet /opt/ghc 2>/dev/null || true
sudo rm -rf /usr/local/lib/android /usr/share/dotnet /opt/ghc
printf '%s\n' 'KERNEL=="kvm", GROUP="kvm", MODE="0666"' | sudo tee /etc/udev/rules.d/99-kvm.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm
[[ -r /dev/kvm && -w /dev/kvm ]]
df -B1 "$PWD"
available=$(df -B1 --output=avail "$PWD" | tail -1)
(( available >= 15000000000 ))
