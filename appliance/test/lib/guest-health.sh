#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# guest-health.sh — what a booted image says of itself once first boot is ready and the product is active: the engine read
# the Cockpit sessions helper once (it reads at start and every 30 s; each read is one helper unit of the socket), no unit
# failed, and the boot holds no SELinux denial that a row of appliance/selinux/expected-denials.tsv does not name, whatever
# its domain. The rows are read by the Anaconda check's own matcher (appliance/images/anaconda/boot-check.py,
# unexpected_denials), so the disk image and the installed system are judged by one reading of them.
#
# Each predicate fails on evidence it could not read: an unread file is never "nothing failed".

guest_health_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)

# helper_was_read FILE — FILE ("accepted N open M", the helper socket's NAccepted and NConnections) says the socket
# accepted the engine at least once and no read is still open: one helper unit ran to its end before the guest is judged.
helper_was_read() {
  local accepted open
  read -r _ accepted _ open 2>/dev/null < "$1" || return 1
  [ "$accepted" -ge 1 ] 2>/dev/null && [ "$open" -eq 0 ] 2>/dev/null
}

# no_failed_unit FILE — FILE (systemctl --failed --plain --no-legend, then "exit STATUS") says systemctl answered and
# lists no unit.
no_failed_unit() {
  grep -qx 'exit 0' "$1" 2>/dev/null || return 1
  ! grep -Eq '^[[:space:]]*[^[:space:]]+\.(service|socket|target|mount|automount|swap|path|timer|device|scope|slice)([[:space:]]|$)' "$1"
}

# no_unexpected_denial FILE... — every FILE was read and no denial record in them (avc: denied, SELINUX_ERR) is one that
# expected-denials.tsv names by its source type, target type, class, permission and name or path. Prints each other one.
no_unexpected_denial() {
  python3 -I - "$guest_health_root/appliance/images/anaconda/boot-check.py" "$@" <<'PY'
import importlib.util
import sys

spec = importlib.util.spec_from_file_location("boot_check", sys.argv[1])
boot_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot_check)
text = "\n".join(open(name, errors="replace").read() for name in sys.argv[2:])
found = boot_check.unexpected_denials(text)
for line in found:
    print("unexpected denial: " + line)
sys.exit(1 if found or len(sys.argv) < 3 else 0)
PY
}
