#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# sysctl-guard.sh snapshot FILE | compare FILE — the image build must not change the host it runs on (#6739).
# The privileged image builders share the host's kernel.* settings. A package scriptlet that runs `sysctl --system`
# in a chroot can change settings such as kernel.apparmor_restrict_unprivileged_userns on the build host.
# snapshot writes every readable kernel.* key and its value; compare reads them again and fails, naming each key with
# its value before and after, when one changed. Keys the kernel moves by itself are left out (VOLATILE). Keys that
# appear or go (a module loaded by the build) are not compared. OLIVARES_SYSCTL_ROOT replaces /proc/sys for the tests.
# Exit: 0 unchanged; 1 a key changed; 2 usage.
set -euo pipefail
root=${OLIVARES_SYSCTL_ROOT:-/proc/sys}
VOLATILE='^kernel\.(random\..*|ns_last_pid|pty\.nr|perf_event_max_sample_rate|tainted)$'

snapshot() {
  (cd "$root" || exit 0; find kernel -type f -readable 2>/dev/null || true) | LC_ALL=C sort | while IFS= read -r path; do
    key=${path//\//.}
    [[ $key =~ $VOLATILE ]] && continue
    value=$(tr '\n\t' '  ' < "$root/$path" 2>/dev/null) || continue
    printf '%s\t%s\n' "$key" "${value% }"
  done
}

case ${1:-}:${2:-} in
  snapshot:?*) snapshot > "$2" ;;
  compare:?*)
    now=$(mktemp)
    trap 'rm -f "$now"' EXIT
    snapshot > "$now"
    changed=$(LC_ALL=C join -t "$(printf '\t')" "$2" "$now" | awk -F '\t' '$2 != $3')
    [ -z "$changed" ] && exit 0
    while IFS="$(printf '\t')" read -r key before after; do
      echo "sysctl-guard: the build changed the host's $key from '$before' to '$after'" >&2
    done <<< "$changed"
    exit 1 ;;
  *) echo "usage: sysctl-guard.sh snapshot FILE | compare FILE" >&2; exit 2 ;;
esac
