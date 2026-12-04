#!/bin/sh
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# confine.sh COMMAND [ARG...] — the first command of a KIWI or Anaconda builder container (#6739).
# The builders run with the few capabilities KIWI documents for container mode (confined-builder.sh), not --privileged,
# so the runtime leaves /proc/sys read-only. KIWI, however, bind-mounts /proc into the image root without its
# submounts (`mount --bind /proc ROOT/proc`), and a package scriptlet there that runs `sysctl --system` would reach the
# host's non-namespaced kernel.* keys through that copy. Making the /proc mount itself read-only first means every bind
# of it is read-only too. The result is read back from the mount table through exactly that kind of bind, and the
# command does not run unless it is read-only. OLIVARES_CONFINE_PROC and OLIVARES_CONFINE_MOUNTINFO replace /proc and
# /proc/self/mountinfo for the tests.
# Exit: COMMAND's, or 1 when /proc could not be made read-only (the message says which step).
set -eu
proc=${OLIVARES_CONFINE_PROC:-/proc}
info=${OLIVARES_CONFINE_MOUNTINFO:-/proc/self/mountinfo}
[ "$#" -gt 0 ] || { echo "usage: confine.sh COMMAND [ARG...]" >&2; exit 2; }
mount -o remount,bind,ro "$proc" || { echo "confine.sh: cannot make $proc read-only: refusing to run $1" >&2; exit 1; }
probe=$(mktemp -d)
# On a failed step the probe is unmounted, then removed with rmdir, which never descends into a /proc still bound there.
trap 'umount "$probe" 2>/dev/null; rmdir -- "$probe" 2>/dev/null' EXIT
read_only=false
if mount -n --bind "$proc" "$probe"; then
  awk -v p="$probe" '$5 == p { n = split($6, o, ","); for (i = 1; i <= n; i++) if (o[i] == "ro") ok = 1 } END { exit !ok }' "$info" &&
    read_only=true
  umount "$probe"
fi
rmdir -- "$probe"
trap - EXIT
[ "$read_only" = true ] || { echo "confine.sh: a bind mount of $proc is writable: refusing to run $1" >&2; exit 1; }
exec "$@"
