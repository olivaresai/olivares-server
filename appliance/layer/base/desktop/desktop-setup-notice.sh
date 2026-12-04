#!/bin/sh
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# Runs at GNOME desktop login (/etc/xdg/autostart/olivares-first-setup.desktop) and displays a persistent desktop
# notification with the server's setup address while first setup is still pending. Exits silently once setup completes.
set -eu

addr_file=${OLIVARES_DESKTOP_ADDRESS_FILE:-/run/olivares-desktop/setup-address}
[ -s "$addr_file" ] || exit 0
command -v gdbus >/dev/null 2>&1 || exit 0

body=$(cat "$addr_file")
[ -n "$body" ] || exit 0

attempts=${OLIVARES_DESKTOP_NOTIFY_ATTEMPTS:-15}
i=0
while [ "$i" -lt "$attempts" ]; do
  if gdbus call --session \
      --dest org.freedesktop.Notifications \
      --object-path /org/freedesktop/Notifications \
      --method org.freedesktop.Notifications.Notify \
      "Olivares AI Server" \
      0 \
      "dialog-information" \
      "Olivares AI Server first setup" \
      "$body" \
      "[]" \
      "{'urgency': <byte 2>}" \
      0 >/dev/null 2>&1; then
    exit 0
  fi
  i=$((i + 1))
  [ "$i" -lt "$attempts" ] && sleep 1
done
exit 0
