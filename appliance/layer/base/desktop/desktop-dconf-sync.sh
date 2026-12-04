#!/bin/sh
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# Installs the rendered gdm login-screen setup banner from /run/olivares-desktop into /etc/dconf/db/gdm.d and
# recompiles the gdm dconf database when the file changed or the database is absent.
set -eu

src=${OLIVARES_DESKTOP_BANNER_SRC:-/run/olivares-desktop/01-olivares-setup-banner}
dir=${OLIVARES_DESKTOP_DCONF_DIR:-/etc/dconf/db/gdm.d}
dst=$dir/01-olivares-setup-banner
db=${OLIVARES_DESKTOP_DCONF_DB:-/etc/dconf/db/gdm}

[ -f "$src" ] || exit 0
[ -d "$dir" ] || mkdir -p "$dir"

if [ ! -f "$dst" ] || [ ! -s "$db" ] || ! cmp -s "$src" "$dst"; then
  install -m 0644 "$src" "$dst"
  if command -v dconf >/dev/null 2>&1; then
    dconf update
  fi
fi
