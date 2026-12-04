#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
[[ ${1:-} =~ ^(0\.[1-9][0-9]*|([1-9]|1[0-9]|2[0-4])\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*))$ ]] || {
  echo 'Community release must be X.Y.Z (or historical 0.x) without leading zeros' >&2
  exit 2
}
