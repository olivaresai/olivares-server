#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# The native PAM worker's real-PAM cases, run as root in the pinned almalinux:10 container by the appliance-selinux
# workflow's native-pam job, with Go on PATH. The worker (appliance/cmd/olivares-native-pam, core/nativepam) is the
# product's only PAM conversation on the Server: a person signs in through the distribution's own stacks (getty and
# login on tty1, cockpit-ws's cockpit service on 9090), and the engine's OS-account binding asks this worker, which
# checks the sshd stack. The cases install the distribution's sshd policy, create accounts and rewrite
# /etc/pam.d/sshd, so this script runs only in a container.
set -euo pipefail
cd "$(dirname "$0")/../.."

if [ "$(id -u)" != 0 ] || { [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ]; }; then
  echo "native-pam-stack: run as root in a disposable EL10 container" >&2
  exit 2
fi

# gcc and pam-devel build the cgo adapter; openssh-server brings the distribution's /etc/pam.d/sshd, the stack the
# worker asks on the Server; shadow-utils makes the fixture accounts.
dnf -y -q install gcc pam-devel openssh-server shadow-utils >/dev/null

# The worker builds with the olivares_pam tag as the base package builds it (appliance/Taskfile.yml).
if grep -Eq '^[[:space:]]*(use[[:space:]]+)?\./appliance/?[[:space:]]*(//.*)?$' go.work 2>/dev/null; then
  gowork=
else
  gowork=$PWD/appliance/go.work
fi
out=   # cleared before the trap: an exit before the assignment removes nothing of the caller's
trap 'rm -rf -- "${out:-}"' EXIT
out=$(mktemp -d)
GOWORK="$gowork" CGO_ENABLED=1 go build -tags olivares_pam -trimpath -buildvcs=false -o "$out/olivares-native-pam" ./appliance/cmd/olivares-native-pam
GOWORK="$gowork" CGO_ENABLED=1 go vet -tags olivares_pam,pamstack ./core/nativepam ./appliance/cmd/olivares-native-pam

NATIVEPAM_STACK_CONTAINER=1 CGO_ENABLED=1 go test -count=1 -v -tags olivares_pam,pamstack -run '^TestNativePAMStack_' ./core/nativepam
