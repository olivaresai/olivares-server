#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# channel_route.sh check ETC RECORD    the installed system below ETC is its channel's, as RECORD names it
# channel_route.sh install ETC MEDIUM  install the channel files of an installer MEDIUM below ETC, then check them
#
# A channel is one thing: the package-repository key the system trusts, its product repository and the licensing service
# origin a first `olivares license connect` reaches. build.sh checked the three together (channel_key.py) and wrote
# RECORD, one line:
#
#   CHANNEL FINGERPRINT KEY_SHA256 BASEURL ENDPOINT
#
# ENDPOINT is the origin the image names in /etc/olivares-appliance/licensing-endpoint, or - when the channel's origin is
# the product's default and the image names none. The check holds the installed system to that line: the trusted key is
# the recorded bytes; /etc/yum.repos.d/olivares.repo names BASEURL with both signature checks, the trusted key and
# skip_if_unavailable=1, enabled when ENDPOINT is - (the public repository, a Community Server's update route) and
# disabled otherwise (a candidate channel serves its packages to an entitled deployment only), and BASEURL is then
# ENDPOINT/dnf/v1/; the licensing endpoint file is absent for -, else a regular file of mode 0644, owned by the account
# that runs the check (root in a build), holding ENDPOINT and one newline. KIWI's config.sh runs the check on the image
# root (the overlay installed the files); the Anaconda kickstarts run install on the installed system from the medium,
# where build.sh put the record (olivares-channel), this script (olivares-channel-route.sh) and, for a channel that
# names an endpoint, its repository file (olivares-channel.repo).
#
#   exit 0  the system is its channel's
#   exit 1  it is not: a key, repository line or licensing endpoint that disagrees with the record, or no well-formed record
#   exit 2  usage
set -euo pipefail

fail() { printf 'channel_route.sh: %s\n' "$*" >&2; exit 1; }
if [ "$#" -ne 3 ] || ! [[ $1 =~ ^(check|install)$ ]]; then
  printf 'usage: channel_route.sh check ETC RECORD | install ETC MEDIUM\n' >&2
  exit 2
fi
mode=$1 etc=$2
[ -d "$etc" ] || fail "$etc is not a directory"
trusted_path=/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository
key=$etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository
repo=$etc/yum.repos.d/olivares.repo
endpoint_file=$etc/olivares-appliance/licensing-endpoint

read_record() {
  extra=""
  read -r channel fingerprint key_sha256 baseurl endpoint extra < "$1" 2>/dev/null || \
    fail "no channel key record at $1: the build names the system's channel"
  if ! [[ $channel =~ ^(release|rc-test)$ && $fingerprint =~ ^[0-9A-F]{40}$ && $key_sha256 =~ ^[0-9a-f]{64}$ \
          && $baseurl =~ ^https://[^[:space:]]+$ && $endpoint =~ ^(-|https://[a-z0-9.-]+(:[0-9]+)?)$ ]] || [ -n "$extra" ]; then
    fail "the channel key record $1 is not \"channel fingerprint sha256 baseurl endpoint\""
  fi
}

check() {
  local installed line enabled uid
  installed=$(sha256sum "$key" 2>/dev/null | cut -d' ' -f1) || true
  [ "$installed" = "$key_sha256" ] || \
    fail "$trusted_path is not the $channel channel key $fingerprint (sha256 ${installed:-none}, recorded $key_sha256)"
  if [ "$endpoint" = - ]; then
    enabled=1
  else
    enabled=0
    [ "$baseurl" = "$endpoint/dnf/v1/" ] || \
      fail "the $channel channel's repository $baseurl is not its licensing service's ($endpoint/dnf/v1/)"
  fi
  [ -f "$repo" ] || fail "no /etc/yum.repos.d/olivares.repo"
  for line in "enabled=$enabled" 'skip_if_unavailable=1' "baseurl=$baseurl" 'gpgcheck=1' 'repo_gpgcheck=1' \
      "gpgkey=file://$trusted_path"; do
    grep -Fqx "$line" "$repo" || fail "/etc/yum.repos.d/olivares.repo lacks the line \"$line\" of the $channel channel"
  done
  for line in baseurl enabled gpgcheck repo_gpgcheck gpgkey; do
    [ "$(grep -c "^[[:space:]]*$line[[:space:]]*=" "$repo")" = 1 ] || \
      fail "/etc/yum.repos.d/olivares.repo sets $line more than once"
  done
  if [ "$endpoint" = - ]; then
    if [ -e "$endpoint_file" ] || [ -L "$endpoint_file" ]; then
      fail "/etc/olivares-appliance/licensing-endpoint exists, but the $channel channel's licensing origin is the product's default"
    fi
    return 0
  fi
  if [ -L "$endpoint_file" ] || ! [ -f "$endpoint_file" ]; then
    fail "/etc/olivares-appliance/licensing-endpoint is not a regular file: the $channel channel names $endpoint there"
  fi
  uid=$(id -u)
  [ "$(stat -c '%a %u' "$endpoint_file")" = "644 $uid" ] || \
    fail "/etc/olivares-appliance/licensing-endpoint is not mode 644 and owned by uid $uid"
  [ "$(cat "$endpoint_file")" = "$endpoint" ] && [ "$(wc -c < "$endpoint_file")" -eq $((${#endpoint} + 1)) ] || \
    fail "/etc/olivares-appliance/licensing-endpoint does not hold exactly the $channel channel's origin $endpoint"
}

if [ "$mode" = check ]; then
  read_record "$3"
else
  medium=$3
  read_record "$medium/olivares-channel"
  if [ "$endpoint" != - ]; then
    [ -f "$medium/olivares-channel.repo" ] || fail "the medium carries no olivares-channel.repo for the $channel channel"
    install -m 0644 "$medium/olivares-channel.repo" "$repo"
    install -d -m 0755 "$etc/olivares-appliance"
    printf '%s\n' "$endpoint" > "$endpoint_file.new"
    chmod 0644 "$endpoint_file.new"
    mv -f "$endpoint_file.new" "$endpoint_file"
  fi
fi
check
printf 'channel %s: key %s, repository %s, licensing endpoint %s\n' "$channel" "$fingerprint" "$baseurl" \
  "$([ "$endpoint" = - ] && printf 'the product default' || printf '%s' "$endpoint")"
