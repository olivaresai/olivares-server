#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# media.sh KICKSTART OLIVARES_RPMS MEDIA_DIR — fills MEDIA_DIR with the repositories an Anaconda installer installs
# from, so no mirror is contacted during the install. It runs in build.sh's AlmaLinux 10 container, which has network.
#
#   BaseOS/ AppStream/  the closure of the kickstart's %packages (plus what Anaconda adds to them), downloaded from the
#                       BaseOS and AppStream trees almalinux-repositories.json pins (snapshot.py checks each
#                       tree's metadata and the AlmaLinux key, dnf checks every package against that key), each indexed
#                       with its own tree's comps, as on the AlmaLinux DVD: the trees split groups such as core between
#                       them, and dnf merges same-named groups across repositories
#   olivares/           the product RPMs
#
# The selection is then test-installed from MEDIA_DIR alone, in a network namespace with no interface. The script exits
# non-zero unless it resolves there.
set -euo pipefail
[ "$#" -eq 3 ] || { printf 'usage: %s KICKSTART OLIVARES_RPMS MEDIA_DIR\n' "$0" >&2; exit 2; }
ks=$1 rpms=$2 media=$3
key=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10
die() { printf 'media.sh: %s\n' "$*" >&2; exit 1; }

entries='/^%packages/ {on = 1; next} /^%end/ {on = 0} on && !/^[[:space:]]*(#|$)/'
# Kickstart names an environment @^name; dnf takes @name and refuses ^name as a group that does not exist.
specs=$(awk "$entries"' && !/^-/ {sub(/^@\^/, "@"); print}' "$ks")
[ -n "$specs" ] || die "$ks has no %packages entry"
# The kickstart's -package lines are what dnf calls an exclude.
exclude=()
excluded=$(awk "$entries"' && /^-/ {sub(/^-/, ""); printf "%s%s", sep, $1; sep = ","}' "$ks")
[ -z "$excluded" ] || exclude=(--exclude="$excluded")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/media.d" "$media" "$media/BaseOS" "$media/AppStream" "$media/olivares"
# build.sh retains these metadata bytes before installing any build tools.
pinned=/work/pinned

cp -a "$rpms/." "$media/olivares/"
createrepo_c "$media/olivares"
# The delivery's repomd.xml.asc signs the delivery's metadata, not this re-index (createrepo_c leaves it in place): kept,
# it would make a repository that does not verify. The installer reads this one with gpgcheck=0 on its packages' own
# signatures; nothing here holds a key to sign the re-index.
rm -f "$media/olivares/repodata/repomd.xml.asc"
printf '[olivares]\nname=olivares\nbaseurl=file://%s/olivares\ngpgcheck=0\n' "$media" >"$pinned/olivares.repo"

# $specs are lists of words by design.
# shellcheck disable=SC2086
dnf -y --installroot="$work/root" --releasever=10 --setopt=reposdir="$pinned" "${exclude[@]}" \
  install --downloadonly --downloaddir="$work/pkgs" $specs
for repo in almalinux-baseos almalinux-appstream olivares; do
  dnf -y --installroot="$work/root" --releasever=10 --setopt=reposdir="$pinned" \
    repoquery --repo "$repo" --available --qf '%{name}-%{version}-%{release}.%{arch}.rpm' >"$work/$repo.list"
done
for rpm in "$work"/pkgs/*.rpm; do
  file=${rpm##*/}
  if grep -qxF "$file" "$work/almalinux-baseos.list"; then
    mv "$rpm" "$media/BaseOS/"
  elif grep -qxF "$file" "$work/almalinux-appstream.list"; then
    mv "$rpm" "$media/AppStream/"
  elif grep -qxF "$file" "$work/olivares.list"; then
    rm "$rpm"
  else
    die "$file came from none of the pinned repositories"
  fi
done

for tree in BaseOS AppStream; do
  comps=$(python3 - "$pinned/almalinux-${tree,,}" <<'COMPS'
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
root = Path(sys.argv[1])
ns = "{http://linux.duke.edu/metadata/repo}"
entries = ET.parse(root / "repodata/repomd.xml").getroot().findall(ns + "data")
for kind in ("group", "group_gz"):
    matches = [e for e in entries if e.get("type") == kind]
    if len(matches) == 1:
        print(root / matches[0].find(ns + "location").get("href"))
        break
else:
    raise SystemExit("snapshot has no single comps file")
COMPS
)
  createrepo_c --groupfile "$comps" "$media/$tree"
  printf '[%s]\nname=%s\nbaseurl=file://%s/%s\ngpgcheck=1\ngpgkey=%s\n' "$tree" "$tree" "$media" "$tree" "$key" \
    >"$work/media.d/$tree.repo"
done
cp "$pinned/olivares.repo" "$work/media.d/"

# shellcheck disable=SC2086
unshare --net dnf -y --installroot="$work/test" --releasever=10 --setopt=reposdir="$work/media.d" "${exclude[@]}" \
  --setopt=tsflags=test install $specs

# Retain the exact media inventory for the installer SBOM and installed-system comparison.
find "$media" -name '*.rpm' -print0 | sort -z | xargs -0 rpm -qp --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n' | sort -u >"$media/package-nevras.txt"
find "$media" -name '*.rpm' -print0 | sort -z | xargs -0 rpm -qp --qf '%{SOURCERPM}\n' | sort -u >"$media/source-nevras.txt"
