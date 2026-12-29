#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# The AlmaLinux 10 builder's bootstrap, generated from the accepted almalinux10/input-lock.json; a moved lock refuses
# before any network effect.
set -euo pipefail
cd /toolchain
printf '%s  %s\n' '57f6a36322177d9f6d68d4a21eee59e934ae2725b9610427100699561e8ea813' input-lock.json | sha256sum -c -
# HTTPS does not grant trust: every package is checked against the AlmaLinux 10 key, whose file the base image's
# almalinux-gpg-keys installed, or against the EPEL 10 key, whose file travels beside this script; the sha256 of both is
# checked first. AlmaLinux does not sign repomd.xml, so the metadata of the three pinned trees is the copy the image job
# read once (repodata/<tree>/, put in the build context by the collector: the relock's retained copy, or its own single
# fetch). A tree updated in place behind a CDN can serve another repomd.xml minutes later, so nothing
# here reads a repomd.xml again: local_repository.py checks each copy against its pin and makes a local repository of
# its primary whose packages stay at the pinned base URL, and only then does dnf install exactly the locked NEVRAs,
# fetching each from its pinned repository and checking its sha256 and its signature. EPEL republishes its repomd.xml almost daily, so no pin names
# it: the lock names each EPEL package by URL and sha256 instead, and those files are installed first (see below). The
# base image's own repositories are removed.
printf '%s  %s\n' 'de57c3c0a2dcde88ff5b894e74335f55a0ec074815f36d472270d937c16f077b' /etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10 | sha256sum -c -
printf '%s  %s\n' 'de390fc168eae5ab2852e9e93d34a0b9ddf05cf9ce90ee28d97de26a4b1f6b93' RPM-GPG-KEY-EPEL-10 | sha256sum -c -
install -m 0644 RPM-GPG-KEY-EPEL-10 /etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-10
rm -f /etc/yum.repos.d/*.repo
cat > /etc/yum.repos.d/appliance-pinned.repo <<'REPO'
[almalinux-baseos]
name=almalinux-baseos
baseurl=file:///toolchain/local/almalinux-baseos/
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10

[almalinux-appstream]
name=almalinux-appstream
baseurl=file:///toolchain/local/almalinux-appstream/
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10

[almalinux-crb]
name=almalinux-crb
baseurl=file:///toolchain/local/almalinux-crb/
gpgcheck=1
repo_gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-AlmaLinux-10

REPO
while read -r repo pinned; do
  python3 -I local_repository.py "$repo" "$pinned" input-lock.json repodata/"$repo" local/"$repo"
done <<'PINS'
almalinux-baseos 7213b6533b3d310c16daba6032970c5078d4682ba450b26797001ea1bf80afba
almalinux-appstream 4af39e854616b1ea982b8d95d158ac62f3884cede75e82e4d560e387f76be227
almalinux-crb 93af8fd8e710da72293190f09c656647c0461ffc592c8b110c8949c4841b3784
PINS
dnf -y makecache
# The builder's EPEL packages: each is fetched from the URL the lock names and must have the lock's sha256, then dnf
# installs the files, checking their signature against the EPEL key (imported here) and taking their dependencies from
# the pinned trees. The install below then finds them installed; no EPEL repository is configured.
mkdir /epel
python3 -I - <<'FETCH'
import hashlib
import json
import urllib.request

for package in json.load(open("input-lock.json"))["distribution"]["system_packages"].values():
    if package["repo"] == "epel-10":
        with urllib.request.urlopen(package["url"], timeout=120) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != package["sha256"]:
            raise SystemExit("%s is not the locked %s" % (package["url"], package["sha256"]))
        with open("/epel/" + package["url"].rsplit("/", 1)[1], "wb") as rpm:
            rpm.write(data)
FETCH
rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-10
dnf -y install --setopt=localpkg_gpgcheck=1 --setopt=install_weak_deps=False /epel/*.rpm
rm -rf /epel
dnf -y install --setopt=install_weak_deps=False \
    almalinux-gpg-keys-10.3-15.el10.x86_64 \
    bash-5.2.26-6.el10.x86_64 \
    btrfs-progs-6.12-3.el10.x86_64 \
    bzip2-1.0.8-25.el10.x86_64 \
    ca-certificates-2026.2.92_v9.0.319-100.3.el10_2.noarch \
    cpio-2.15-3.el10.x86_64 \
    createrepo_c-1.1.2-4.el10.x86_64 \
    cryptsetup-2.8.6-2.el10.x86_64 \
    curl-8.12.1-9.el10_3.x86_64 \
    dnf-4.20.0-28.el10.alma.1.noarch \
    dosfstools-4.2-12.el10.x86_64 \
    e2fsprogs-1.47.1-5.el10.x86_64 \
    erofs-utils-1.8.10-1.el10.x86_64 \
    file-5.45-12.el10.x86_64 \
    gdisk-1.0.10-2.el10_0.x86_64 \
    gnupg2-2.4.5-5.el10.x86_64 \
    grub2-efi-x64-modules-1:2.12-56.el10_3.1.alma.1.noarch \
    grub2-pc-modules-1:2.12-56.el10_3.1.alma.1.noarch \
    grub2-tools-1:2.12-56.el10_3.1.alma.1.x86_64 \
    gzip-1.13-4.el10_2.x86_64 \
    isomd5sum-1:1.2.5-3.el10.x86_64 \
    kpartx-0.9.9-19.el10.x86_64 \
    lsof-4.98.0-7.el10.x86_64 \
    lvm2-10:2.03.41-3.el10.x86_64 \
    make-1:4.4.1-9.el10.x86_64 \
    mdadm-4.4-4.el10_3.2.x86_64 \
    mtools-4.0.43-7.el10.x86_64 \
    openssl-1:3.5.10-1.el10_3.alma.1.x86_64 \
    python3-3.12.16-3.el10_3.x86_64 \
    python3-click-8.1.7-7.el10_3.noarch \
    python3-dnf-plugins-core-4.7.0-12.el10.noarch \
    python3-fastjsonschema-2.19.1-4.el10_0.noarch \
    python3-lxml-5.2.1-4.el10.x86_64 \
    python3-markdown-it-py-3.0.0-7.el10_0.noarch \
    python3-mdurl-0.1.2-8.el10_0.noarch \
    python3-packaging-24.2-2.el10.noarch \
    python3-pip-23.3.2-11.el10_2.noarch \
    python3-poetry-core-1.9.0-1.el10_0.noarch \
    python3-pygments-2.18.0-1.el10.noarch \
    python3-pyyaml-6.0.1-19.el10.x86_64 \
    python3-requests-2.32.4-1.el10_0.noarch \
    python3-rich-14.3.0-1.el10_3.noarch \
    python3-setools-4.7.1-1.1.el10_3.x86_64 \
    python3-shellingham-1.5.4-7.el10_0.noarch \
    python3-simplejson-3.20.2-1.el10_3.x86_64 \
    python3-typer-0.20.0-1.el10_2.noarch \
    python3-typer-cli-0.20.0-1.el10_2.noarch \
    python3-typer-slim-0.20.0-1.el10_2.noarch \
    python3-typing-extensions-4.9.0-6.el10.noarch \
    qemu-img-18:10.1.0-28.el10_3.1.alma.2.x86_64 \
    rpm-4.19.1.1-31.el10_3.alma.2.x86_64 \
    rpm-build-4.19.1.1-31.el10_3.alma.2.x86_64 \
    rpm-sign-4.19.1.1-31.el10_3.alma.2.x86_64 \
    rsync-3.5.0-4.el10_3.x86_64 \
    screen-5.0.1-6.el10_2.x86_64 \
    sed-4.9-5.el10.x86_64 \
    selinux-policy-42.1.27-2.el10_3.2.noarch \
    selinux-policy-devel-42.1.27-2.el10_3.2.noarch \
    setools-console-4.7.1-1.1.el10_3.x86_64 \
    squashfs-tools-4.6.1-6.el10.x86_64 \
    syslinux-6.04-0.35.el10.alma.2.x86_64 \
    syslinux-nonlinux-6.04-0.35.el10.alma.2.noarch \
    tar-2:1.35-13.el10_2.x86_64 \
    util-linux-2.40.2-24.el10_3.24.x86_64 \
    xfsprogs-6.16.0-2.el10_3.x86_64 \
    xorriso-1.5.6-6.el10.x86_64
# Retain only the installed inventory, not the package cache; no repository stays configured.
dnf clean all
rm -f /etc/yum.repos.d/appliance-pinned.repo
rm -rf repodata local
