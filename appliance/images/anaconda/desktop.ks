# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
# Olivares AI Server GNOME: native graphical Anaconda Installation Summary.
# The first administrator is the one the User Creation spoke makes with "Add administrative privileges to this user account (wheel group membership)" checked (pre-selected, a wheel member);
# the summary asks for an administrator or a root password before it begins. answers.json therefore says installed.
lang en_US.UTF-8
keyboard us
timezone UTC --utc
network --bootproto=dhcp --device=link --activate --hostname=olivares-server
firewall --enabled --service=ssh
bootloader --location=mbr --append="loglevel=3 console=ttyS0,115200n8"
clearpart --none
autopart
url --url=file:///run/install/repo/BaseOS
repo --name=AppStream --baseurl=file:///run/install/repo/AppStream
repo --name=olivares --baseurl=file:///run/install/repo/olivares

%packages
@core
# Declare the kernel, boot and storage tools so the media and installed base sets agree.
kernel
grub2-pc
grub2-efi-x64
shim-x64
efibootmgr
grub2-tools
# Anaconda adds grub2-tools-extra to the install for its GRUB2 bootloader; the media holds only this list's closure, so an
# install that misses it stops at «missing packages: grub2-tools-extra».
grub2-tools-extra
# Anaconda's storage library (blivet) adds the tools of the disk it installs on: nvme-cli on any NVMe disk (VMware
# Workstation's default disk, NVMe servers, cloud NVMe), device-mapper-multipath on a multipath disk and
# iscsi-initiator-utils on an iSCSI one. The media holds only this list's closure, so an offline install on an NVMe disk
# stopped at «missing packages: nvme-cli». All three are in the pinned AlmaLinux 10.3 BaseOS; without a multipath or
# iSCSI configuration their services stay inert.
nvme-cli
device-mapper-multipath
iscsi-initiator-utils
grubby
lvm2
xfsprogs
e2fsprogs
dosfstools
chrony
kdump-utils
mdadm
cryptsetup
# Administrator shell and diagnostics, matching the KIWI appliance images (every name is locked in input-lock.json;
# vim-minimal provides /usr/bin/vi and vim-enhanced provides vim).
git-core
vim-enhanced
vim-minimal
net-tools
which
tree
procps-ng
lsof
tcpdump
rsync
bash-completion
man-db
man-pages
@^graphical-server-environment
gnome-initial-setup
olivares
olivares-appliance-base
olivares-logos
olivares-selinux
olivares-appliance-selinux
# Host administration and the host firewall are AlmaLinux's own: Cockpit on 9090 (cockpit-system carries the
# networking, SELinux, accounts and services pages), its storage and software-updates pages, and firewalld.
firewalld
cockpit-ws
cockpit-system
cockpit-storaged
cockpit-packagekit
# The KIWI images' update interface and container runtime: automatic security updates, and Docker for the optional apps
# (Docker's four RPMs are in the ISO's repository, the files the lock pins: build.sh).
dnf-automatic
docker-ce
docker-ce-cli
containerd.io
docker-compose-plugin
# The base package recommends cloud-init for cloud images; here the appliance owns the host and first boot refuses it.
-cloud-init
-almalinux-logos
-almalinux-backgrounds
%end

%post --nochroot --erroronfail
# The installed system trusts its channel's package-repository key (release or rc-test), never the key the delivery on this
# medium was signed with: build.sh checked the channel's key against its pinned fingerprint and put it at the ISO's root. No
# package can hold it, since it verifies the packages. The KIWI image's overlay puts it at the same path; the entitled
# channel and the repository file name it.
install -D -m 0644 /run/install/repo/RPM-GPG-KEY-olivares-package-repository /mnt/sysroot/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository
# The channel's repository file and licensing origin go with its key: the medium's record names all three, and the check
# installs a candidate channel's repository file and licensing endpoint, then fails the install unless the system's key,
# /etc/yum.repos.d/olivares.repo and /etc/olivares-appliance/licensing-endpoint agree with it. A release medium installs
# nothing more: its repository is the public one olivares-appliance-base ships, and it names no licensing endpoint.
bash /run/install/repo/olivares-channel-route.sh install /mnt/sysroot/etc /run/install/repo/
%end

%post --erroronfail
set -euo pipefail
# The time zone is the one Time & Date shows (UTC, the timezone line above, when the person leaves it): answers.json
# records it and first boot verifies the host is in it. A host with no zone link, or one outside the time zone
# database, is set to UTC.
zone=$(readlink /etc/localtime 2>/dev/null || true)
case $zone in
  */zoneinfo/*) zone=${zone##*/zoneinfo/} ;;
  *) zone= ;;
esac
case $zone in
  ''|.*|*/.*|*[!A-Za-z0-9_+/-]*) zone=UTC; ln -sf ../usr/share/zoneinfo/UTC /etc/localtime ;;
esac
[ -f "/usr/share/zoneinfo/$zone" ] || { zone=UTC; ln -sf ../usr/share/zoneinfo/UTC /etc/localtime; }
# Machine-check logging needs physical CPU support that guests do not expose.
mkdir -p /etc/systemd/system/mcelog.service.d
cat > /etc/systemd/system/mcelog.service.d/10-virtualization.conf <<'UNIT'
[Unit]
ConditionVirtualization=no
UNIT
# What the KIWI image's config.sh enables: automatic security updates and the container runtime, by the preset the base package ships.
rpmkeys --import /etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository
# Check the installed packages before enabling Avahi. A service file here
# would advertise more than the host's name on the LAN.
services=/etc/avahi/services
if [ ! -d "$services" ] || [ -L "$services" ]; then
  printf 'missing or linked Avahi service directory: %s\n' "$services" >&2
  exit 1
fi
for record in "$services"/* "$services"/.[!.]* "$services"/..?*; do
  if [ -e "$record" ] || [ -L "$record" ]; then
    printf 'avahi would announce a service: %s\n' "$record" >&2
    exit 1
  fi
done
systemctl preset dnf-automatic-install.timer docker.service avahi-daemon.service olivares-entitled-repo.path olivares-entitled-repo.timer
# journald's audit socket, the source of the ledger's Cockpit sessions, as config.sh links it (AlmaLinux leaves it off).
systemctl add-wants sockets.target systemd-journald-audit.socket
systemctl set-default graphical.target
systemctl enable gdm.service sshd.service
# Host administration and the host firewall, as config.sh enables them: Cockpit's socket, firewalld, and the base package's
# olivares zone as firewalld's default (Cockpit is admitted in the olivares-management zone alone).
systemctl enable cockpit.socket firewalld.service
firewall-offline-cmd --set-default-zone=olivares
hostname=$(cat /etc/hostname)
# Network & Host Name left as it is writes an empty /etc/hostname; first boot needs a real name.
[ -n "$hostname" ] || { hostname=olivares-server; printf '%s\n' "$hostname" >/etc/hostname; }
# The product's address is a name that can hold a passkey: the host name when it is a dotted name (DNS or IT gave it),
# else its mDNS name, <host>.local, which avahi announces and the console banner gives. The certificate still names
# this machine's other names and addresses, so the bare host name and the LAN address the banner prints stay reachable.
case $hostname in *.*) console="https://$hostname:8443" ;; *) console="https://$hostname.local:8443" ;; esac
# Cockpit stays closed on the default olivares firewall zone (olivares-management opens 9090), so suppress
# cockpit-ws's misleading 9090 login issue and SSH MOTD and print the Olivares AI console address instead.
mkdir -p /etc/issue.d /etc/motd.d
ln -sfn /dev/null /etc/issue.d/cockpit.issue
ln -sfn /dev/null /etc/motd.d/cockpit
printf 'Olivares AI Console: %s (port 443 forwards to 8443)\n' "$console" >/etc/motd.d/olivares.motd
chmod 0644 /etc/motd.d/olivares.motd
setup_url="${console}/setup"
# Show the setup address on gdm's login screen until first setup completes (olivares-desktop-setup.service updates and
# clears it at runtime). Ensure the gdm dconf profile includes system-db:gdm, write our drop-in and compile the db.
mkdir -p /etc/dconf/profile /etc/dconf/db/gdm.d
if [ ! -f /etc/dconf/profile/gdm ]; then
  cat >/etc/dconf/profile/gdm <<'DCONF_PROFILE'
user-db:user
system-db:gdm
file-db:/usr/share/gdm/greeter-dconf-defaults
DCONF_PROFILE
  chmod 0644 /etc/dconf/profile/gdm
fi
cat >/etc/dconf/db/gdm.d/00-olivares-branding <<'DCONF_BRANDING'
[org/gnome/login-screen]
logo='/usr/share/pixmaps/fedora-gdm-logo.png'
DCONF_BRANDING
chmod 0644 /etc/dconf/db/gdm.d/00-olivares-branding
cat >/etc/dconf/db/gdm.d/01-olivares-setup-banner <<DCONF_BANNER
[org/gnome/login-screen]
banner-message-enable=true
banner-message-text='Olivares AI Server first setup: ${setup_url}\nSign in and run: sudo cat /var/lib/olivares-appliance/setup-token'
DCONF_BANNER
chmod 0644 /etc/dconf/db/gdm.d/01-olivares-setup-banner
dconf update
# Olivares AI Server in os-release (ID and ID_LIKE kept), /etc/system-release, /etc/default/grub and /boot/loader/entries,
# by olivares-logos' own script, which its dnf action re-runs after every transaction: almalinux-release updates replace
# /usr/lib/os-release and /etc/system-release. Rebuild all initramfs archives so early boot carries the branded files.
/usr/libexec/olivares-logos/os-release-variant --variant-id olivares-server-gnome --os-release /usr/lib/os-release --system-release /etc/system-release --grub-default /etc/default/grub --bls-dir /boot/loader/entries
dracut -f --regenerate-all
# The network the person set in Network & Host Name, as Anaconda wrote it for NetworkManager: DHCP when no interface
# has a manual address family, else each such interface's addresses and gateway (and the DNS servers and search
# suffixes they all share). first boot verifies NetworkManager keeps exactly these profiles.
network=$(python3 -I - /etc/NetworkManager/system-connections <<'NETWORK'
import configparser, json, pathlib, re, sys

def interface(profile, path):
    name = profile.get("connection", "interface-name", fallback="")
    mac = profile.get("ethernet", "mac-address", fallback="").lower()
    if not name and mac:
        for device in sorted(pathlib.Path("/sys/class/net").glob("*")):
            if (device / "address").is_file() and (device / "address").read_text().strip().lower() == mac:
                name = device.name
    if not name:
        sys.exit("%s binds no interface by name or MAC address; its static addresses cannot be recorded" % path.name)
    return name

interfaces, servers, search = [], [], []
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.nmconnection")):
    profile = configparser.ConfigParser(interpolation=None, strict=False)
    profile.optionxform = str
    profile.read(path, encoding="utf-8")
    entry, dns, suffixes = {}, [], []
    for family in ("ipv4", "ipv6"):
        if profile.get(family, "method", fallback="") != "manual":
            continue
        rows = sorted((int(m.group(2)), value) for key, value in profile.items(family)
                      if (m := re.fullmatch(r"address(es)?(\d+)", key)))
        gateway = profile.get(family, "gateway", fallback="").strip()
        addresses = []
        for _, value in rows:
            address, _, rest = value.partition(",")
            addresses.append(address.strip())
            gateway = gateway or rest.strip()
        entry[family] = {"addresses": addresses}
        if gateway not in ("", "0.0.0.0", "::"):
            entry[family]["gateway"] = gateway
        dns += [s.strip() for s in profile.get(family, "dns", fallback="").split(";") if s.strip()]
        suffixes += [s.strip() for s in profile.get(family, "dns-search", fallback="").split(";") if s.strip()]
    if entry:
        name = interface(profile, path)
        if name == "lo":
            continue
        interfaces.append(dict(name=name, **entry))
        servers.append(dns)
        search.append(suffixes)
if not interfaces:
    print(json.dumps({"mode": "dhcp"}))
    sys.exit()
network = {"mode": "static", "interfaces": sorted(interfaces, key=lambda i: i["name"])}
shared = {}
if servers[0] and all(s == servers[0] for s in servers):
    shared["servers"] = servers[0]
if search[0] and all(s == search[0] for s in search):
    shared["search"] = search[0]
if shared:
    network["dns"] = shared
print(json.dumps(network))
NETWORK
)
install -d -m 0700 /etc/olivares-appliance
printf 'almalinux10-desktop-amd64\n' >/etc/olivares-appliance/image
chmod 0644 /etc/olivares-appliance/image
cat >/etc/olivares-appliance/answers.json <<EOF
{
  "schema_version": "appliance-answers/v1",
  "source": "file",
  "host": {
    "owner": "local",
    "administrator": "installed",
    "hostname": "$hostname",
    "network": $network,
    "time": {"timezone": "$zone", "servers": ["pool.ntp.org"]},
    "ssh_authorized_keys": []
  },
  "product": {
    "storage_profile": "single-node-prod",
    "public_console_url": "$console",
    "update_channel": "stable",
    "node_role": "control"
  }
}
EOF
chmod 0600 /etc/olivares-appliance/answers.json
%end
