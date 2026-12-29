<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Installing Olivares AI Server

This guide takes you from an image file to a running server and its first hour. It is written from the code of the image
recipe, and each statement names where the code says it (the references are files under `appliance/` unless a path says
otherwise). It does not report a run on a booted image: whether a given image boots as described is what the release
candidate's boot check decides. Design background is in [README.md](README.md); the words are in [CONTEXT.md](CONTEXT.md).

## What you install

Olivares AI Server is AlmaLinux 10 with the Olivares AI engine and console. The image is Olivares AI Community. A license
on the running server selects Olivares AI Engineer or Olivares AI Business (see "Update and edition" below).

There are two image profiles, `server` (no desktop) and `desktop` (the server profile plus GNOME), each delivered in these
formats (`images/formats/formats.json`):

| Format | Use it when | First administrator comes from |
| --- | --- | --- |
| ISO (Anaconda installer) | You install on hardware or a virtual machine and want to choose the disk, the host name and the administrator in the installer (`images/anaconda/`). | Anaconda's User Creation spoke |
| qcow2 disk | You run it as a virtual machine on KVM, libvirt or Proxmox (`images/formats/qcow2.sh`). | A cloud-init seed, or the product console's first run if you give it no seed |
| OVA | You import it into a hypervisor that reads OVF (`images/formats/ova.sh`). | A cloud-init seed, the OVA's `olivares-appliance-answers` property, or the product console's first run |

The KIWI build also writes an installer medium (`images/formats/iso.sh`; on the server profile
`olivares-appliance-server-kiwi-amd64.iso`, a name no published ISO carries) that copies the same disk image onto a disk
you choose, after you confirm the erasure. The Anaconda ISO is the one that asks for an administrator.

The Anaconda ISO is AlmaLinux's boot ISO with the BaseOS, AppStream and Olivares AI package repositories added to the
medium (`images/anaconda/build.sh`, the `mkksiso` call), and the kickstart reads all three from the medium
(`images/anaconda/server.ks`: `url`, and the `AppStream` and `olivares` repositories, all under `file:///run/install/repo`).
The installed machine still needs a network link when it first boots (see "If something refuses").

## Before you start

- **CPU.** The AlmaLinux 10 base has an x86-64-v3 baseline (`images/kiwi/config.xml`). In a virtual machine, give the
  guest your host's CPU model; the boot test does (`test/lib/cpu-model.sh`).
- **Disk.** The qcow2 and OVA images ship as 12 GiB virtual disks (12,884,901,888 bytes; `images/kiwi/config.xml`,
  `size`). Written to a larger disk, the image grows its root partition and filesystem at the first boot through
  cloud-init's `growpart` and `resize_rootfs` (`/etc/cloud/cloud.cfg.d/90-olivares-appliance.cfg`, written by
  `images/kiwi/config.sh`); testing used a 40 GiB disk. An ISO install lays out the whole disk when it installs.
- **Memory and CPUs.** The OVA asks for 2 CPUs and 4096 MiB (`images/formats/ova.sh`, `OVA_CPUS` and `OVA_MEMORY_MIB`).
- **Firmware.** The disk is built for UEFI with a BIOS boot path on the same disk (`images/kiwi/config.xml`,
  `firmware="uefi"`; the boot battery's `bios`, `uefi` and `uefi-secureboot` cases, `test/boot-battery.sh`). The OVA's
  descriptor asks for UEFI with Secure Boot (`images/formats/ova/envelope-template.xml`).
- **Network.** DHCP by default. The server profile's login screen shows the address the machine gets. For a fixed address
  set it in the installer's Network & Host Name (see "Install from the ISO"), or give a disk image a seed with network
  configuration (see "The answers document").
- **Time.** The installer's Time & Date offers UTC, and you may choose another time zone there; the answers document
  records the zone you chose (UTC when you leave it) and first boot verifies the host is in it (`answers/validate.go`:
  `host.time.timezone` is `UTC` or a time zone database name such as `Europe/Madrid`). The disk images' default answers
  say UTC.

## The ports

| Port | What | Reachable from |
| --- | --- | --- |
| 22 | SSH | Every network (`layer/base/firewalld/zone-olivares.xml`) |
| 8443 | The product console and API, with the login and setup pages | Every network |
| 443 | The same product console, forwarded to 8443 | Every network |
| 8444 | The product's gRPC API | Every network |
| 5353/udp | mDNS: the machine answers `<host name>.local` on the LAN (avahi) | Every network (`layer/base/firewalld/zone-olivares.xml`, the `mdns` service: the mDNS groups alone) |
| 9090 | Cockpit, the host's administration | Only an interface bound to the zone `olivares-management` (`layer/base/firewalld/zone-olivares-management.xml`) |

Containers on Docker's bridges reach SSH and the product on the host, never Cockpit (`layer/base/firewalld/zone-docker.xml`).
Apart from DHCPv6 replies and mDNS, nothing else of the host is open.

The console's port is 8443 until an administrator saves another one with `sudo olivares admin address --port PORT`
(`cmd/olivares/cmd_admin_address.go`; `--port 0` goes back to 8443). The Server applies a saved port at the next product
start (`olivares-console-port.service`, `layer/base/consoleport.go`): it labels the new port for SELinux, opens it in
the firewall's `olivares` service that both zones carry, confirms the product listens on it, then moves each zone's 443
forward to it and closes the old port. It refuses a port below 1024, 8444, 9090, a port another program listens on and a port SELinux
already gives another type; a refused or interrupted change keeps the last working port, and Settings › Server address
says why.

## Install from the ISO

The ISO asks everything the installer normally asks, and pre-selects no disk and no user
(`images/anaconda/server.ks`, header comment).

1. Boot the ISO on the machine.
2. Check Installation Destination in the Installation Summary. Both kickstarts set `clearpart --none` and omit `zerombr`,
   so no disk or existing partition is initialized or removed unless you decide it, and nothing is written to disk until
   you begin installation:
   - On the server ISO (`server.ks`), open Installation Destination to select the disk and partitioning.
   - On the desktop GNOME ISO (`desktop.ks`), the kickstart also sets `autopart` while omitting `zerombr` so no disk is
     initialized unasked: on a blank disk, Installation Destination opens flagged as `Kickstart insufficient` until you
     open **Installation Destination**, confirm the target disk, and choose **Done** (you can also pick another disk,
     make room on a partitioned disk, or use custom partitioning there).
   - When the plan you chose erases something already on a disk (on a disk that holds a system, «Use All Space» or
     «Replace Existing Linux system(s)»), the text installer's summary marks Erase confirmation `[!]`: it names each disk
     it erases, with its model and size, what each of its partitions holds and the installed systems on them, and the
     summary does not begin until you type that disk's name there (`vda`, `sda`, `nvme0n1`). A wrong name confirms
     nothing, and changing Installation Destination afterwards asks again. A plan that only uses free or blank space
     erases nothing and needs no answer (`images/anaconda/addons/org_olivares_erase`). The graphical installer keeps
     Anaconda's own screens, where a partition is deleted only from the Reclaim Disk Space dialog or manual
     partitioning, each listing what it deletes before it accepts.
3. Set the host name in Network & Host Name. It offers `olivares-server`; if you leave the name empty the installer
   writes `olivares-server`, and the answers document uses that name (`server.ks`, `%post`). The console's public address
   is the host name when it has a domain, `https://<host name>:8443`, and otherwise its mDNS name,
   `https://<host name>.local:8443` (`https://olivares-server.local:8443` with the default name), which the machine
   announces on the LAN (`server.ks`, `%post`). Passkeys work only at that declared address, and a single-label name such
   as `olivares-server` cannot hold one; give the machine a name with a domain when your clients cannot resolve `.local`
   names. Each interface takes DHCP unless you configure it there: for a fixed address, edit the interface and set its
   IPv4 or IPv6 method to manual with the address, prefix, gateway and DNS servers. The answers document records each
   interface you set that way (`server.ks`, `%post`, from the NetworkManager profiles the installer writes), and first
   boot verifies NetworkManager keeps exactly those addresses (`layer/base/network.go`). In Time & Date, choose the
   machine's time zone, or leave UTC.
4. Open User Creation and create your administrator. The installer already marks the user as an administrator, so leave
   that setting as it is. In the graphical installer (the spoke is titled "Create User") the box "Add administrative
   privileges to this user account (wheel group membership)" is checked when the spoke opens. In the text installer the
   line "6) [x] Administrator" is already marked and the groups read `wheel`; choosing 6 would unmark it, so do not choose it.
   That makes the user a member of the `wheel` group, who signs in to the host, to Cockpit and to SSH (`server.ks`, header
   comment). If you uncheck it, no administrator exists: the graphical summary keeps "Root account is disabled" in red on
   "Root Account" and "Begin Installation" stays grey, and the text summary keeps "Root password" marked `[!]`. The summary
   asks for an administrator or a root password before it lets you begin.
5. Begin the installation and reboot into the installed system.

The server ISO uses Anaconda's text interface (`text` in `server.ks`); the desktop ISO's installer is graphical
(`desktop.ks`).

The installed system takes its settings from `/etc/olivares-appliance/answers.json`, which the installer wrote with
`host.owner: local`, `host.administrator: installed`, the network you set (DHCP, or the static interfaces of step 3) and
no management interface (`server.ks`, `%post`). Because no
management interface is named, Cockpit's port 9090 stays closed on every network until you bind one: see "Open Cockpit".

## Install from the qcow2 disk or the OVA

1. Create a virtual machine with the disk (qcow2) or import the OVA. Use UEFI firmware, 2 or more CPUs, 4 GiB or more of
   memory and your host's CPU model.
2. Choose how the machine gets its settings and its first administrator:
   - **No seed.** Boot it as it is. The image's default answers apply: host name `olivares`, public console address
     `https://olivares.local:8443`, DHCP, no management interface, no SSH key, the host administrator deferred (`images/kiwi/config.sh`, the cloud-init file). The login screen shows the
     product's setup address and a one-time setup token, and the product console's first run makes both accounts (see
     "First hour, with no seed").
   - **A NoCloud seed.** Attach a seed (a disk labeled `cidata` holding `user-data` and `meta-data`, or an equivalent your
     hypervisor builds) before the first boot. See "The answers document".
   - **The OVA's property.** In a VMware environment with VMware tools in the guest, fill the OVA's
     `olivares-appliance-answers` property with the base64 of an answers document
     (`images/formats/ova/envelope-template.xml`). If the guest has no `vmtoolsd`, first boot treats this carrier as
     absent (`answers/carriers/sources.go`, `GuestInfoCarrier`). The recipe does not name VMware's tools among its packages
     (`images/kiwi/config.xml`); a seed works regardless.
3. Boot. The disk images name interfaces `eth0`, `eth1` (`net.ifnames=0`, `images/kiwi/config.xml`); use those names in
   `host.management_interfaces`. The console is on tty0 and on the serial port `ttyS0` at 115200 baud.

OVA importers differ between hypervisors. The recipe checks that the archive is well formed and that its manifest matches
its contents; it does not claim any hypervisor imports it (`images/formats/ova.sh`, header).

## The answers document

The answers document is one `appliance-answers/v1` JSON file: public settings only, never a password or a key
(`answers/validate.go`). Its fields are listed in [README.md](README.md#document-contract). First boot reads it from one of
these carriers and refuses, naming them, when two carriers disagree (`answers/carriers/`):

| Carrier | How you deliver it |
| --- | --- |
| NoCloud seed | Cloud-init writes it to `/etc/olivares-appliance/carriers/nocloud.json` from the seed's `write_files`. |
| OVF property | The property `olivares-appliance-answers`, base64, read through VMware tools. |
| systemd credential | The credential `olivares.appliance.answers` (SMBIOS type 11 or `systemd.set_credential=`). |
| File | `/etc/olivares-appliance/answers.json`, owned by root, not writable by group or others. The Anaconda installer writes this one. |

An example for a disk image, with a management interface bound so Cockpit answers on it. It validates with the offline
tool (`bin/appliance-answers validate --input answers.json`, built with `task appliance:build:answers`):

```json
{
  "schema_version": "appliance-answers/v1",
  "source": "nocloud",
  "host": {
    "owner": "cloud-init",
    "hostname": "olivares.example.com",
    "network": {"mode": "dhcp"},
    "time": {"timezone": "UTC", "servers": ["pool.ntp.org"]},
    "ssh_authorized_keys": ["ssh-ed25519 AAAA...your public key..."],
    "management_interfaces": ["eth0"]
  },
  "product": {
    "storage_profile": "single-node-prod",
    "public_console_url": "https://olivares.example.com:8443",
    "update_channel": "stable",
    "node_role": "control"
  }
}
```

- `host.management_interfaces` names the interfaces first boot binds to the management zone (`layer/base/input.go`,
  `managementSelection`). Leave it out and Cockpit stays closed on every network. An older answers file with a
  `portal` object still boots; there, the interfaces are bound only when it says `portal.enabled: true` and
  `portal.listen: management`.
- A key in `host.ssh_authorized_keys` must be authorized for root or an account under `/home`, or first boot refuses
  (`layer/base/adapters.go`). The seed's `users:` entry creates that account.
- A key in `host.ssh_authorized_keys` is the algorithm and the key only, `ssh-ed25519 AAAA...`, with no comment, no options
  and no other algorithm. First boot refuses `ssh-ed25519 AAAA... daniel-laptop` (`answers/validate.go`): cut the
  trailing comment off before you paste the key.
- The public console URL is the address your people will type. It becomes `OLIVARES_PUBLIC_URL` of the product
  (`layer/base/adapters.go`). The product takes the one passkey origin from it, port included, so people register and use
  passkeys only at that address; a single-label name such as `olivares` cannot hold a passkey, so use a name with a
  domain or the machine's `<host name>.local` name. The machine's other names and addresses that its certificate authority
  covers keep working for password sign-in.

The seed's `user-data` carries the answers document (base64) and the administrator account. Make the account a `wheel`
member with your SSH key:

```yaml
#cloud-config
hostname: olivares
fqdn: olivares.example.com
prefer_fqdn_over_hostname: true
users:
  - name: admin
    groups: [wheel]
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - ssh-ed25519 AAAA...your public key...
write_files:
  - path: /etc/olivares-appliance/carriers/nocloud.json
    owner: root:root
    permissions: '0600'
    encoding: b64
    content: BASE64_OF_ANSWERS_JSON
```

The fixture that the carriers' tests use has this shape (`answers/carriers/testdata/nocloud/user-data`); it also sets
`fqdn` and `prefer_fqdn_over_hostname` so the kernel host name is the complete `host.hostname`. Produce the base64 with
`base64 -w0 answers.json`. For a fixed address, set `host.network.mode` to `static` with `interfaces` (see
[README.md](README.md#static-network)) and add matching cloud-init network configuration to the seed (a `network-config`
file): an answers file alone configures no network, and first boot refuses static answers cloud-init did not render
(`layer/base/network.go`, `static_network_source_missing`).

A seed attached at a later boot is a new instance to cloud-init and writes its own answers; first boot then refuses the
changed answers until you run `sudo appliance-firstboot reconcile` and restart the first-boot unit
(`sudo systemctl start olivares-appliance-firstboot.service`) while the product has not yet started.

## The first hour

First boot runs once at the first start (`olivares-appliance-firstboot.service`). It checks the host settings, makes the
product's configuration and identity, checks the firewall, starts the product and waits until it answers (see
[README.md](README.md#first-boot)). Read where it stands with:

```sh
sudo appliance-firstboot status
journalctl -u olivares-appliance-firstboot
```

`status` exits 0 when ready, 1 when refused and 2 when pending (`cmd/appliance-firstboot/main.go`).

### 1. Find the address

The login screen on the console prints the product's setup address, `https://ADDRESS:8443/setup`, and the machine's declared console address or `<first label>.local` mDNS name (`layer/base/units/tty1-banner.txt` and `layer/base/consolebanner.go`). Only the machine's LAN interface (management interface or default route, never container bridges such as `docker0`) supplies `ADDRESS`; an empty address means the machine has no network link yet. If it first started with
no link, restart it once a cable is connected: first boot needs a network when it runs. On the server profile the text
is on tty1; on the desktop profile tty1 is gdm (`images/kiwi/config.sh`), where the login screen banner and the first
desktop login show the same setup address until first setup is complete (`olivares-desktop-setup.service`).

Once the product has started, the same screen also shows the SHA-256 fingerprint of the product's certificate
authority, which signs ports 8443 and 9090 (`layer/base/consolecert.go`, `ShowAuthority`). Compare it with the one your
browser's certificate viewer shows before you trust the authority. On a first boot it appears a minute or so after the
screen does, by itself.

### 2. Read the setup token

The product console's first run asks for a one-time setup token. First boot delivers it root-only to
`/var/lib/olivares-appliance/setup-token`.

- **With a host administrator** (the ISO, or a seed): sign in at the console or over SSH and run
  `sudo cat /var/lib/olivares-appliance/setup-token`.
- **With no host administrator** (a disk image with no seed): the login screen shows the token itself while the product has
  not used it and no account is in `wheel` (`layer/base/consolesetup.go`). If it is not there yet, it appears there by
  itself once first boot has delivered it. Only tty1, the machine's own screen, shows it, never a serial console: a
  hypervisor, a console server or CI keeps what a serial port prints, so the serial console shows the banner, which says
  where the token is (`layer/base/units/getty@tty1.service.d/50-olivares-setup-token.conf`). The token grants nothing
  once used.

### 3. Open the product console

Open `https://ADDRESS:8443/setup` (or `https://ADDRESS/setup`, which reaches the same console), enter the token and make
the product administrator. The product's local certificate authority signs the console's certificate, which names the declared address and the
machine's other names and addresses that the authority covers; until a client trusts that authority, its browser warns about the certificate.
The authority is never replaced on its own: an address change, a new DHCP address or an upgrade keeps it, and a name it does
not cover waits until an administrator replaces it in Settings › Server address, after which each client trusts it again. The authority's certificate is
`/var/lib/olivares/tls.crt.ca` (`layer/base/consolecert.go`).

On a disk image with no seed, the first run then asks for your host account: a name and a password, for Cockpit and SSH.
See "First hour, with no seed" below.

### 4. Open Cockpit for the host

Cockpit is `https://ADDRESS:9090`, and signs in with a host account in `wheel`. It shows the host's services, networking,
storage, accounts, SELinux and software updates. A person who signs in as a `wheel` member can become root with sudo
(`web/src/features/server-trust/i18n/en.json`, `setup.hostBody`).

Port 9090 answers only on an interface bound to the zone `olivares-management`. If your answers named management interfaces,
first boot bound them. If they did not (the ISO, or a seed without them), choose one of these:

- Reach it through an SSH tunnel and open the tunnel's end: `ssh -L 9090:127.0.0.1:9090 USER@ADDRESS`, then
  `https://localhost:9090`. The certificate names localhost (`core/secure/tls.go`, `localTLSNames`).
- Bind the network you administer from, as root, then reach `https://ADDRESS:9090` from it:

  ```sh
  firewall-cmd --permanent --zone=olivares-management --change-interface=IFACE
  firewall-cmd --reload
  ```

  firewalld records the zone in the interface's NetworkManager profile. A firewall change applies at once and has no timed
  revert: if it locks you out, undo it at the machine's console with `sudo firewall-cmd --reload`.

The product and Cockpit use one certificate authority, so a client that trusts it trusts both ports. A certificate that you
install in `/etc/cockpit/ws-certs.d` under a name that sorts after `50-olivares.cert` replaces the product's pair
(`layer/base/consolecert.go`).

The product's ledger records each Cockpit session you open and close (who, from where, when); the acts you do inside it stay
in the host's journal, auditd and sudo logs (`cmd/olivares/hostsessions.go`).

### First hour, with no seed

A disk image given no seed makes both administrators in the product console's first run (`core/api/handlers_setup_host_admin.go`,
`web/src/app/pages/setup-host.tsx`):

1. Read the token on the login screen of tty1 and open `https://ADDRESS:8443/setup`.
2. Enter the token and make the product administrator.
3. The page then asks for the host account. The name uses `a-z`, `0-9`, `_` and `-`, starts with a letter or `_`, is at
   most 32 characters and is not a system account's name. The password is 12 to 256 characters and differs from the name.
4. The account is made as a `wheel` member. From then on the step is closed for good: the console answers `410 Gone`
   (`409` while any account is in `wheel`). A failure is explained by `journalctl -u olivares-host-admin` on the machine's
   console.

This path exists only on an AlmaLinux appliance image that has no administrator yet. It is written for the server profile:
the desktop profile's tty1 is gdm, so give a desktop disk image a seed, or use the ISO.

### A backup disk

The appliance formats, mounts and grows no disk itself. Prepare a backup disk in Cockpit's Storage page, then name it in
the product:

1. Choose the disk (not the system disk), create a partition table if it has none, and create an **ext4** partition.
2. Mount it at `/mnt/olivares-backups/<filesystem UUID>`, the UUID in lowercase as the filesystem's details show it. The
   product accepts no other target path (`core/api/dr_local_target.go`).
3. Tick **Mount at boot** and add the mount options `nofail,nodev,nosuid,noexec` and, on an enforcing host,
   `context=system_u:object_r:olivares_backups_t:s0`, the label the product's SELinux policy gives backups
   (`selinux/contexts.tsv`, C106). With `nofail` a missing disk does not stop the boot; the backup then reports a failure.
4. Give it to the product's account: `sudo chown olivares:olivares /mnt/olivares-backups/<UUID>` and `sudo chmod 0700` on it.
5. In the product console, open **Backups › Schedule**, enter that path as the **Backup disk** and save; from a terminal,
   `olivares dr target /mnt/olivares-backups/<UUID>` does the same (`cmd/olivares/cmd_dr_target.go`). The change needs
   the administrative step-up first (`core/api/dr_handler.go`). The nightly schedule, retention and
   restore protection settings are kept, and bundles already in the default backup directory stay where they are.

## Update and edition

- **Operating system.** AlmaLinux security updates apply by default through `dnf-automatic`, once a night in a window
  starting at 03:00 with a reboot when one is needed. Packages named `olivares*` are left out of it, so a product release is
  your decision (`layer/base/almalinux/`). Cockpit's software-updates page shows the host's updates.
- **The system's name.** `/etc/os-release` names the system «Olivares AI Server (based on AlmaLinux …)» and keeps
  AlmaLinux's `ID` and `ID_LIKE`. The file is AlmaLinux's (`almalinux-release`), and an update of that package replaces it:
  olivares-logos declares the name again after every `dnf` transaction, `dnf-automatic`'s included
  (`logos/os-release-variant`, `logos/olivares-os-release.action`). An `almalinux-release` changed with plain `rpm -U`, with
  no `dnf` transaction after it, shows AlmaLinux's own name until the next one, or until you run
  `sudo /usr/libexec/olivares-logos/os-release-variant`.
- **Olivares AI packages, with a license.** `sudo systemctl start olivares-appliance-update.service` asks the entitled channel
  for a newer Olivares AI package. When it offers one, the unit stops the product, takes a read-only snapshot of
  `/var/lib/olivares`, keeps the packages it replaces, upgrades, and starts the product again. It acts only when a license
  is installed, read as the edition step reads it: `/var/lib/olivares/license.key`, or a license that
  `/etc/olivares/olivares.env` names (`OLIVARES_LICENSE` or `OLIVARES_LICENSE_PATH`). On a server without one it says so
  in its journal and ends without a failure. With the data volume 95% full or more it refuses before it starts the package
  manager. `sudo systemctl start olivares-appliance-rollback.service` (or `olivares upgrade
  rollback`) returns the product to the snapshot and the kept packages, losing the data written since
  (`appliance/layer/entitled/units/`, `appliance/cmd/olivares-entitled-repo/main.go`, `docs/UPGRADE-AND-ROLLBACK.md`).
- **Without a license.** The image ships the public Olivares AI package repository, `olivares` in
  `/etc/yum.repos.d/olivares.repo`, enabled, with the signature checks on for the packages and for the repository metadata
  (`layer/base/almalinux/olivares.repo`; `images/kiwi/config.sh` reads each line back). `sudo dnf upgrade` and Cockpit's
  software-updates page see the product's updates there. Nightly `dnf-automatic` leaves `olivares*` out, so a product release
  is still your decision. `olivares upgrade` on a package install refuses to replace the binary in place and names the
  package route (`docs/UPGRADE-AND-ROLLBACK.md`). The read-only volume snapshot that the licensed update takes first is not taken on this route (`docs/UPGRADE-AND-ROLLBACK.md`).
- **From Server 1.0.0.** Run `sudo dnf -y makecache --repo=olivares` once, then `sudo dnf upgrade`, with or without a
  license, Community or Business. The first command accepts the package signing key that the image carries, fingerprint
  `AE27B5B818C9BCFE485B4D8B155E5EC6550A6EF8`. Without it, `dnf` asks for that key during the upgrade; if you answer no, or
  if `dnf` cannot ask, it prints `Ignoring repositories: olivares`, updates only the AlmaLinux packages and leaves
  Olivares AI at 1.0.0. When the transaction
  ends, the product runs the new binary in the state it had (enabled, running, or neither), the entitled channel's units
  are enabled and started (a unit you masked stays masked), and on a licensed server the edition step runs once and
  installs the edition the license earns (`packaging/nfpm/rpm-posttrans.sh`, `layer/base/package/posttrans.sh`).
  If `sudo dnf upgrade` stops with an error that names `olivares-entitled-` or `requires olivares >= 1.0.2`, or if
  `grep enabled= /etc/yum.repos.d/olivares.repo` says `enabled=0` (Server 1.0.0 turned the public repository off when
  its credential refresh was started by hand; Olivares AI Community 1.0.2 is only there), run once instead:

  ```
  sudo systemd-run --wait --collect --pipe --property=Type=oneshot \
    --property=RuntimeDirectory=olivares-dnf-handoff --property=RuntimeDirectoryMode=0700 \
    '--property=ExecStartPre=-/usr/libexec/olivares/olivares-entitled-repo refresh' \
    /usr/bin/dnf -y upgrade --enablerepo=olivares '--setopt=olivares-entitled-*.skip_if_unavailable=True'
  ```

  It renews the credential where it can, takes the new packages from both repositories, and skips an entitled channel it
  still cannot read; after it, `sudo dnf upgrade` is again the whole route. If it stops with an error that names
  `conflicts with olivares-business`, nothing was changed: the server runs Olivares AI Business, whose new package is only
  in the channel it cannot read. «When the entitled channel cannot be read» below says what to do.
- **Edition.** The image installs Olivares AI Community, and a license file alone does not change that. The licensed package comes from the
  signed entitled package channel, and that channel serves a server only after the purchase owner has approved it in the
  customer portal. Three steps:
  1. Install the license: `sudo olivares license install --data-dir /var/lib/olivares ./customer.license` (`cmd/olivares/cmd_license.go`). The file goes
     to `/var/lib/olivares`. It turns nothing on by itself.
  2. Bind the server to the purchase: `sudo olivares license connect start --data-dir /var/lib/olivares --business-id <id>
     --holder-id <id> --license-id <id>`, with the three identifiers the customer portal shows for the purchase
     (`cmd/olivares/cmd_license_connect.go`). It needs a route to the licensing service: `https://licenses.olivares.ai`,
     or the one an image built for another channel names in `/etc/olivares-appliance/licensing-endpoint`
     (`cmd/olivares/licensing_endpoint.go`, `images/kiwi/channel_route.sh`); `--endpoint` names another one at the first
     run, and the data directory remembers it. It prints an approval URL and
     a key fingerprint. The purchase owner opens the URL in any browser signed in to the customer portal, checks that it
     shows the same fingerprint, and approves. Then run the same command again: it completes the binding.
  3. Let the edition unit swap the package, or start it now: `sudo systemctl start olivares-edition.service`.
     `olivares-edition.service` requires `olivares-entitled-repo.service`, which runs
     `olivares license connect dnf-refresh` and writes the entitled repository with a download credential valid for 24
     hours (`appliance/cmd/olivares-entitled-repo/main.go`). It then swaps the Community package for the licensed
     `olivares-business` package (one build for an Engineer and a Business license). The unit starts two minutes after
     boot, every six hours, when the credential renews, and when the product announces a license change. Your data
     directory, configuration and keys stay (`appliance/layer/entitled/edition.go`, `appliance/layer/entitled/units/`).
     Removing the license swaps back.

  Each decision is one line in `journalctl -u olivares-entitled-repo.service -u olivares-edition.service`. When the refresh
  issues no credential, the line says `the product obtained no credential: outcome <name>`, followed for `not_bound` and
  `unavailable` by the next step, and the server stays as it is:
  `not_bound` means step 2 has not completed (the unit fails and the swap does not run); `unavailable` means the licensing
  service was not reached or answered with a server error (the unit does not end as failed, and the edition step goes on
  with the credential the server has, which works for up to 24 hours); `refused` means the licensing service refused, and the
  code in parentheses says why: `authority_denied`, `license_denied`, `binding_denied` and `license_active_elsewhere` end
  this server's channel, and after any other code the next run asks again.
  The swap needs the server to reach the licensing service, because the approval and the entitled channel both need it:
  a server with no route to it stays on Community, and an offline or air-gapped edition change is an Olivares AI Enterprise
  matter by contract. The next run of the unit tries again. Before stopping the product for a swap, the edition step runs
  a dry run across the repositories the swap reads, importing any repository metadata keys those enabled repository files
  declare (as the swap itself would). When the entitled channel does not offer the edition yet, or when the repository the
  swap reads offers only a release older than the one running, the unit changes no package, says so, and does not end as a
  failed unit. Every time it turns the public repository on or off, or
  removes the entitled repository file, its journal says so. The public repository `olivares` follows the installed edition:
  the edition step turns it off once `olivares-business` is installed, so a licensed server that is still on Community (the
  entitled channel does not offer Business yet or cannot be read, the refresh obtained no credential, or the swap failed)
  keeps its Community updates, and removing the license turns it on again (`appliance/cmd/olivares-entitled-repo/main.go`, `appliance/layer/entitled/entitled.go`, `SetPublic`).
- **When the entitled channel cannot be read.** dnf skips an entitled channel it cannot read, so the operating system's
  updates go on, and its output says no more than `Ignoring repositories: olivares-entitled-…`. The server says the rest
  in three places: the console's License page, `sudo olivares license status --data-dir /var/lib/olivares`
  (`entitled_channel`), and the journal line of `olivares-entitled-repo.service` or `olivares-edition.service`. Each
  gives the state (`not_renewed`: the licensing service gave no new download credential; `unreadable`: dnf could not read
  the channel with the credential it holds), since when, the answer it got, and one command:
  - The licensing service or the channel was not reached: `sudo systemctl start olivares-edition.service` tries now, and
    without it the timer tries every six hours. The edition step changes no package while it cannot read the channel,
    says so, and does not end as a failed unit.
  - The server could not ask the channel, because its repository file or key is not the one it trusts or because `dnf`
    cannot run: `journalctl -u olivares-entitled-repo.service -u olivares-edition.service` names the fault, and
    `olivares-edition.service` ends as a failed unit. Put it right, then run
    `sudo systemctl start olivares-edition.service`.
  - The server is not bound to its purchase: the `olivares license connect start` command of step 2 above.
  - The licensing service refused the purchase: the license has ended or was revoked. Renew it in the customer portal,
    or return the server to Olivares AI Community, from Server 1.0.0 as from 1.0.2, with:

    ```
    { ! sudo grep -Eq "^[[:space:]]*(export[[:space:]]+)?OLIVARES_LICENSE(_PATH)?[[:space:]]*=[[:space:]]*['\"]?[^'\"[:space:]#]" /etc/olivares/olivares.env 2>/dev/null || { echo "Remove OLIVARES_LICENSE or OLIVARES_LICENSE_PATH from /etc/olivares/olivares.env first, then run this command again." >&2; false; }; } && \
      sudo python3 -c 'import json,os,sys; p="/var/lib/olivares/enterprise-activation.json"; d=json.load(open(p)) if os.path.exists(p) else {}; leg=d.get("preset")=="licensed-defaults" and d.get("updated_by")=="system:licensed-defaults"; k=sorted({e.get("addon","") for e in (d.get("entries") or []) if e.get("state")=="active" and e.get("env") and e.get("value") and e.get("addon") and not (e.get("source")=="licensed-defaults" or (not e.get("source") and leg))}); k and (print("Turn off operator-enabled add-ons first: sudo olivares enterprise disable "+" ".join(k)+" --data-dir /var/lib/olivares --yes",file=sys.stderr),sys.exit(1))' && \
      sudo dnf -y --refresh --disablerepo='olivares-entitled-*' --enablerepo=olivares --setopt=olivares.skip_if_unavailable=False --allowerasing upgrade 'olivares*' && \
      sudo olivares license uninstall --data-dir /var/lib/olivares --yes && \
      sudo systemctl start olivares-edition.service && \
      sudo systemctl enable --now olivares
    ```

    The first step checks `/etc/olivares/olivares.env` before changing anything: if your server is licensed through
    `OLIVARES_LICENSE` or `OLIVARES_LICENSE_PATH` there, it stops with the product still running so you can remove that
    line first and run the command again. The second step checks `/var/lib/olivares/enterprise-activation.json` before
    `dnf` touches any package: any add-on you enabled yourself stays on, so on both Server 1.0.0 and 1.0.2 the command
    refuses while `olivares-business` is still installed and running and prints the exact
    `sudo olivares enterprise disable <add-on> --data-dir /var/lib/olivares --yes` command (which needs no license and
    keeps staged configuration). The next step refreshes and upgrades from the public repository alone with
    `--refresh` and `skip_if_unavailable=False`: if the network or public repository cannot be reached, it stops before
    removing the license or stopping the product; on Server 1.0.0, where `olivares-business` is older than the public
    repository's appliance layer, the layer replaces it with the Community package of the public repository's current
    release. Removing the license turns off only the add-ons the license turned on by itself (licensed defaults, keeping
    staged configuration and deleting no data) and starts the edition step, which swaps any remaining `olivares-business`
    for a Community package at or above the running release (also refusing before swapping if operator add-ons are
    active), removes the entitled repository file, and turns the public repository on. The last step starts the product
    and enables it at boot. If any step stops (for example, while the network is down), fix the cause and run the same
    command again to resume — every step is safe to re-run, and if the product is stopped, `sudo systemctl start olivares`
    starts it. Nothing in these steps deletes data.
  - The entitled channel never holds the operating system's updates back. When the licensing service says that the license
    is revoked, refunded or another owner's, or that this server is not the one it is active on, the next run turns the
    channel off in `/etc/yum.repos.d/olivares-entitled.repo` (`enabled=0`), and the file's first line says why; a later
    run that obtains a credential turns it on again. After any other run that obtains no credential, any other refusal
    included, the channel stays on and dnf skips it while it cannot be read. The run comes every six hours;
    `sudo systemctl start olivares-edition.service` makes it now. Server 1.0.0 wrote a file that dnf does not
    skip: while that server cannot read the channel, every `dnf` command fails, also the one that would update it. On
    Olivares AI Community, the command under «From Server 1.0.0» above updates it, and the first run of the newer version
    puts the file right (`core/license/entitledrepo/channeloff.go`). On Olivares AI Business, the product's update needs a
    channel the server can read, or the return to Olivares AI Community above; until then,
    `sudo dnf upgrade --disablerepo='olivares*'` applies the operating system's updates alone.

## If something refuses

First boot refuses rather than guessing. The reason is in `sudo appliance-firstboot status` and the journal of
`olivares-appliance-firstboot.service`. Common ones, each from `layer/base/`:

| Reason | What it means |
| --- | --- |
| `network_owner_unmeasured` | No active network profile at first boot. Connect a cable and restart the machine (`network.go`). |
| firewalld is not enabled or active, or `nftables.service` is enabled or running | The product is not started on a host whose firewall is off or about to be flushed (`firewalld.go`). |
| A declared SSH key is not authorized for any account | The seed's `users:` did not authorize a key in `host.ssh_authorized_keys` (`adapters.go`). |
| The management interface is in another zone, or cannot be bound | The interface has no active NetworkManager profile, or its name is wrong; disk images name interfaces `eth0` (`firewalld.go`, `network_zone.go`). |
| A seed's answers differ from the recorded ones | Run `sudo appliance-firstboot reconcile`, then start the first-boot unit, while the product has not started. |
