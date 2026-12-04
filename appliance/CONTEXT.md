<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Appliance vocabulary

The words this directory uses, and what each one excludes. `README.md` describes the design these words name;
`INSTALL.md` is the guide for the person installing it.

| Term | Meaning |
| --- | --- |
| Olivares AI Server | The installable system this directory builds: AlmaLinux 10 with the Olivares AI engine and console, first boot, and the host's own administration tools. It carries the product editions; it is not an edition (`design/EDITIONS.md` on main, line 27). |
| Product edition | Olivares AI Community, Olivares AI Engineer or Olivares AI Business. The image ships Community: `images/kiwi/config.sh` fails the build when the root holds `olivares-business`, when `/usr/bin/olivares` does not report `"edition": "community"`, or when a license file is installed. A license on the running server selects the licensed build (see "Edition" in `README.md`). |
| Image profile | What an image build is for: `server` (no desktop) or `desktop` (the server profile plus GNOME). The build tools call it `--edition` (`images/kiwi/attempt.py`, `images/formats/formats.json`); it is not a product edition. A profile is a profile of one recipe (`images/kiwi/config.xml`), never a second recipe. |
| Layer | What the appliance adds beside the product: first boot, the answers tool, the banner on the login screen, the firewalld zones, the Cockpit certificate, the setup-token display, the host-administrator helper, the Cockpit sessions helper, the native PAM worker and the entitled channel's units. It ships as the package `olivares-appliance-base` (`packaging/nfpm/olivares-appliance-base.yaml`), so it can be tested without building an image and updated on a server that is already installed. |
| Recipe | The description the image builder reads (`images/kiwi/config.xml`, `config.sh`) and the assembly of the formats built from it (`images/formats/`). The ISO of the Anaconda installer is a second recipe for the same packages (`images/anaconda/`). |
| Answers | One `appliance-answers/v1` document: the public settings an instance needs, never a secret or a password (`answers/validate.go`). |
| Carrier | How an answers document reaches a host: a NoCloud seed, OVF guestinfo, a systemd credential or a file (`answers/carriers`). First boot compares the carriers it finds and refuses when they differ. |
| Host owner | `host.owner` in the answers: `cloud-init`, which sets hostname, network, time and accounts before first boot, or `local`, an install that has no cloud-init seed (the Anaconda ISO). First boot verifies these settings and never applies them (`layer/base/adapters.go`, `layer/base/handoff.go`). |
| Host administrator | The `wheel` account that signs in to Cockpit (port 9090) and SSH and can become root with sudo. It is an account of the operating system. |
| Product administrator | The first account of the Olivares AI console (port 8443). It signs in to the product only. Making the product administrator and making the host administrator are separate steps, which the console's first run offers together on a disk image with no seed (`core/api/handlers_setup_host_admin.go`). |
| Setup token | The one-time token the console's first run asks for. First boot delivers it root-only to `/var/lib/olivares-appliance/setup-token`; on a machine with no host administrator the login screen of tty1 shows it, never a serial console (`layer/base/consolesetup.go`). |
| Cockpit | The Linux host's web administration console (the Cockpit project's `cockpit-ws`), on port 9090. It is not the session cockpit of Olivares AI Engineer (the grid of many sessions, `design/EDITIONS.md` K1). |
| Management zone | The firewalld zone `olivares-management`. Only an interface bound to it answers on port 9090; the default zone `olivares` does not (`layer/base/firewalld/`). |
| Management interface | A network interface named in `host.management_interfaces`. First boot binds it to the management zone. A document that still carries the removed console's `portal` object keeps that object's old rule: the interfaces are bound only when it says `portal.enabled: true` and `portal.listen: management` (`layer/base/input.go`, `managementSelection`). |
| Host firewall | firewalld, AlmaLinux's own, on the nftables backend. The images make zone `olivares` the default (SSH, DHCPv6 replies, the product's `olivares` service on 8443 and 8444, 443 forwarded to 8443) and bind the management interfaces to zone `olivares-management`, the only zone that admits Cockpit on 9090. Changes apply at once and have no timed revert. If one locks remote access out, sign in at the console on tty1 (as root, or as the administrator with `sudo`) and run `firewall-cmd --reload`, which drops the runtime changes that were never saved; a permanent change is removed with `firewall-cmd --permanent` and a reload, and `firewall-cmd --runtime-to-permanent` keeps a working runtime. |
| Network owner | NetworkManager, with Cockpit Networking and `nmcli` as the administrator's tools. The appliance has no network owner, guard or restore helper of its own; an IP change made in Cockpit is confirmed or reverted by a NetworkManager checkpoint. |
| Backup disk | An ext4 filesystem the operator makes and mounts in Cockpit Storage at `/mnt/olivares-backups/<filesystem UUID>` with `nofail`, then registers in the product console (**Backups › Schedule**, **Backup disk**) or with `olivares dr target <mountpoint>` (`local_target`). The appliance formats, mounts and grows nothing itself. |
| Recovery | tty1 is the distribution's login: there is no repair console. Recovery is `login`, `passwd` as root or the rescue target (`systemd.unit=rescue.target`), and `systemctl reboot` (`README.md`, «Recovery at the machine's console»). |
| Entitled channel | The package repository a license entitles once the server is bound to the purchase (`olivares license connect start`, approved by the purchase owner in the customer portal). `olivares-entitled-repo` refreshes its credential, turns the public `olivares` repository off while the channel stands, and `olivares-edition.service` swaps the Community package for the licensed one (`cmd/olivares-entitled-repo/main.go`). |

## What is packaged and what is enabled

Packaged means the files are installed. Enabled means something starts them at boot or exposes them to the network.

| What | Packaged by | Enabled by |
| --- | --- | --- |
| First boot, its readiness check, the Cockpit certificate unit | `olivares-appliance-base` | The package enables first boot when it installs; the certificate unit is pulled in by `olivares.service` (`layer/base/units/olivares.service.d/50-console-certificate.conf`). |
| Cockpit, firewalld, NetworkManager, udisks2 | AlmaLinux, named in `images/kiwi/config.xml`, `images/anaconda/*.ks` and the base package's dependencies | `images/kiwi/config.sh` enables `cockpit.socket` and `firewalld.service` and makes the zone `olivares` the default; the kickstarts run the same commands. |
| The firewalld zones `olivares`, `olivares-management`, `docker` and the service `olivares` | `olivares-appliance-base` (RPM) | firewalld loads them from `/usr/lib/firewalld`. |
| The host-administrator helper | `olivares-appliance-base` (RPM) | The product's unit wants `olivares-host-admin.path` (`51-host-admin.conf`); the helper starts only on a request, and never once `/etc/olivares-appliance/host-admin.closed` exists. |
| The Cockpit sessions helper | `olivares-appliance-base` (RPM) | The product's unit wants `olivares-cockpit-sessions.socket` (`50-cockpit-sessions.conf`); one helper process runs per connection of the engine. |
| The native PAM worker, which checks the password when someone binds a product account to an OS account (`olivares auth os-account`) | `olivares-appliance-base` (RPM) | The product's unit wants `olivares-native-pam.socket` (`30-native-pam.conf`); one worker process runs per check. |
| The public package repository `olivares` | `olivares-appliance-base` (RPM, `olivares.repo`) | Enabled in the image (`images/kiwi/config.sh` reads it back); turned off by `olivares-entitled-repo` while a license's channel stands. |

## Two rules that are easy to break quietly

**An image is a template, not a machine.** No host key, machine ID, certificate, token or signing key is made while an
image is built; each is made on the first boot of the instance. The recipe asks the layer's own gate whether the root is
still a template, and a root that carries an identity fails the build (`appliance-firstboot check-template`,
`images/kiwi/config.sh`).

**An inability is not a pass.** The boot battery exits 2 when it could not measure (no `/dev/kvm`, no emulator, no
firmware, no artifact) and 1 only when something it measured was wrong (`test/boot-battery.sh`, header and `unmeasurable`).
A green that means "I did not look" is the one result it must never produce.

## Optional answers fields

These fields are optional. A document without them validates and plans as before (`answers/validate.go`).

| Path | Accepted values and meaning |
| --- | --- |
| `host.management_interfaces` | Array of 1 to 16 unique names, each 1 to 15 ASCII letters, digits, dots, hyphens or underscores, beginning with a letter or digit. Case-sensitive. First boot binds each to the management zone. |
| `portal.enabled`, `portal.listen` | The removed Appliance Console's fields, still accepted with the values they always took (a boolean; `local` or `management`, where `management` requires `host.management_interfaces`) so an older answers file boots. A document that carries `portal` binds the management interfaces only when `portal.enabled` is `true` and `portal.listen` is `management`. Leave the object out of new documents. |
| `host.administrator` | `installed` or `deferred`; see `README.md`. |
