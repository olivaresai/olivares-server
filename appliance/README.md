<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

# Olivares AI Server: the appliance

This directory builds Olivares AI Server: AlmaLinux 10 with the Olivares AI engine and console, a first boot that starts
the product once its prerequisites are in place, and AlmaLinux's own tools for administering the host. The words used
here are in [CONTEXT.md](CONTEXT.md). To install a server, read [INSTALL.md](INSTALL.md).

## The design in one table

| What | How |
| --- | --- |
| Base | AlmaLinux 10 at minor 10.3, the minor of the pinned trees (`images/formats/formats.json`, `base.minor`; `images/kiwi/almalinux-repositories.json`; the builder lock `images/toolchain/almalinux10/input-lock.json`; `images/recipe_test.go` keeps the three equal), profiles `almalinux10-server-amd64` and `almalinux10-desktop-amd64` (`images/kiwi/config.xml`). |
| Host administration | Cockpit on port 9090, socket-activated (`cockpit.socket`), with the host's own accounts, networking, storage, SELinux and software-update pages. |
| Host firewall | firewalld. The default zone is `olivares`; Cockpit is open only in the zone `olivares-management`. |
| Network and disks | NetworkManager and udisks2, which Cockpit's networking and storage pages use. |
| Product | The Olivares AI engine and console on 8443 (also reachable on 443) and its gRPC API on 8444. |
| Certificates | One local certificate authority, made by the product, signs the product on 8443 and Cockpit on 9090. |
| First administrator | Anaconda's User Creation spoke on the ISO; the cloud-init seed on a disk image; or the product console's first run on a disk image that has no seed. |
| Record | The product's ledger records each Cockpit session opened and closed on the host. |
| Edition | The image is Olivares AI Community. A license on the running server selects the licensed build. |
| Product updates | The image enables the public Olivares AI package repository; a license replaces it with the entitled channel. |

References: Cockpit packages in `images/kiwi/config.xml` (the block commented "Host administration and the host
firewall are AlmaLinux's own") and `images/anaconda/server.ks` (`%packages`); NetworkManager and udisks2 in the `depends`
of `packaging/nfpm/olivares-appliance-base.yaml` (RPM) and `NetworkManager` in `images/kiwi/config.xml`; the enablement
in `images/kiwi/config.sh` (section "host administration, the host firewall and tty1") and `images/anaconda/server.ks`
(`%post`).

## Host administration: Cockpit, firewalld and the login screen

The Appliance Console (9443) is removed; nothing opens 9443. Cockpit is `https://ADDRESS:9090`. The packages are `cockpit-ws`, `cockpit-system` (it provides the networking and SELinux
pages; AlmaLinux 10 has no separate `cockpit-networkmanager` or `cockpit-selinux` package), `cockpit-storaged` (the
storage page, which uses udisks2) and `cockpit-packagekit` (the software-updates page) (`images/kiwi/config.xml`). Sign-in
is the host's PAM through `/etc/pam.d/cockpit`; an account in the `wheel` group is the host administrator
(`core/api/handlers_setup_host_admin.go`, `layer/base/consolesetup.go`).

The firewall zones are files of the base package, installed in `/usr/lib/firewalld`
(`packaging/nfpm/olivares-appliance-base.yaml`, RPM entries; contents in `layer/base/firewalld/`):

| Zone | Admits |
| --- | --- |
| `olivares` (the default) | SSH, DHCPv6 replies, the product (service `olivares`: 8443 and 8444), and 443 forwarded to 8443. Not Cockpit. |
| `olivares-management` | What `olivares` admits, plus Cockpit (9090). |
| `docker` (Docker's bridges) | SSH and the product. Never Cockpit and no other host port. The policy `olivares-docker-egress` lets containers reach other networks. |

`images/kiwi/config.sh` makes `olivares` the default zone with `firewall-offline-cmd --set-default-zone=olivares` and reads
it back from `/etc/firewalld/firewalld.conf`; the kickstarts run the same command. First boot refuses to start the product
while `firewalld.service` is not enabled and active, or while `nftables.service` is enabled or running, because
`nftables.service` flushes firewalld's tables (`layer/base/firewalld.go`).

### The management zone

Cockpit answers only on an interface bound to `olivares-management`. First boot binds the interfaces that the answers
list in `host.management_interfaces`. An answers file that still carries the removed console's `portal` object keeps
that object's old rule: the interfaces are bound only when it says `portal.enabled: true` and
`portal.listen: management` (`layer/base/input.go`, `managementSelection`). It writes `connection.zone` into each
interface's active NetworkManager profile, on disk, and reapplies the profile; its `verify-firewall` stage
records the bound interfaces and refuses when one is not in the zone
(`layer/base/firewalld.go`, `layer/base/network_zone.go`). When the answers name none, nothing is bound and port 9090 stays
closed: the host is then administered at its console, over SSH, or through an SSH tunnel to 9090. The ISO's answers name
none (`images/anaconda/server.ks`), so an ISO install binds a network after installation. As root:

```sh
firewall-cmd --permanent --zone=olivares-management --change-interface=IFACE
firewall-cmd --reload
```

firewalld records the zone in the interface's NetworkManager profile
(`layer/base/network_zone.go`, the comment on `NetworkManagerZones`, says first boot makes the same change). A firewall
change applies at once and has no timed revert. If a change locks remote access out, undo it at the machine's console
signed in as the administrator: `sudo firewall-cmd --reload` drops runtime changes.

### If a firewall change locks you out

firewalld applies a change at once and keeps no timed revert: the
confirm-or-revert window of the removed firewall owner has no replacement. A change made without `--permanent` is a
runtime change: `firewall-cmd --reload` drops it, and so does a reboot, while `firewall-cmd --runtime-to-permanent`
saves the running configuration and a `--permanent` change lasts until it is removed. Reach the machine at its console
(tty1 on the server profile), sign in as root, or as the administrator and `sudo -i`, and run

```sh
firewall-cmd --reload                  # drops runtime changes that were never saved
firewall-cmd --list-all-zones          # shows what remains; a saved change is still there
firewall-cmd --permanent --zone=ZONE --remove-service=SERVICE   # or --remove-port, --remove-rich-rule, --remove-source
firewall-cmd --reload
```

A change worth keeping is saved with `firewall-cmd --runtime-to-permanent` once remote access is confirmed to work.
Nothing in the product brings a locked-out firewall back: the rescue target is the last resort.

### The login screen

The base package ships `/etc/issue.d/olivares-appliance.issue` (`layer/base/units/tty1-banner.txt`) for the server heading and `/etc/issue.d/olivares-banner.issue` (a link to `/run/olivares-console/banner.issue`, written by `olivares-console-banner.service` and refreshed by `olivares-console-setup.service`). It prints the product's setup address from the machine's LAN interface (management interface or default route, never container bridges such as `docker0`), the declared console address or `<first label>.local`, what an empty address means (no network link), how to read the setup token, and Cockpit's address. On the server profile tty1 is the distribution's own login (`getty`), and on the desktop profile it is gdm
(`images/kiwi/config.sh`; a root that masks `getty@tty1.service` fails the build).

### Recovery at the machine's console

There is no Olivares repair console: tty1 is the distribution's login (see «The login screen» above), and the other virtual terminals and the serial console are agetty's too. Log in as the host administrator
(a `wheel` member) and use the standard tools: `sudo passwd NAME` resets a password (as root, `passwd NAME`),
`sudo firewall-cmd --reload` drops a runtime firewall change, `nmcli` shows and reverts a network profile, and
`sudo systemctl reboot` or `sudo systemctl poweroff` restarts or stops the machine. When nobody can log in, boot the
rescue target (`systemd.unit=rescue.target` on the kernel command line from the boot menu; it asks for root's password),
set the password with `passwd`, and `systemctl reboot`. A machine whose root account is locked is recovered the way the
distribution documents, from its installation media.

### The network

NetworkManager owns the host's network and the appliance runs no network owner of its own: profiles are
its keyfiles under `/etc/NetworkManager/system-connections`, and the administrator changes them in Cockpit
(`https://ADDRESS:9090`, Networking) or with `nmcli` in a shell on tty1 or over SSH. Cockpit applies an IP change under a
NetworkManager checkpoint: when the administrator does not confirm that the browser still reaches the host, NetworkManager
rolls the change back (`CheckpointCreate` and `CheckpointRollback`, which Cockpit's networking page uses; the timeout is
Cockpit's). A reboot inside that window keeps the new profile: the checkpoint lives in NetworkManager's memory and a change
already written to the profile is not undone by it. `nmcli` has no timed revert: a profile that locks remote access out is
corrected at tty1 with `sudo nmcli connection modify ...` and `sudo nmcli connection up NAME`. The seed's
`host.management_interfaces` only name the interfaces first boot binds to the `olivares-management` zone.

## The machine's name on the LAN

The machine answers `<host>.local` by mDNS (avahi, a dependency of `olivares-appliance-base`; firewalld's `mdns` service in both zones), and the tty1 banner gives `https://<host>.local:8443/setup`. It announces its name and nothing else: avahi publishes only the host's address records, the base package owns an empty `/etc/avahi/services`, and the image build fails if a service record (ssh, sftp or any other) appears there.

## The first administrator

Two accounts exist on a running server, and they are different. The **host administrator** is an operating system account
in the `wheel` group; it signs in to Cockpit and SSH. The **product administrator** is the first account of the product
console on 8443. Each path below says how the host administrator comes to exist.

1. **The ISO.** Anaconda's Installation Summary asks for an administrator or a root password before it begins; the User
   Creation spoke makes a `wheel` member when "Make this user administrator" is set. The kickstart writes
   `host.administrator: installed` (`images/anaconda/server.ks`, header comment and `%post`). The product administrator is
   then made in the product console's first run with the setup token, which the host administrator reads with
   `sudo cat /var/lib/olivares-appliance/setup-token` (`layer/base/units/tty1-banner.txt`).
2. **A disk image with a seed.** The seed's `user-data` creates the account (a `wheel` member with an SSH key) and carries
   or accompanies the answers document; see "Carriers" below and `INSTALL.md`.
3. **A disk image with no seed.** The image is not left waiting. Its cloud-init configuration
   (`/etc/cloud/cloud.cfg.d/90-olivares-appliance.cfg`, written by `images/kiwi/config.sh`) tries the datasources NoCloud,
   ConfigDrive, OVF, VMware and then None, and `/etc/cloud/ds-identify.cfg` (`notfound=enabled`, same script) keeps
   cloud-init running when none of the others is found, so it reaches None; the None datasource carries default answers: the host is named `olivares`,
   network is DHCP, no management interface, no SSH key, `host.administrator: deferred`. First boot then starts the
   product, and `olivares-console-setup.service` puts the one-time setup token on tty1's login screen while the product has
   not used it and no account is in `wheel` (`layer/base/consolesetup.go`). The person at the console opens
   `https://ADDRESS:8443/setup`, enters the token and makes the product administrator. The first run then asks for that
   person's host account, a name and a password, for Cockpit and SSH (`web/src/app/pages/setup-host.tsx`).

How path 3 makes the host account, in order (`core/api/handlers_setup_host_admin.go`, `cmd/olivares/hostadmin.go`,
`layer/base/hostadmin.go`):

- The step needs the new product administrator's session and the setup token, which setup leaves unused for this step. The
  token is shown only on the machine's own console.
- The engine checks the account name (1 to 32 characters of `a-z`, `0-9`, `_` and `-`, starting with a letter or `_`, not
  a system account's name) and the password (12 to 256 characters of printable text, different from the name), hashes the
  password with SHA-512 crypt, and writes one request into `/run/olivares-host-admin` (made by
  `layer/base/units/olivares.service.d/51-host-admin.conf`).
- `olivares-host-admin.path` starts `olivares-host-admin.service`, a one-shot helper that runs as root in its own SELinux
  domain, `olivares_host_admin_t` (`appliance/selinux/README.md`). It checks the gate again from root's own files (the token
  against root's delivered copy, which must still be root's regular 0600 file of one link, and still unused, `wheel`
  empty, the path never used), runs `useradd --create-home --user-group --groups wheel` and `chpasswd --encrypted` with
  the hash on standard input, writes `/etc/olivares-appliance/host-admin.closed`, and removes the request last. If
  `chpasswd` fails it removes the account again, so the step can be retried.
- A stop of the helper before `useradd` runs nothing; once `useradd` has run, `chpasswd` (or that `userdel`) still runs to
  the end, so no account is left without a password: the unit's `KillMode=mixed` sends the stop's SIGTERM to the helper
  alone (`layer/base/units/olivares-host-admin.service`). Only the SIGKILL after the stop timeout (or one sent by hand)
  can still cut a run short.
- From then on the path is closed for good: the units' `ConditionPathExists=!` keeps them from starting and the engine
  answers `410 Gone`. While any account is in `wheel` (a seed, Anaconda, or an account an administrator made) the engine
  answers `409`.
- The product's system ledger records one `host.admin_created` event naming the product administrator who asked, when, and
  the account name; never the hash. A refusal or failure is in `journalctl -u olivares-host-admin`.
- The route exists only on an AlmaLinux appliance image: the engine reads `/etc/olivares-appliance/image` and answers `501`
  anywhere else (`cmd/olivares/hostadmin.go`, `applianceHostAdminSeam`). The helper ships in the RPM only
  (`packaging/nfpm/olivares-appliance-base.yaml`).

A machine first started with no network link refuses at first boot (`network_owner_unmeasured`) and runs again at the next
boot, so the login screen tells the person to restart once a cable is connected (`layer/base/units/tty1-banner.txt`). A
seed attached at a later boot is a new instance to cloud-init and writes that seed's answers in place of the defaults; first
boot then refuses the changed answers until `sudo appliance-firstboot reconcile` (see "First boot" below).

The setup token is shown on the machine's own screen, tty1, and never on a serial console: the images' kernel command
line names `ttyS0` (`images/kiwi/config.xml`), and a hypervisor, a console server or CI keeps what that port prints in a
log. agetty reads `/etc/issue.d` on every console it serves, so the token's screen is not there; only tty1's getty reads
it, after `/etc/issue.d` (`layer/base/units/getty@tty1.service.d/50-olivares-setup-token.conf`). The serial console
shows the banner, which says where the token is. Once the first administrator exists, `olivares-host-admin.service` runs
console-setup again (`OnSuccess=`), which removes the screen, and tty1's getty, run without `--noclear`, clears it. The
token grants nothing once used (`layer/base/consolesetup.go`).

## The product console on 443

`https://host/` opens the product console as well as `https://host:8443/`. On the AlmaLinux images firewalld's two
Olivares zones forward 443/tcp to this host's 8443 (`<forward-port port="443" protocol="tcp" to-port="8443"/>`).
The deb/rpm package and the container are not the appliance and stay on 8443.

Passkeys work only at the address declared as `product.public_console_url` (the product takes the one WebAuthn origin
from it, port included): with `https://host:8443` a passkey sign-in on `https://host/` fails the origin check, and with
`https://host` it fails on `:8443`. Password sign-in works on both ports. An install declares a name that can hold a
passkey, on 8443: `https://<host name>:8443` when the name set in Network & Host Name has a domain (DNS or IT gave it),
else its mDNS name `https://<host name>.local:8443` (`https://olivares-server.local:8443` when the name is left empty), which
avahi announces and the console banner gives; the disk images declare `https://olivares.local:8443`. A single-label
name such as `olivares` cannot be a passkey relying party. The server's own certificate also names the machine's
other names and addresses its authority covers, so `https://olivares:8443` and the LAN address the banner prints serve
password sign-in; there the console says that passkeys need the server's full name and links to it. The authority is
never replaced on its own (an address change, a new DHCP address or an upgrade keeps it): an install whose authority
does not cover `<host name>.local` serves its other names, and an administrator replaces the authority once in
Settings › Server address, after which each device trusts the server again from `/trust`. An older ISO declared `https://<host name>:9443`, the removed Appliance Console's port; the
upgrade of `olivares-appliance-base` (`appliance-firstboot migrate-console-address`) rewrites that address to `:8443` and
restarts the product, only when the drop-in still holds exactly what first boot wrote for this host's name and no other
file declares `OLIVARES_PUBLIC_URL`. The change is recorded as `console_address_migration` in
`appliance-firstboot status`; any other address is left as it is.

## One certificate authority

The product makes a local certificate authority at its first start and signs port 8443 with it.
`olivares-console-certificate.service` signs Cockpit's pair with the same authority, so a client that trusts the authority
trusts both ports. The leaf names localhost, the host's name, loopback and the addresses the machine has (`core/secure/tls.go`, `localTLSNames`). The pair is
`/etc/cockpit/ws-certs.d/50-olivares.cert` and `50-olivares.key`; cockpit-ws serves the last `*.cert` of that directory in
alphabetical order, so a pair the operator installs under a later name wins (`layer/base/consolecert.go`).
The same step writes the authority's SHA-256 fingerprint to `/run/olivares-console/ca.issue`, which agetty prints on
the login screen through `/etc/issue.d/olivares-ca.issue`, after the banner (and, on tty1, before the setup token).

- `olivares.service` wants the unit, so it runs at every start of the product, and a changed host name or address is
  re-issued from the same authority (`layer/base/units/olivares.service.d/50-console-certificate.conf`).
- `appliance-firstboot console-certificate` waits up to four minutes for the product's authority, makes none, and exits 0
  when the pair was issued or is current. A pair another authority signed under those names is left as it is; a certificate
  without its key is refused rather than replaced. A refusal fails only this unit, never the product.
- `olivares-cockpit-reload.path` watches the certificate and restarts a running Cockpit only when it changes
  (`layer/base/units/olivares-cockpit-reload.path` and `.service`).
- The authority's key belongs to the product account, so whoever reads it can forge a certificate for either port to a client
  that trusts the authority. An engine started with an operator's own `--tls-cert` makes no authority; the unit then finds
  none and Cockpit keeps whatever pair it has.

## Cockpit sessions in the ledger

On a server image the product's ledger records each Cockpit session opened and closed on the host: who, from which address
and when, as `host.cockpit.session.opened` and `host.cockpit.session.closed` in the system audit log. The acts done inside a
session stay in the journal, auditd, sudo and the tools' own logs and are not copied into the ledger
(`cmd/olivares/hostsessions.go`).

The source is the audit record that PAM writes for each session (`USER_START` and `USER_END` of `cockpit-session`,
stored by journald with `_TRANSPORT=audit`). journald collects the kernel's audit records only through
`systemd-journald-audit.socket`, which AlmaLinux leaves off, so both editions start it at `sockets.target` (the base
package's preset declares it, KIWI's `config.sh` links it and reads it back, the kickstarts add it); auditd keeps its
own log as before. The product's account cannot read the system journal, so a root helper in the base package,
`olivares-cockpit-sessions`, reads it with `journalctl` and answers on `/run/olivares-helpers/cockpit-sessions.sock`
(mode 0660, group `olivares`, at most two connections at a time, one helper process per connection). It answers the
engine's account in `olivares.service` alone. The engine asks every 30 seconds for the entries after the last journal
cursor it recorded. At most 60 sessions are written per cycle; the rest of a flood is counted in one
`host.cockpit.session.dropped` record. An entry recorded once is not recorded again after a restart
(`appliance/layer/hostsessions/hostsessions.go`, `appliance/cmd/olivares-cockpit-sessions/main.go`, the units
`olivares-cockpit-sessions.socket` and `olivares-cockpit-sessions@.service`).

## Edition

The image is Olivares AI Community and nothing else. `images/kiwi/config.sh` fails the build when the root holds
`olivares-business`, when `/usr/bin/olivares` does not report `"edition": "community"` in `version -o json`, or when a license
is installed (`/var/lib/olivares/license.key`). The channel's credential file cannot be in the root either: the check of
enabled repositories admits AlmaLinux's BaseOS and AppStream and the public `olivares` repository, and no other.

Olivares AI Engineer and Olivares AI Business are one licensed build; the license decides what it enables
(`cmd/olivares/cmd_upgrade.go`, `applyEditionFlag`). On the running server `olivares-edition.service` brings the installed
package to what the license earns (`appliance/layer/entitled/edition.go`, `Wanted`):

| State | The step |
| --- | --- |
| A license is installed and the entitled channel offers the feature suite, on the Olivares AI Community package | `dnf swap olivares 'olivares-business >= <installed version>'`, one transaction, with the public `olivares` repository left out for that one command; once it has succeeded, the step turns that repository off. |
| The same, and the channel offers only an older feature suite | Nothing, and the step asks again on its next run (exit 75). A helper of 1.0.5 or before has no version in its command: `olivares-appliance-selinux`, which comes with the Community release, conflicts with `olivares-business` older than 1.0.6, so dnf refuses. |
| A license is installed and the channel is not refreshed yet, or the license is expired | Nothing. The installed package stays. |
| No license, on the licensed package | The swap back: `olivares-business` for `olivares`, with the public `olivares` repository enabled and the entitled repositories left out for that one command. |

`olivares-entitled-repo.timer` starts the refresh and the edition step two minutes after boot and every six hours;
`olivares-entitled-repo.path` starts them when the product replaces its notification file after a license is installed or
removed (`layer/entitled/units/`, `cmd/olivares-entitled-repo/main.go`). The base package gives both units its preset
(`layer/base/almalinux/10-olivares-appliance.preset` enables them) once per host: on its first installation, and on the first
upgrade of a server installed before that step, as Server 1.0.0, which shipped both disabled. It starts neither: they start at
the next boot, or with `sudo systemctl start olivares-entitled-repo.path olivares-entitled-repo.timer`. A unit disabled after
that stays disabled (`layer/base/package/postinstall.sh`). Before a swap that the channel offers, the step
takes a read-only snapshot of `/var/lib/olivares`, and the data, configuration and keys stay with both packages
(`docs/UPGRADE-AND-ROLLBACK.md`, the paragraph on the appliance). Every decision is one line in the journal of
`olivares-edition.service`.

**Which repository updates the host.** The installed package determines which Olivares AI repository supplies updates. The image ships the public one,
`olivares` in `/etc/yum.repos.d/olivares.repo`, enabled and pointing at the product's public package address, with
`skip_if_unavailable=1` (this repository only: while it cannot be read, `dnf upgrade` skips it and still applies the OS
updates; `olivares doctor` says it is unreachable), `gpgcheck=1`, `repo_gpgcheck=1` and the key
`/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository`; `config.sh` reads each line back and fails the build without it. That key is the image's channel's, never the key the build's delivery was signed with: the KIWI and Anaconda builds take the channel (`release` or `rc-test`) and its public key (`images/kiwi/channel-keys/`), and `images/kiwi/channel_key.py` refuses a file that holds any key other than the ones `images/kiwi/package-repository-key.json` pins for that channel, one key too many or too few, or no key. The release channel's file holds the release key alone; the rc-test channel's holds its rehearsal repository key and the RC-TEST package key its publisher signs the entitled rpms with, since dnf checks a package against the keys of its repository's `gpgkey` file. A Community Server has no license and no entitled channel, so
`olivares-appliance-update.service` is skipped there and `sudo dnf upgrade` or Cockpit's software-updates page reads the
Olivares AI updates from this repository. Refreshing the entitled channel writes the channel's own file; the edition step turns `olivares`
off by changing its `enabled=` line and nothing else once `olivares-business` is installed, so a licensed host still on Community keeps it, also while the entitled channel cannot be read or renewed (a package both offer in one version comes from the entitled channel, whose `cost=` is the lower one); removing the license, once no swap is left to run, removes the channel's file and turns it on again.
`olivares.repo` is a `%config(noreplace)` file, so a package upgrade keeps either state
(`layer/base/almalinux/olivares.repo`, `appliance/layer/entitled/entitled.go`, `SetPublic`,
`appliance/cmd/olivares-entitled-repo/main.go`).

**A channel is one thing.** The channel's key, its product repository and its licensing service travel together:
`channel_routes` in `images/kiwi/package-repository-key.json` names, for each channel, the repository file the image's
`olivares.repo` holds and the licensing origin, `channel_key.py` refuses a build whose key, repository and origin disagree,
and `images/kiwi/channel_route.sh` holds the installed system to the build's record (KIWI's `config.sh` and both
kickstarts' `%post` run it and fail the build or the install otherwise).

| Channel | `olivares.repo` | Trusted key | Licensing endpoint |
| --- | --- | --- | --- |
| `release` | the public repository above, `https://packages.olivares.ai/stable/rpm/x86_64`, enabled | production, `AE27B5B818C9BCFE485B4D8B155E5EC6550A6EF8` | none written: the product's default, `https://licenses.olivares.ai` |
| `rc-test` | `images/kiwi/channel-repos/rc-test.repo`: `https://licenses-sandbox.olivares.ai/dnf/v1/`, disabled | rehearsal, `26CC3DEBB937AA6C3576087E99FB18A1B60F80BC` | `/etc/olivares-appliance/licensing-endpoint` holds `https://licenses-sandbox.olivares.ai` |

An `rc-test` image's updates arrive through the entitled channel only: the sandbox serves its packages to an entitled
deployment and nothing without a credential, so its `olivares.repo` stays disabled (both signature checks and
`skip_if_unavailable=1` stay on, so a licence removal that turns it on never breaks `dnf`). Run
`olivares license connect start`; once the licence is installed, the entitled channel's file names the same origin.

**The licensing endpoint file.** `/etc/olivares-appliance/licensing-endpoint` names the licensing service origin a first
`olivares license connect` (a data directory with no recorded origin, run without `--endpoint`) and
`olivares upgrade --enterprise` without `--endpoint` reach. `--endpoint` wins over it, and so does the origin a data
directory recorded at its first connect. With no file, which is every install other than a candidate image, the origin
is `https://licenses.olivares.ai`. The file is read only when it is a regular file (not a symlink) owned by root and
not writable by its group or others, holding exactly one origin, `https://host` or `https://host:port`, and one
optional newline: no path, query, user information or other whitespace. Any other file is refused in one line naming
it; it is never ignored, and the command never falls back to the default. `license connect` reports the origin it uses
as `endpoint` and where it came from as `endpoint_source`: `flag`, `stored`, `environment`, `image-file` or `default`.

For a license, the command is `olivares license install`; the product's own switch for other installs is
`olivares upgrade --edition engineer|business` (`cmd/olivares/editionswitch.go`). Each product edition holds a distinct
set of capabilities: Olivares AI Community includes chat, providers, sessions, a terminal, files, changes and Git.
Olivares AI Engineer adds tools for a small team. Olivares AI Business adds company-wide capabilities. No edition limits the number of people.

## Updates

- **Operating system.** The base package installs `dnf-automatic`'s install timer as enabled, with
  `/etc/dnf/olivares-automatic.conf`: security advisories only (`upgrade_type = security`), applied, with a reboot when
  needed, once a night in a window that starts at 03:00 and runs up to 30 minutes later, with `Persistent=false`. Packages
  named `olivares*` are excluded from it (`excludepkgs`), so it never applies a product release
  (`layer/base/almalinux/olivares-automatic.conf`, `10-olivares-window.conf`, `10-olivares-appliance.preset`).
- **Olivares AI packages, with a license.** `olivares-appliance-update.service` runs `olivares-entitled-repo update`. It
  acts only when a license is installed (`/var/lib/olivares/license.key`, or one `/etc/olivares/olivares.env` names), as the
  edition step reads it: without one it says so in its journal and ends without a failure. When the channel offers a newer package, it stops the product,
  takes a read-only snapshot of `/var/lib/olivares`, keeps the packages it replaces beside the snapshot, upgrades, and
  starts the product again if it was running; with the data volume 95% full or more it refuses before the package
  manager starts. `olivares-appliance-rollback.service` returns the product to the snapshot and the kept packages
  (`appliance/cmd/olivares-entitled-repo/main.go`, `docs/UPGRADE-AND-ROLLBACK.md`).
- **Olivares AI packages, with no license.** The public repository is the update route: `sudo dnf upgrade`, or Cockpit's
  software-updates page. The read-only volume snapshot of the licensed update is not taken on this route (`docs/UPGRADE-AND-ROLLBACK.md`).
- **Cockpit** shows the host's updates through PackageKit (`cockpit-packagekit`).

## The answers tool

The offline answers tool validates one document and describes the work a first boot would do. It does not install or
configure the machine. A valid plan has `state: planned` and `executable: false` (`answers/answers.go`).

```sh
task appliance:build:answers
bin/appliance-answers validate --input appliance/answers/testdata/cloud-init.json
bin/appliance-answers plan --input appliance/answers/testdata/cloud-init.json
cat appliance/answers/testdata/cloud-init.json | bin/appliance-answers plan --input -
```

In this repository run a task as `task -d . -t appliance/Taskfile.yml appliance:build:answers`. Exactly one input, a file
or `-` for stdin, is accepted. Exit 0 means valid answers or an emitted plan, 1 means refused answers, 2 means a usage,
input or output failure; output goes to stdout and diagnostics to stderr (`cmd/appliance-answers/main.go`,
`appliance/Taskfile.yml`).

### Document contract

Unknown fields, duplicate object keys, nulls, wrong types and extra JSON documents fail. Input must be UTF-8 and at most
64 KiB, nested at most eight levels, with arrays of at most sixteen entries (`answers/decode.go`). Diagnostics name a
schema path and a reason, never the submitted value.

| Path | Accepted values and meaning (`answers/validate.go`) |
| --- | --- |
| `schema_version` | `appliance-answers/v1` only. |
| `source` | One of `file`, `nocloud`, `guestinfo`, `systemd-credential`, `local-assistant`: asserted provenance, not discovery. |
| `host.owner` | `cloud-init`, or `local` for an install with no cloud-init seed (the Anaconda ISO). `local` needs `source: file` and no SSH keys. First boot then verifies the hostname, UTC and NetworkManager itself, refuses a cloud-init that can run at boot, and writes nothing under `/etc/cloud` (`layer/base/adapters.go`, `layer/base/handoff.go`). |
| `host.hostname` | A complete static kernel hostname of at most 64 ASCII bytes, with DNS-shaped labels. No localhost, no all-digit final label. Lowercased in the plan. |
| `host.network.mode` | `dhcp`, or `static` with `interfaces` (see "Static network" below). |
| `host.time.timezone` | `UTC` only. |
| `host.time.servers` | 1 to 8 unique DNS names or unicast IP addresses. |
| `host.administrator` | Optional, and only in a document labeled `source: file`. `installed`: the installer made the administrator. `deferred`: no host administrator exists yet and no SSH key is given. |
| `host.ssh_authorized_keys` | 1 to 16 unique `ssh-ed25519` public keys, or none when `host.administrator` is present or `host.owner` is `local`. Always none when `host.owner` is `local`. Options, comments, other algorithms and private keys are refused. With cloud-init, first boot verifies that each key is authorized for root or an account under `/home` (`layer/base/adapters.go`). |
| `product.storage_profile` | `single-node-prod`, the SQLite profile. |
| `product.public_console_url` | An HTTPS origin: DNS name or unicast IP, optional port, optional trailing slash. First boot writes it as `OLIVARES_PUBLIC_URL` into the drop-in `/etc/systemd/system/olivares.service.d/50-olivares-appliance.conf`, and the product derives its public address and passkey origin from it (`layer/base/adapters.go`, `cmd/olivares/publicaddr.go`). |
| `product.update_channel` | `stable`, `security` or `lts`. |
| `product.node_role` | `control` only. |
| `host.management_interfaces` | Optional. The interfaces bound to the management zone; see "The management zone" above and `CONTEXT.md`. |
| `portal.enabled`, `portal.listen` | Optional, kept so an older answers file boots. When present, they gate `host.management_interfaces` as "The management zone" describes. |

Only public settings are accepted; passwords, tokens, private keys and literal DSNs have no field. An error returns no
usable plan.

### Static network

Optional `dns.servers` and `dns.search` and, with `"mode":"static"`, `interfaces` (`answers/network.go`):

```json
{"mode":"static","interfaces":[{"name":"ens4","ipv4":{"addresses":["192.0.2.10/24"],"gateway":"192.0.2.1"},"ipv6":{"addresses":["2001:db8::10/64"]}}],"dns":{"servers":["192.0.2.53"],"search":["example.test"]}}
```

Each interface has one or both address families with explicit CIDR addresses and an optional gateway. Duplicate names or
addresses, wrong families, loopback and unspecified addresses are refused. First boot verifies these settings against
cloud-init's NetworkManager output, so supply matching cloud-init network configuration, such as a NoCloud seed's
`network-config`: an answers file or systemd credential alone cannot configure static networking
(`layer/base/adapters.go`).

### Plan contract

`appliance-plan/v1` holds the normalized answers and these ordered operations, each `pending` (`answers/answers.go`):

| Owner | Action |
| --- | --- |
| `cloud-init` | `wait-for-completion`, `verify-host-settings` |
| `olivares` | `verify-host-settings` (with `host.owner` `local`, in place of the two cloud-init rows), `generate-product-config`, `initialize-storage` |

Canonical JSON has a fixed object order and a terminal newline. Go callers use `answers.Build(io.Reader)` followed by
`Plan.JSON()`; `task appliance:test:answers` runs the module's tests.

## First boot

### The base package

`olivares-appliance-base` is the layer every appliance recipe installs beside the product package
(`packaging/nfpm/olivares-appliance-base.yaml`). It installs `/usr/bin/appliance-firstboot` and
`/usr/bin/appliance-answers`, the units `olivares-appliance-firstboot.service`, `olivares-appliance-readiness.service` and
`olivares-console-certificate.service`, the login screen text, the state directory `/var/lib/olivares-appliance`, the
firewalld zones, the host-administrator helper, the Cockpit sessions helper, the native PAM worker
(`olivares-native-pam`, which checks the password when a product account is bound to an OS account with
`olivares auth os-account`), the Cockpit certificate watch, the entitled
channel's command and units, and the AlmaLinux image's update configuration and its public package repository file. It recommends `olivares`, `cloud-init` and `openssh-server`. Installing it
enables the first-boot unit and starts nothing (`layer/base/package/postinstall.sh`). Build and test with
`task appliance:build:firstboot`, `task appliance:package:base` and `task appliance:test:base`
(`appliance/Taskfile.yml`).

### Carriers

First boot reads one answers document from these carriers and refuses, naming them, when present carriers disagree:

| Carrier | Where the document is |
| --- | --- |
| `nocloud` | `/etc/olivares-appliance/carriers/nocloud.json`, written by cloud-init from the seed's `write_files`. The fixture `answers/carriers/testdata/nocloud/user-data` also sets `fqdn` and `prefer_fqdn_over_hostname` so the kernel hostname is the complete `host.hostname`. |
| `guestinfo` | The property `olivares-appliance-answers`, base64, of the OVF environment in `guestinfo.ovfEnv`, read with `vmtoolsd --cmd`. The OVA declares the property (`images/formats/ova/envelope-template.xml`). |
| `systemd-credential` | The credential `olivares.appliance.answers`, imported by the unit from the system credentials (SMBIOS type 11, `systemd.set_credential=` or a container manager). |
| `file` | `/etc/olivares-appliance/answers.json`, written by an operator or the installer. |

Carriers are compared by the answers module's canonical plan without the `source` label, so formatting does not matter and
any difference in an answer refuses. Writing one carrier name to `/etc/olivares-appliance/carrier` selects it explicitly.
Every carrier input must be a regular file owned by root and not writable by group or others; links are refused
(`answers/carriers/`).

### Stages and status

`appliance-firstboot apply` runs these stages under a lock in the state directory: `validate`, `prepare-identity`,
`verify-host-settings`, `hand-over-host-settings`, `generate-product-config`, `initialize-storage`,
`prepare-setup-delivery`, `verify-firewall`, `start-services` and `measure-readiness` (`layer/base/machine.go`, `Stages`).
Each completed stage is recorded atomically in `/var/lib/olivares-appliance/state.json`; a later run compares the recorded
effect with the host instead of repeating it.

- With `cloud-init` as host owner, first boot waits for cloud-init and verifies the hostname, UTC, the authorized SSH keys
  and its error-free completion; with `local` it verifies the hostname, UTC and NetworkManager's persistent profiles and
  refuses an enabled cloud-init. It never applies host settings (`layer/base/adapters.go`).
- `generate-product-config` uses the product's own `config generate`; the public console address goes to a drop-in the
  appliance owns.
- `initialize-storage` records the data directory's owner and mode; the product's first start creates the store, and
  readiness measures it.
- `verify-firewall` reads that `firewalld.service` is enabled and active and that `nftables.service` is neither, binds
  the management interfaces (above) and refuses otherwise. The product is not started until the setup-token delivery
  and the firewall are measured. When it refuses, its recorded reason names the check that failed (the state file and
  `journalctl -u olivares-appliance-firstboot.service`); `systemctl status firewalld.service` shows the daemon.
- Ready means the product's `/readyz` answers ok over this instance's certificate, and its store and identity files exist
  (`olivares-appliance-readiness.service`).

`sudo appliance-firstboot status` prints the record and exits 0 when ready, 1 when refused and 2 when pending, applying or
unrecorded. `sudo appliance-firstboot reconcile` is the recovery before the product starts: it forgets the recorded stages
that depend on the answers, and `sudo systemctl start olivares-appliance-firstboot.service` runs them again. Once the
product may have started, reconcile refuses and changes nothing. `appliance-firstboot plan` prints the plan of the document
the carriers deliver, and `appliance-firstboot check-template ROOT` names every instance identity under an image root
(`cmd/appliance-firstboot/main.go`, `layer/base/machine.go`).

## The image recipe

`appliance/images` is one KIWI description with a profile per image profile (`kiwi/config.xml`), and the formats assembled
from the disk it produces (`formats/`). `appliance/test` is the boot side of the same recipe.

| Image profile | What it is |
| --- | --- |
| Server (`almalinux10-server-amd64`, the default) | The appliance administered over SSH and Cockpit, with no graphical desktop; tty1 is `getty`. |
| Desktop (`almalinux10-desktop-amd64`) | The server profile plus GNOME Shell with GDM on the graphical target, Firefox, Ptyxis and Nautilus; `config.sh` enables `gdm` and `sshd`, whose stock configuration serves SFTP (`kiwi/config.sh`). |

The build selects one with `EDITION` (`appliance/Taskfile.yml`); with none it builds profile `almalinux10-server-amd64`.

- **Formats.** Each profile is delivered as an ISO, a qcow2 disk and an OVA (`formats/formats.json`). `FORMAT=all` is the one
  transaction `task appliance:build` runs; any other value is refused (`appliance/Taskfile.yml`). The qcow2 and the OVA are
  the same 12 GB disk (`kiwi/config.xml`, `size`); the OVA is a stream-optimized VMDK with an OVF envelope that asks for 2
  CPUs, 4096 MiB of memory, UEFI with Secure Boot, and carries the `olivares-appliance-answers` property
  (`formats/ova.sh`, `formats/ova/envelope-template.xml`).
- **A second ISO.** `images/anaconda/build.sh` makes an interactive Anaconda installer from AlmaLinux's boot ISO with the
  BaseOS, AppStream and signed Olivares AI repositories added to the medium (`mkksiso --add`); `server.ks` and `desktop.ks`
  read all three from `file:///run/install/repo`. This is the ISO whose first administrator comes from Anaconda's
  User Creation spoke. The KIWI ISO (`formats/iso.sh`) installs the same disk image and asks for the disk and a
  confirmation of its erasure.
- **Packages.** The description takes packages from AlmaLinux's BaseOS and AppStream trees pinned in
  `kiwi/almalinux-repositories.json` and from two repositories the build stages locally (the product's packages, and one
  that holds the dracut package and Docker's RPMs), and from nowhere else (`kiwi/config.xml`, the `olivares-appliance-rpms`
  and `olivares-appliance-build` repositories); `config.sh` turns
  off `crb` and `extras` and fails the build when the enabled repositories are not exactly BaseOS, AppStream and the public
  `olivares` repository.
- **The image is a template.** `config.sh` empties `/etc/machine-id`, removes the SSH host keys and the cloud-init instance
  state, and ends by running the layer's own template check.
- **Kernel command line.** The disk images use `net.ifnames=0` (interfaces are named `eth0`, `eth1`) and put the console on
  tty0 and `ttyS0` at 115200 baud (`kiwi/config.xml`). The Anaconda ISO's installed system sets `console=ttyS0,115200n8`
  and does not set `net.ifnames=0` (`images/anaconda/server.ks`), so its interfaces keep AlmaLinux's names.
- **CPU.** The AlmaLinux 10 base has an x86-64-v3 baseline (`kiwi/config.xml`), so a virtual machine needs a CPU model that
  exposes it; the boot test gives guests the host's CPU (`test/lib/cpu-model.sh`).
- **Container runtime.** Container sessions run under the engine user's rootless Podman (`session-image.sh`, run by
  `config.sh`, builds the session image into a throwaway store and saves it as `/usr/lib/olivares/session-image.tar`). Docker
  ships for an administrator's own containers, such as the optional apps whose Compose files are in `docs/compose/`
  (Nginx Proxy Manager and Cloudflare Tunnel; the product does not run them): its four RPMs are pinned by hash in `images/toolchain/almalinux10/input-lock.json`
  (`container_runtime`), `config.sh` writes `/etc/docker/daemon.json` with `"selinux-enabled": true`, and the docker zone
  above keeps containers away from Cockpit.
- **Builder.** The AlmaLinux builder is `images/toolchain/almalinux10` (see its [README](images/toolchain/almalinux10/README.md)).
  `images/toolchain` holds the builder of the `debian13-server-amd64` profile, which does not ship (see its
  [README](images/toolchain/README.md)).

```sh
# One qualification transaction of one image profile; needs the signed RPM repository in PACKAGE_DIR.
task appliance:build ACCELERATOR=kvm EVIDENCE="$RUNNER_TEMP/appliance-attempt" FORMAT=all
task appliance:build ACCELERATOR=kvm EVIDENCE="$RUNNER_TEMP/appliance-attempt" EDITION=desktop FORMAT=all
# Boot supplied artifacts through the guest battery.
task appliance:boot ACCELERATOR=kvm
```

An image build needs a container runtime and privileges, so neither target is a push gate (`appliance/Taskfile.yml`).

## The boot battery

`appliance/test/boot-battery.sh ARTIFACTS EVIDENCE` is the acceptance oracle: an appliance that does not reach
`multi-user.target` and show its console label on the serial console has not booted. It runs four cases on amd64: `bios`,
`uefi`, `uefi-secureboot` (OVMF with the Microsoft keys enrolled) and `iso-install` (the installer medium, unattended, then
the disk it wrote). It exits 2 rather than passing when it cannot measure, for example with an explicit KVM choice and no
`/dev/kvm`. `appliance/test/nocloud-probe.sh` boots the disk from a NoCloud seed and asserts the first-boot record, then,
once the engine has read the Cockpit sessions helper once, that no unit failed and that the boot holds no SELinux denial
outside `selinux/expected-denials.tsv` in any domain (`test/lib/guest-health.sh`, with the Anaconda check's matcher), and
`appliance/test/battery-selftest.sh` checks what both promise before booting anything
(`test/boot-battery.sh`, header and `--list-cases`; `test/nocloud-probe.sh`; `test/battery-selftest.sh`).

`appliance/test/test_anaconda.py` holds tests of the kickstarts. Nothing in this directory shows that a particular image
boots: that is what the battery is for, run on the image.

## SELinux

The appliance runs with SELinux enforcing and the targeted policy. [selinux/README.md](selinux/README.md) describes the
policy module `olivares`, its tables and how to change a rule.
