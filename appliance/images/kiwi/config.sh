#!/bin/bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# config.sh — what KIWI NG runs inside the image root once the packages are installed.
#
# It is deliberately short, and what is NOT here is the point. First boot, the console label,
# the firewall's zones, the product's configuration and every instance identity belong to the
# appliance layer, which is installed as a package and enables itself. A recipe
# script that did any of that would be untestable without building 2 GB, and it would never
# reach an appliance that is already installed.
#
# What belongs here is the image's own state: a machine that has never booted. The last thing
# it does is ask the layer's own gate whether this root is still a template, and a root that
# carries an identity fails the build here rather than being cloned into every instance.
set -euxo pipefail

# KIWI NG's build environment, if this runs under KIWI (both files are KIWI's own).
test -f /.kconfig && . /.kconfig
test -f /.profile && . /.profile

# --- the base -------------------------------------------------------------------------------
# One description, one profile per base and edition (config.xml). KIWI names the profiles this
# build takes, comma-separated, in kiwi_profiles (system/profile.py :359-363); a root of no
# known profile stops here.
edition=none
case ",${kiwi_profiles:-}," in
  *,almalinux10-server-amd64,*) base=almalinux10; edition=server ;;
  *,almalinux10-desktop-amd64,*) base=almalinux10; edition=desktop ;;
  *,debian13-server-amd64,*) base=debian13; edition=server ;;
  *) printf 'config.sh: no base profile in kiwi_profiles=%s\n' "${kiwi_profiles:-}" >&2; exit 1 ;;
esac

# The neutral image declaration is independent of the service-account split
# contract. It enables appliance defaults.
# Shipping profiles carry the declaration in their own overlay; normalize its
# custody here because the image owns this metadata, never an instance secret.
if [ "$base" = almalinux10 ]; then
  install -d -m 0755 -o 0 -g 0 /etc/olivares-appliance
  marker=/etc/olivares-appliance/image
  grep -qx "almalinux10-${edition}-amd64" "$marker"
  chown 0:0 "$marker"
  chmod 0644 "$marker"
fi

# The read-back of an enablement link the recipe makes (the recipe runs no service-manager command); used below.
want_link() {  # LINK TARGET
  link=$(readlink "$1" 2>/dev/null || true)
  if [ "$link" != "$2" ]; then
    printf 'config.sh: %s is not the symlink to %s the image enables\n' "$1" "$2" >&2
    exit 1
  fi
}

# --- SELinux (AlmaLinux) -------------------------------------------------------------------------
# Enforcing with the targeted policy, and no other path. selinux-policy writes
# /etc/selinux/config from a scriptlet, so the mode the appliance relies on is written here and
# checked. KIWI labels the root after this script only when the policy's file_contexts exists and
# setfiles is installed, and otherwise just warns (system/setup.py :633-645): such a root fails here.
if [ "$base" = almalinux10 ]; then
  cat > /etc/selinux/config <<'SELINUX'
# Olivares appliance: SELinux enforcing with the targeted policy (the recipe's config.sh).
SELINUX=enforcing
SELINUXTYPE=targeted
SELINUX
  grep -qx 'SELINUX=enforcing' /etc/selinux/config
  test -s /etc/selinux/targeted/contexts/files/file_contexts
  command -v setfiles
fi

# --- the update interface (AlmaLinux) ---------------------------------------------------------
# AlmaLinux security updates apply by default, with dnf-automatic's own install timer: the preset enables it and the link
# the service manager's enable operation would create is made here (the recipe runs no service-manager command) and read
# back. The other three timers stay disabled, and no enablement link may exist for any of them. The overlay's
# /etc/dnf/olivares-automatic.conf (the base package's; the service drop-in names it) takes security advisories only, applies them and leaves the Olivares packages out (excludepkgs
# in its [base]: a product release stays the administrator's act, whatever advisory the entitled channel may carry for
# it), and its timer drop-in is the reboot window; each is read back, so a root that lost one fails the build rather than
# updating everything, nothing, the product, or at the stock 6:00. Our key and repository
# file are in place; and installonly_limit is dnf.conf's own 3, the only place DNF 4 reads it from (dnf.conf(5) has no
# drop-in directory for the main section), so the build fails if a dnf-data update ever changes it.
if [ "$base" = almalinux10 ]; then
  for unit in dnf-automatic.timer dnf-automatic-download.timer dnf-automatic-notifyonly.timer; do
    if [ -e "/etc/systemd/system/timers.target.wants/$unit" ] || [ -L "/etc/systemd/system/timers.target.wants/$unit" ]; then
      printf 'config.sh: %s is enabled; only dnf-automatic-install.timer is\n' "$unit" >&2
      exit 1
    fi
    grep -qx "disable $unit" /usr/lib/systemd/system-preset/10-olivares-appliance.preset
  done
  grep -qx 'enable dnf-automatic-install.timer' /usr/lib/systemd/system-preset/10-olivares-appliance.preset || {
    printf 'config.sh: the preset does not enable dnf-automatic-install.timer\n' >&2; exit 1; }
  mkdir -p /etc/systemd/system/timers.target.wants
  ln -sfn /usr/lib/systemd/system/dnf-automatic-install.timer /etc/systemd/system/timers.target.wants/dnf-automatic-install.timer
  want_link /etc/systemd/system/timers.target.wants/dnf-automatic-install.timer /usr/lib/systemd/system/dnf-automatic-install.timer
  grep -qx 'enable olivares-entitled-repo.path' /usr/lib/systemd/system-preset/10-olivares-appliance.preset || {
    printf 'config.sh: the preset does not enable olivares-entitled-repo.path\n' >&2; exit 1; }
  grep -qx 'enable olivares-entitled-repo.timer' /usr/lib/systemd/system-preset/10-olivares-appliance.preset || {
    printf 'config.sh: the preset does not enable olivares-entitled-repo.timer\n' >&2; exit 1; }
  mkdir -p /etc/systemd/system/multi-user.target.wants
  ln -sfn /usr/lib/systemd/system/olivares-entitled-repo.path /etc/systemd/system/multi-user.target.wants/olivares-entitled-repo.path
  ln -sfn /usr/lib/systemd/system/olivares-entitled-repo.timer /etc/systemd/system/timers.target.wants/olivares-entitled-repo.timer
  want_link /etc/systemd/system/multi-user.target.wants/olivares-entitled-repo.path /usr/lib/systemd/system/olivares-entitled-repo.path
  want_link /etc/systemd/system/timers.target.wants/olivares-entitled-repo.timer /usr/lib/systemd/system/olivares-entitled-repo.timer
  for line in 'upgrade_type = security' 'download_updates = yes' 'apply_updates = yes' 'reboot = when-needed' 'emit_via = stdio' 'excludepkgs = olivares*'; do
    grep -Fqx "$line" /etc/dnf/olivares-automatic.conf || {
      printf 'config.sh: /etc/dnf/olivares-automatic.conf lacks the line "%s"\n' "$line" >&2; exit 1; }
  done
  grep -Eqx 'ExecStart=/usr/bin/dnf-automatic [^ ]*olivares-automatic\.conf --timer --installupdates' \
    /usr/lib/systemd/system/dnf-automatic-install.service.d/10-olivares.conf || {
    printf 'config.sh: dnf-automatic-install.service does not run with /etc/dnf/olivares-automatic.conf\n' >&2; exit 1; }
  # The empty OnCalendar= clears the stock 6:00, so the window is the one calendar. The stock timer is itself
  # Persistent=true (measured under the service manager: dropping the line from the drop-in leaves Persistent=yes), which
  # would make up a missed night at boot with a reboot outside the window: the drop-in says false, and never true.
  window=/usr/lib/systemd/system/dnf-automatic-install.timer.d/10-olivares-window.conf
  for line in 'OnCalendar=' 'OnCalendar=*-*-* 03:00' 'RandomizedDelaySec=30min' 'Persistent=false'; do
    grep -Fqx "$line" "$window" || {
      printf 'config.sh: %s lacks the line "%s"\n' "$window" "$line" >&2; exit 1; }
  done
  if grep -q '^Persistent=true' "$window"; then
    printf 'config.sh: %s sets Persistent=true: a missed night would be made up at boot, outside the window\n' "$window" >&2; exit 1
  fi
  grep -qx 'installonly_limit=3' /etc/dnf/dnf.conf
  grep -qx 'gpgcheck=1' /etc/dnf/dnf.conf
  # The image is its channel's: build.sh checked the key, the repository file and the licensing origin together
  # (channel_key.py) and recorded them; channel_route.sh, the check the installer's kickstarts run too, holds the root to
  # the record. The trusted key is the recorded bytes. The release channel's image is a Community Server whose Olivares
  # update route is the public repository: olivares.repo is on, with both signature checks, the public address and the
  # shipped key, and no licensing endpoint is named. A candidate channel's (rc-test) names its own repository under its
  # licensing service, off, since that channel serves its packages to an entitled deployment only, and names that service
  # in /etc/olivares-appliance/licensing-endpoint for a first `olivares license connect`. A licence turns the public
  # repository off at run time; the image does not. skip_if_unavailable=1 keeps an unreadable repository from failing the
  # OS updates (dnf.conf has False). The record and the check leave with the build records below.
  for routed in /etc/yum.repos.d/olivares.repo /etc/olivares-appliance/licensing-endpoint; do
    if [ -f "$routed" ] && ! [ -L "$routed" ]; then
      chown 0:0 "$routed"
    fi
  done
  [ -f /var/lib/olivares-appliance-build/channel-route.sh ] || {
    printf 'config.sh: no channel check: build.sh stages channel_route.sh with the channel key record\n' >&2; exit 1; }
  bash /var/lib/olivares-appliance-build/channel-route.sh check /etc /var/lib/olivares-appliance-build/channel-key || {
    printf 'config.sh: the image is not its channel'"'"'s (channel key record, olivares.repo, licensing endpoint)\n' >&2; exit 1; }
fi

# --- the build repository's keys (AlmaLinux) -----------------------------------------------------
# The key build.sh made for the in-build dracut RPM signs nothing else, and its secret half is gone; Docker's release key
# signs Docker's four RPMs, which the build repository holds as the lock pins them. dnf may have imported the public half of
# both into this root's rpm keyring when it installed those RPMs, and a key in that keyring is trusted for any package any
# channel offers: an old Docker-signed RPM served by the entitled channel would pass. Both leave the image here, by the
# fingerprints build.sh recorded in the overlay (one per line: per-build-key.fingerprint, vendor-keys.fingerprint), and a
# root whose keyring still lists one fails. rpm 4.19.1 names an imported key gpg-pubkey-<key ID>-<time>, the key ID being
# the last 8 hex digits of the fingerprint (%{VERSION} of that package), and rpmkeys(8) --delete takes the key ID.
if [ "$base" = almalinux10 ]; then
  records=/var/lib/olivares-appliance-build
  fingerprints=()
  for record in "$records/per-build-key.fingerprint" "$records/vendor-keys.fingerprint"; do
    if ! [ -s "$record" ]; then
      printf 'config.sh: %s does not name the build repository keys\n' "$record" >&2
      exit 1
    fi
    while IFS= read -r fingerprint || [ -n "$fingerprint" ]; do
      if ! [[ $fingerprint =~ ^[0-9A-F]{40}$ ]]; then
        printf 'config.sh: %s names a key that is not a fingerprint (%s)\n' "$record" "$fingerprint" >&2
        exit 1
      fi
      fingerprints+=("$fingerprint")
    done < "$record"
  done
  # Each rpm query is its own assignment, so a failing rpm fails the build (errexit does not reach a command
  # substitution inside a for list or a test). The AlmaLinux 10 key (key ID c2a1e572, almalinux-repositories.json) must
  # still be listed afterwards: it proves the listing worked and that only the build repository's keys left.
  installed_keys() { rpm -qa 'gpg-pubkey*' --qf '%{VERSION}\n'; }
  keys=$(installed_keys)
  for fingerprint in "${fingerprints[@]}"; do
    for key in $(awk -v key="${fingerprint: -8}" 'toupper($1) == key { print $1 }' <<<"$keys"); do
      rpmkeys --delete "$key"
    done
  done
  keys=$(installed_keys)
  for fingerprint in "${fingerprints[@]}"; do
    if [ -n "$(awk -v key="${fingerprint: -8}" 'toupper($1) == key { print $1 }' <<<"$keys")" ]; then
      printf 'config.sh: the build repository key %s is still in the rpm keyring\n' "$fingerprint" >&2
      exit 1
    fi
  done
  if ! grep -qix 'c2a1e572' <<<"$keys"; then
    printf 'config.sh: the AlmaLinux 10 key is not in the rpm keyring after the build repository keys left it\n' >&2
    exit 1
  fi
  rm -rf "$records"
fi

# --- the enabled repositories (AlmaLinux) -----------------------------------------------------
# almalinux-repos 10.3 (10.3-15.el10, its payload read 2026-11-16) enables baseos, appstream, crb and extras by default;
# its other files (highavailability, nfv, rt, sap, saphana) enable nothing. The image's trust chain and its package set
# name BaseOS and AppStream alone, so crb and extras are turned off in the package's own files, %config(noreplace) files
# that an update keeps. Then the enabled repositories must be exactly those two and ours: the public product repository
# is the Community Server's update route, and olivares-entitled-repo writes the entitled channel's file at run time,
# once a licence is installed, and turns ours off (dnf enables a section that says nothing).
if [ "$base" = almalinux10 ]; then
  for repo in crb extras; do
    file=/etc/yum.repos.d/almalinux-$repo.repo
    if [ -f "$file" ]; then
      sed -i "/^\[$repo\]\$/,/^\[/ s/^[[:space:]]*enabled[[:space:]]*=.*\$/enabled=0/" "$file"
    fi
  done
  # libdnf reads repository sections from reposdir (/etc/yum.repos.d, /etc/yum/repos.d and /etc/distro.repos.d) and from
  # dnf.conf itself, and takes 1, yes, true and enabled as true (a section that says nothing is enabled).
  repo_files=()
  for file in /etc/yum.repos.d/*.repo /etc/yum/repos.d/*.repo /etc/distro.repos.d/*.repo /etc/dnf/dnf.conf; do
    if [ -e "$file" ]; then repo_files+=("$file"); fi
  done
  enabled=$(awk '
    FNR == 1 { section = "" }
    /^[[:space:]]*\[.*\][[:space:]]*$/ {
      section = $0; gsub(/^[[:space:]]*\[|\][[:space:]]*$/, "", section)
      if (section == "main" && FILENAME ~ /dnf\.conf$/) { section = ""; next }
      on[section] = 1; next }
    section != "" && /^[[:space:]]*enabled[[:space:]]*=/ {
      value = $0; sub(/^[^=]*=[[:space:]]*/, "", value); sub(/[[:space:]]+$/, "", value)
      on[section] = (tolower(value) ~ /^(1|true|yes|enabled)$/) }
    END { for (s in on) if (on[s]) print s }' "${repo_files[@]}" | sort | tr '\n' ' ')
  # A candidate channel's image keeps its own repository off: that channel serves its packages to an entitled deployment
  # only. It is the image that names a licensing endpoint, which channel_route.sh held to the channel's record above.
  expected="appstream baseos olivares " named="appstream, baseos and olivares"
  if [ -e /etc/olivares-appliance/licensing-endpoint ]; then
    expected="appstream baseos " named="appstream and baseos"
  fi
  if [ "$enabled" != "$expected" ]; then
    printf 'config.sh: the enabled repositories are %s; the image enables %s only\n' "$enabled" "$named" >&2
    exit 1
  fi
fi

# --- the console -------------------------------------------------------------------------
# The kernel command line of the image type already carries console=ttyS0. This makes the
# boot menu itself answer on the same serial port, so an appliance with no screen can be
# recovered and the boot battery can read what the bootloader did. Debian's grub-mkconfig reads
# /etc/default/grub.d; the RHEL family's grub2-mkconfig reads /etc/default/grub only (grub2-tools
# 2.12-56.el10.alma.1), which KIWI writes from the AlmaLinux type's bootloader attributes, the same settings.
if [ "$base" = debian13 ]; then
  mkdir -p /etc/default/grub.d
  cat > /etc/default/grub.d/99-olivares-appliance.cfg <<'GRUB'
GRUB_TERMINAL="console serial"
GRUB_SERIAL_COMMAND="serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1"
GRUB_TIMEOUT=3
GRUB_DISABLE_OS_PROBER=true
GRUB
fi

# --- the host settings' owner --------------------------------------------------------------
# cloud-init owns hostname, network, time and the authorized keys; the appliance layer waits
# for it and verifies them, and never applies them itself. The datasources are
# the carriers the layer documents: a NoCloud seed, the OVF environment of a hypervisor, and
# None, cloud-init's fallback when no seed is found. A seedless machine is not left waiting:
# the None datasource's own metadata and user data are the default answers. cloud-init
# names the host olivares, renders DHCP on the link it finds (its fallback network
# configuration), and writes the answers to the NoCloud carrier's path, with no SSH key and
# host.administrator deferred: first boot starts the product, and the setup token is shown on
# the console (appliance-firstboot console-setup) for the product console's first run. A seed
# attached later is a new instance to cloud-init, which writes that seed's answers in their place.
mkdir -p /etc/cloud/cloud.cfg.d
cat > /etc/cloud/cloud.cfg.d/90-olivares-appliance.cfg <<'CLOUD'
# SPDX-License-Identifier: AGPL-3.0-only
# The disk image is written to a disk that may be larger than the image: cloud-init's own modules grow the root
# partition and then its btrfs filesystem at the boot. With no free space growpart answers NOCHANGE, which cloud-init
# records and moves on from; no unit of the appliance runs a growth.
growpart:
  mode: auto
  devices: ["/"]
resize_rootfs: true
warnings:
  dsid_missing_source: off
datasource_list: [ NoCloud, ConfigDrive, OVF, VMware, None ]
datasource:
  None:
    metadata:
      local-hostname: olivares
    userdata_raw: |
      #cloud-config
      ssh_pwauth: true
      write_files:
        - path: /etc/olivares-appliance/carriers/nocloud.json
          owner: root:root
          permissions: '0600'
          content: '{"schema_version": "appliance-answers/v1", "source": "file", "host": {"owner": "cloud-init", "administrator": "deferred", "hostname": "olivares", "network": {"mode": "dhcp"}, "time": {"timezone": "UTC", "servers": ["pool.ntp.org"]}, "ssh_authorized_keys": []}, "product": {"storage_profile": "single-node-prod", "public_console_url": "https://olivares.local:8443", "update_channel": "stable", "node_role": "control"}}'
CLOUD
# None is cloud-init's own fallback, but ds-identify (the systemd generator that decides whether cloud-init runs at all)
# does not count it as found: with no seed its default policy, notfound=disabled, turns cloud-init off for the boot, the
# None datasource never runs, and first boot waits for a carrier that never comes (measured on the
# delivered qcow2: «no answers carrier is present», no cloud-init log, 8443 closed). notfound=enabled keeps cloud-init on
# when no other datasource is found, so it takes None and writes the default answers above; found and maybe stay the
# documented defaults.
cat > /etc/cloud/ds-identify.cfg <<'DSID'
policy: search,found=all,maybe=all,notfound=enabled
DSID

# --- a machine that has never booted --------------------------------------------------------
# systemd makes the machine ID on each instance's first boot from an EMPTY /etc/machine-id, and
# does not count that boot as a first boot (machine-id(5)), so no ConditionFirstBoot= unit runs.
# None should: Debian's systemd-firstboot.service would prompt on the console for a root
# password. The SSH host keys are made on that boot, before ssh.service: by cloud-init when it
# has a datasource (it orders itself before sshd-keygen.service), else by Debian's
# sshd-keygen.service, which the drop-in below runs whenever no host key exists instead of on a
# first boot only. AlmaLinux's sshd-keygen@.service already runs whenever its key is missing
# (ConditionFileNotEmpty=|!/etc/ssh/ssh_host_%i_key, openssh-server 9.9p1-33.el10_3.alma.1), and sshd.service
# wants it. The layer records the keys as this instance's.
: > /etc/machine-id
rm -f /etc/ssh/ssh_host_*
if [ "$base" = debian13 ]; then
  mkdir -p /etc/systemd/system/sshd-keygen.service.d
  cat > /etc/systemd/system/sshd-keygen.service.d/olivares-appliance.conf <<'UNIT'
# Olivares appliance: make the SSH host keys whenever none exists, not on a first boot only.
# An empty condition resets every condition of the unit (systemd.unit(5)); the two Debian
# conditions that still apply are restated.
[Unit]
ConditionFirstBoot=
ConditionPathIsReadWrite=/etc/ssh
ConditionPathIsSymbolicLink=!/etc/ssh
ConditionPathExistsGlob=!/etc/ssh/ssh_host_*_key
UNIT
fi
rm -f /var/lib/systemd/random-seed
rm -rf /var/lib/cloud/instance /var/lib/cloud/instances /var/lib/cloud/data
rm -f /etc/resolv.conf.bak /etc/hostname.bak

# The build's package index and downloads are not part of the appliance. On AlmaLinux, KIWI keeps
# dnf's cache in the builder, outside the root; a cache the image's own tools made is removed.
case $base in
  debian13)
    apt-get clean || true
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb ;;
  almalinux10)
    rm -rf /var/cache/dnf ;;
esac

# --- the SELinux build checks (AlmaLinux) ------------------------------------------------------------
# After the package set, each failing the build. olivares-selinux's %post installs the product's policy module at
# priority 200 and adds the records of 8444 and 11434; olivares-appliance-selinux's installs the appliance's module
# beside it and moves 8443, 1234, 8000, 8080 and 81 to their Olivares types in the policy store; with no policy loaded in the build, semanage writes the
# store without a reload, and semodule and semanage read it here. The root is labeled at build (KIWI's setfiles, after
# this script; images.sh checks the module's paths then), never by an autorelabel on boot, because the relabel
# service lowers enforcement while it runs.
if [ "$base" = almalinux10 ]; then
  # Read the complete listing before matching. An early match in a pipe can
  # close semodule's stdout before it finishes writing the remaining modules.
  modules=$(semodule -lfull) || modules=
  for module in olivares olivares_appliance; do
    if ! grep -Eq "^200 ${module}[[:space:]]" <<<"$modules"; then
      printf '%s\n' "$modules" >&2
      printf 'config.sh: the %s policy module is not installed at priority 200 (semodule -lfull)\n' "$module" >&2
      exit 1
    fi
  done
  ports=$(semanage port -l -C)
  for record in 'olivares_console_port_t tcp 8443' 'olivares_grpc_port_t tcp 8444' \
      'olivares_model_runtime_port_t tcp 11434' 'olivares_model_runtime_port_t tcp 1234' \
      'olivares_model_runtime_port_t tcp 8000' 'olivares_model_runtime_port_t tcp 8080' \
      'olivares_app_admin_port_t tcp 81'; do
    read -r type proto port <<<"$record"
    # semanage lists one line per type and protocol, its ports joined by ", ".
    if ! grep -Eq "^${type}[[:space:]]+${proto}[[:space:]]+([0-9-]+,[[:space:]]*)*${port}(,|[[:space:]]*\$)" <<<"$ports"; then
      printf 'config.sh: no port record %s in the policy store (semanage port -l -C)\n' "$record" >&2
      exit 1
    fi
  done
  if [ -e /.autorelabel ]; then
    printf 'config.sh: /.autorelabel asks for a relabel on first boot, which runs with enforcement lowered\n' >&2
    exit 1
  fi
fi

# --- a candidate's installed evidence (AlmaLinux) ------------------------------------------------------
# A candidate's delivery carries olivares-evidence (qualification-delivery.sh EVIDENCE_OVERLAY), which the appliance layer
# requires: the sealed records of the engine and its embedded connectors at /usr/share/olivares/evidence/v1/ and the
# root-owned directory of the installation's trust, /etc/olivares/trust (olivares_trust_t, labeled at build by KIWI's
# setfiles). The installed files must be the package's, byte for byte (rpm -V), files and directories only, and the
# engine's record must name, by its SHA-256, the /usr/bin/olivares this image runs: the engine reads the evidence of the
# binary it runs (scripts/release/installed-evidence/CONTRACT.md).
if [ "$base" = almalinux10 ] && rpm -q --quiet olivares-evidence; then
  if ! verified=$(rpm -V olivares-evidence 2>&1) || [ -n "$verified" ]; then
    printf '%s\n' "$verified" >&2
    printf 'config.sh: the installed evidence is not the olivares-evidence package (rpm -V)\n' >&2
    exit 1
  fi
  odd=$(find /usr/share/olivares/evidence /etc/olivares/trust ! -type f ! -type d)
  if [ -n "$odd" ]; then
    printf 'config.sh: the installed evidence holds an entry that is neither a file nor a directory: %s\n' "$odd" >&2
    exit 1
  fi
  if [ "$(stat -c '%u:%g %a' /etc/olivares/trust)" != '0:0 755' ]; then
    printf 'config.sh: /etc/olivares/trust is not the root-owned 0755 directory of the installation trust\n' >&2
    exit 1
  fi
  python3 -I - /usr/share/olivares/evidence/v1/olivares/manifest.json /usr/bin/olivares <<'PY' || exit 1
import hashlib, json, sys
manifest, engine = sys.argv[1:]
subject = json.load(open(manifest, encoding="utf-8")).get("subject", {})
with open(engine, "rb") as f:
    digest = hashlib.sha256(f.read()).hexdigest()
if subject != {"name": "olivares", "sha256": digest}:
    sys.exit("config.sh: the installed evidence of the engine names %r; /usr/bin/olivares has SHA-256 %s" % (subject, digest))
PY
fi

# --- host administration, the host firewall and tty1 (AlmaLinux) ---------------------------------------
# Cockpit and firewalld are AlmaLinux's own, enabled on both editions as the links the service manager's enable
# operation would create (the recipe runs no service-manager command), each read back: cockpit.socket at sockets.target
# (cockpit-ws starts on the first connection to 9090), and firewalld.service at multi-user.target with the D-Bus alias
# its [Install] names. firewalld's default zone becomes olivares, the base package's zone (SSH, the product, 443 to
# 8443, and not Cockpit, which is the olivares-management zone's alone), set with firewall-offline-cmd, firewalld's own
# tool for a root it does not run in, and read back from firewalld.conf. tty1 is the distribution's: getty on the server
# edition, gdm on the desktop. Nothing here masks getty@tty1.service, and a root that masks it fails the build.
# images.sh holds the units' presence in the root.
if [ "$base" = almalinux10 ]; then
  # The docker zone and its egress policy keep Docker from making its own accept-all zone for its bridges, so a
  # container reaches SSH and the product on the host and never Cockpit.
  for file in /usr/lib/firewalld/zones/olivares.xml /usr/lib/firewalld/zones/olivares-management.xml \
      /usr/lib/firewalld/services/olivares.xml /usr/lib/firewalld/zones/docker.xml \
      /usr/lib/firewalld/policies/olivares-docker-egress.xml; do
    if [ ! -s "$file" ]; then
      printf 'config.sh: %s, the firewall zone or service the image makes its default, is not in the image\n' "$file" >&2
      exit 1
    fi
  done
  mkdir -p /etc/systemd/system/sockets.target.wants /etc/systemd/system/multi-user.target.wants
  ln -sfn /usr/lib/systemd/system/cockpit.socket /etc/systemd/system/sockets.target.wants/cockpit.socket
  ln -sfn /usr/lib/systemd/system/firewalld.service /etc/systemd/system/multi-user.target.wants/firewalld.service
  ln -sfn /usr/lib/systemd/system/firewalld.service /etc/systemd/system/dbus-org.fedoraproject.FirewallD1.service
  want_link /etc/systemd/system/sockets.target.wants/cockpit.socket /usr/lib/systemd/system/cockpit.socket
  want_link /etc/systemd/system/multi-user.target.wants/firewalld.service /usr/lib/systemd/system/firewalld.service
  want_link /etc/systemd/system/dbus-org.fedoraproject.FirewallD1.service /usr/lib/systemd/system/firewalld.service
  firewall-offline-cmd --set-default-zone=olivares
  if ! grep -qx 'DefaultZone=olivares' /etc/firewalld/firewalld.conf; then
    printf 'config.sh: /etc/firewalld/firewalld.conf does not make olivares the default zone\n' >&2
    exit 1
  fi
  # Cockpit stays closed on the default olivares firewall zone (olivares-management opens 9090), so suppress
  # cockpit-ws's unconditional 9090 login issue and SSH MOTD and print the Olivares AI console address instead.
  mkdir -p /etc/issue.d /etc/motd.d
  ln -sfn /dev/null /etc/issue.d/cockpit.issue
  ln -sfn /dev/null /etc/motd.d/cockpit
  printf 'Olivares AI Console: https://olivares.local:8443 (port 443 forwards to 8443)\n' >/etc/motd.d/olivares.motd
  chmod 0644 /etc/motd.d/olivares.motd
  if [ -e /etc/systemd/system/getty@tty1.service ] || [ -L /etc/systemd/system/getty@tty1.service ]; then
    printf 'config.sh: /etc/systemd/system/getty@tty1.service overrides the login prompt on tty1\n' >&2
    exit 1
  fi
  # tty1's getty runs the distribution's getty@.service command with the setup token's screen added (--issue-file) and
  # --noclear left out (the base package's getty@tty1.service.d/50-olivares-setup-token.conf). A systemd whose
  # getty@.service runs another command fails the build, so tty1 never keeps stale arguments.
  getty_unit=/usr/lib/systemd/system/getty@.service
  getty_dropin=/usr/lib/systemd/system/getty@tty1.service.d/50-olivares-setup-token.conf
  distribution=$(sed -n 's/^ExecStart=//p' "$getty_unit" 2>/dev/null | sed 's/ --noclear / /')
  tty1=$(sed -n 's/^ExecStart=\(..*\)$/\1/p' "$getty_dropin" 2>/dev/null | sed 's/ --issue-file [^ ]* / /')
  if [ -z "$distribution" ] || [ "$(printf '%s\n' "$distribution" | wc -l)" -ne 1 ] || [ "$tty1" != "$distribution" ]; then
    printf 'config.sh: %s runs %s, not the command of %s (%s) with --issue-file and without --noclear\n' \
      "$getty_dropin" "${tty1:-nothing}" "$getty_unit" "${distribution:-none}" >&2
    exit 1
  fi
fi

# --- the container runtime (AlmaLinux) ------------------------------------------------------------
# The product's containers run on Docker, and a container is confined only when the
# daemon runs with SELinux support: without "selinux-enabled" it runs as spc_t, unconfined. Docker's RPMs install no
# /etc/docker/daemon.json and enable nothing (their one scriptlet makes the docker group): the base package ships the
# configuration, and the image makes, on both editions, the link the service manager's enable operation would create (the recipe runs
# no service-manager command), each read back. The preset line is the declared record. docker.service requires
# docker.socket and wants containerd.service, so it is the one unit enabled. images.sh holds the runtime's presence.
if [ "$base" = almalinux10 ]; then
  grep -qx 'enable docker.service' /usr/lib/systemd/system-preset/10-olivares-appliance.preset || {
    printf 'config.sh: the preset does not enable docker.service\n' >&2; exit 1; }
  mkdir -p /etc/systemd/system/multi-user.target.wants
  ln -sfn /usr/lib/systemd/system/docker.service /etc/systemd/system/multi-user.target.wants/docker.service
  grep -qx '{"selinux-enabled": true}' /etc/docker/daemon.json || {
    printf 'config.sh: /etc/docker/daemon.json does not turn on the daemon'"'"'s SELinux support\n' >&2; exit 1; }
  want_link /etc/systemd/system/multi-user.target.wants/docker.service /usr/lib/systemd/system/docker.service
  # <host>.local on the LAN: avahi's daemon (the base package depends on avahi; the preset line is the declared record),
  # enabled as its [Install] does: the service at multi-user.target with its D-Bus alias, and its socket.
  grep -qx 'enable avahi-daemon.service' /usr/lib/systemd/system-preset/10-olivares-appliance.preset || {
    printf 'config.sh: the preset does not enable avahi-daemon.service\n' >&2; exit 1; }
  mkdir -p /etc/systemd/system/sockets.target.wants
  ln -sfn /usr/lib/systemd/system/avahi-daemon.service /etc/systemd/system/multi-user.target.wants/avahi-daemon.service
  ln -sfn /usr/lib/systemd/system/avahi-daemon.service /etc/systemd/system/dbus-org.freedesktop.Avahi.service
  ln -sfn /usr/lib/systemd/system/avahi-daemon.socket /etc/systemd/system/sockets.target.wants/avahi-daemon.socket
  want_link /etc/systemd/system/multi-user.target.wants/avahi-daemon.service /usr/lib/systemd/system/avahi-daemon.service
  want_link /etc/systemd/system/dbus-org.freedesktop.Avahi.service /usr/lib/systemd/system/avahi-daemon.service
  want_link /etc/systemd/system/sockets.target.wants/avahi-daemon.socket /usr/lib/systemd/system/avahi-daemon.socket
  # The ledger's Cockpit sessions: journald stores the kernel's audit records (_TRANSPORT=audit, which the Cockpit
  # sessions helper reads) only when its audit socket listens, and AlmaLinux leaves it off. The preset line is the
  # declared record; the link is the one sockets.target needs, made whatever the unit's [Install] says.
  grep -qx 'enable systemd-journald-audit.socket' /usr/lib/systemd/system-preset/10-olivares-appliance.preset || {
    printf 'config.sh: the preset does not enable systemd-journald-audit.socket\n' >&2; exit 1; }
  ln -sfn /usr/lib/systemd/system/systemd-journald-audit.socket /etc/systemd/system/sockets.target.wants/systemd-journald-audit.socket
  want_link /etc/systemd/system/sockets.target.wants/systemd-journald-audit.socket /usr/lib/systemd/system/systemd-journald-audit.socket
  # The engine's user is NOT in the docker group: the daemon's socket is root:docker 0660, and that membership is root on the
  # host. Container sessions run under the engine user's rootless Podman (session-image.sh); Docker serves the optional apps.
fi

# --- the desktop profile (AlmaLinux) -------------------------------------------------------------
# The desktop profile's own state, each check failing the build. The enablement is made HERE,
# inside the image root, as the three links the service manager's own enable and default-target
# operations would create - the recipe still runs no service-manager command: the graphical
# target becomes the default, gdm becomes the display manager graphical.target wants (its unit
# installs only the alias), and sshd, whose stock configuration serves SFTP, joins
# multi-user.target.wants. The links are created at build time and not shipped in the overlay
# because a published copy carries the tree's files and an absolute link's target lives on the
# installed system, not in the tree. What follows the creation is the fail-closed read-back:
# each link must exist and point at its exact unit, so a root that lost an enablement - or a
# config.sh that stopped making it - fails the build here. images.sh holds the units' presence
# in the root, and the preset lines remain the declared record.
if [ "$edition" = desktop ]; then
  mkdir -p /etc/systemd/system/multi-user.target.wants
  ln -sfn /usr/lib/systemd/system/graphical.target /etc/systemd/system/default.target
  ln -sfn /usr/lib/systemd/system/gdm.service /etc/systemd/system/display-manager.service
  ln -sfn /usr/lib/systemd/system/sshd.service /etc/systemd/system/multi-user.target.wants/sshd.service
  want_link /etc/systemd/system/default.target /usr/lib/systemd/system/graphical.target
  want_link /etc/systemd/system/display-manager.service /usr/lib/systemd/system/gdm.service
  want_link /etc/systemd/system/multi-user.target.wants/sshd.service /usr/lib/systemd/system/sshd.service
  grep -qx 'enable gdm.service' /etc/systemd/system-preset/11-olivares-desktop.preset || {
    printf 'config.sh: the preset does not enable gdm.service\n' >&2; exit 1; }
  grep -qx 'enable sshd.service' /etc/systemd/system-preset/11-olivares-desktop.preset || {
    printf 'config.sh: the preset does not enable sshd.service\n' >&2; exit 1; }
  # gdm login-screen setup banner: ensure the gdm dconf profile reads system-db:gdm, verify the desktop overlay's
  # banner drop-in and compile /etc/dconf/db/gdm so the first boot shows the setup address immediately.
  mkdir -p /etc/dconf/profile /etc/dconf/db/gdm.d
  if [ ! -f /etc/dconf/profile/gdm ]; then
    cat > /etc/dconf/profile/gdm <<'DCONF_PROFILE'
user-db:user
system-db:gdm
file-db:/usr/share/gdm/greeter-dconf-defaults
DCONF_PROFILE
    chmod 0644 /etc/dconf/profile/gdm
  fi
  grep -qx 'system-db:gdm' /etc/dconf/profile/gdm || {
    printf 'config.sh: /etc/dconf/profile/gdm does not read system-db:gdm\n' >&2; exit 1; }
  for line in '[org/gnome/login-screen]' "logo='/usr/share/pixmaps/fedora-gdm-logo.png'"; do
    grep -Fqx "$line" /etc/dconf/db/gdm.d/00-olivares-branding || {
      printf 'config.sh: /etc/dconf/db/gdm.d/00-olivares-branding lacks "%s"\n' "$line" >&2; exit 1; }
  done
  for line in '[org/gnome/login-screen]' 'banner-message-enable=true'; do
    grep -Fqx "$line" /etc/dconf/db/gdm.d/01-olivares-setup-banner || {
      printf 'config.sh: /etc/dconf/db/gdm.d/01-olivares-setup-banner lacks "%s"\n' "$line" >&2; exit 1; }
  done
  grep -Eq '^banner-message-text=' /etc/dconf/db/gdm.d/01-olivares-setup-banner || {
    printf 'config.sh: /etc/dconf/db/gdm.d/01-olivares-setup-banner lacks banner-message-text\n' >&2; exit 1; }
  dconf update
  test -s /etc/dconf/db/gdm || {
    printf 'config.sh: /etc/dconf/db/gdm was not compiled by dconf update\n' >&2; exit 1; }
fi

# --- the edition (AlmaLinux) -----------------------------------------------------------------
# An image is the Community edition and nothing else. Business is never in an image: its package comes from the
# entitled channel when a licence is activated (olivares-edition.service swaps it in on a running appliance and
# back out when the licence is removed), so a root that holds it, a product that reports another edition, or an
# installed licence fails the build here. The channel's own credential file cannot be in the root either: the
# enabled-repositories check above admits no repository but AlmaLinux's two. The product answers for its own
# edition, the way `upgrade` asks a binary it replaces; the package database answers for the packages. A name that
# merely provides olivares does not read as Community: rpm -q takes package names only.
if [ "$base" = almalinux10 ]; then
  rpm -q --quiet olivares || {
    printf 'config.sh: the Community package olivares is not installed\n' >&2; exit 1; }
  if rpm -q --quiet olivares-business; then
    printf 'config.sh: olivares-business is installed; an image ships Community and Business arrives through the entitled channel\n' >&2
    exit 1
  fi
  reported=$(/usr/bin/olivares version -o json)
  if ! grep -Eq '"edition"[[:space:]]*:[[:space:]]*"community"' <<<"$reported"; then
    printf 'config.sh: /usr/bin/olivares does not report the community edition: %s\n' "$reported" >&2
    exit 1
  fi
  if [ -e /var/lib/olivares/license.key ] || [ -L /var/lib/olivares/license.key ]; then
    printf 'config.sh: a licence is in the image; it belongs to the instance that activates it\n' >&2
    exit 1
  fi
  # System branding: olivares-logos replaces almalinux-logos, and /etc/os-release keeps ID and ID_LIKE for compatibility
  # while adding VARIANT="Olivares AI Server", VARIANT_ID, LOGO="olivares-logo-icon" and preserving AlmaLinux attribution
  # and /usr/share/almalinux-release/EULA.
  rpm -q --quiet olivares-logos || {
    printf 'config.sh: olivares-logos is not installed\n' >&2; exit 1; }
  if rpm -q --quiet almalinux-logos; then
    printf 'config.sh: almalinux-logos is installed; olivares-logos must replace it\n' >&2; exit 1;
  fi
  if [ "$edition" = desktop ]; then
    variant_id=olivares-server-gnome
  else
    variant_id=olivares-server
  fi
  # The variant in os-release, /etc/system-release, /etc/default/grub and /boot/loader/entries, by olivares-logos' own
  # script (its dnf action re-runs it after every transaction).
  /usr/libexec/olivares-logos/os-release-variant --variant-id "$variant_id" --os-release /usr/lib/os-release --system-release /etc/system-release --grub-default /etc/default/grub --bls-dir /boot/loader/entries
fi

# Populate Docker's persistent store before the template gate. A missing recipe,
# failed pull/build or failed image read-back fails the image rather than first boot.
if [ "$base" = almalinux10 ]; then
  /usr/libexec/olivares/session-image
fi

# --- the gate --------------------------------------------------------------------------------
# The layer's own template check, run over the finished root. It exits 1 naming every instance
# identity it finds - SSH host keys, the machine ID, the product's TLS key, the setup token,
# the audit, catalog and policy signing keys, the store and a first-boot record - so an image
# that would clone an identity into every appliance fails HERE, not in the field.
/usr/bin/appliance-firstboot check-template /
