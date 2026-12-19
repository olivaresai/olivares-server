#!/bin/sh
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# Runs after olivares-appliance-base is configured (dpkg) or installed (rpm). On a first
# installation it enables the first-boot unit, so the next boot runs it, and it starts nothing:
# installing the layer into an image root, or onto a running host, has no immediate effect. It
# never enables the product unit; first boot does that once every prerequisite is measured. An
# upgrade keeps the operator's enablement choice, and a reinstallation after removal restores
# the one the removal found (preremove.sh leaves markers for it).
#
# Under rpm it also gives the entitled channel's path unit and timer the package's own preset
# (10-olivares-appliance.preset enables both) once per host: on the first installation, and on the
# first upgrade of a host installed before that step existed. Server 1.0.0 shipped both units
# disabled, so its licence never refreshed the channel. A marker records the step, so an operator's
# later `systemctl disable` holds across upgrades. Neither unit is started here: the timer's
# OnBootSec= is long past on a running host and would fire inside this package transaction; the
# package's %posttrans (posttrans.sh) starts them once the transaction is done. The
# Debian package ships no preset and no entitled channel (the channel is dnf's), so dpkg does not
# take this step.
#
# The two package managers name the step differently, and both are read here:
#   dpkg  postinst configure VERSION  VERSION is the one last configured: empty on a first
#                                     installation or after a purge, set on an upgrade and on a
#                                     reinstallation after a removal; the abort-* steps change
#                                     nothing.
#   rpm   %post COUNT                 the number of this package's instances when the step
#                                     completes: 1 on an installation, 2 or more on an upgrade.
set -eu

enabled_at_removal=/var/lib/olivares-appliance/.firstboot-enabled-at-removal
removed=/var/lib/olivares-appliance/.package-removed
installed=/var/lib/olivares-appliance/.package-installed
entitled_preset=/var/lib/olivares-appliance/.entitled-units-preset
entitled_start=/var/lib/olivares-appliance/.entitled-units-start
rpm=no

case "${1:-configure}" in
  configure)
    if [ -z "${2:-}" ]; then step=install; else step=upgrade; fi
    ;;
  [1-9] | [1-9][0-9])
    rpm=yes
    if [ "$1" -eq 1 ]; then step=install; else step=upgrade; fi
    ;;
  *) exit 0 ;;
esac

# Older appliance images used the Docker socket for sessions. Migrate the local image and
# runtime before dropping that access; the helper is a no-op on a fresh or already migrated host.
if [ -f /etc/systemd/system/olivares.service.d/60-session-docker.conf ]; then
  /usr/libexec/olivares/session-image --migrate
fi

# A removal's markers make this a reinstallation, whatever the arguments say: dpkg passes the
# kept configuration's version, rpm passes 1. The enablement the removal found comes back.
if [ -e "$removed" ] || [ -e "$enabled_at_removal" ]; then
  if [ -e "$enabled_at_removal" ]; then enable=yes; else enable=no; fi
elif [ "$rpm" = yes ] && [ -e "$installed" ]; then
  # With no removal marker, an earlier RPM installation is not a fresh installation.
  enable=no
elif [ "$step" = install ]; then
  enable=yes
else
  enable=no
fi

# RPM scriptlets must finish successfully even when a host operation fails. Record a first
# installation before enabling: if a later erase cannot write its removal marker, the retained
# installation marker still prevents a reinstallation from enabling a previously disabled unit.
if [ "$rpm" = yes ]; then
  rpm_warn() { printf 'olivares-appliance-base: rpm %%post %s failed\n' "$1" >&2 || :; }
  if ! ( : > "$installed" ); then
    rpm_warn 'installation marker write'
    enable=no
  fi
  if command -v systemctl >/dev/null 2>&1; then
    if [ -d /run/systemd/system ]; then
      systemctl daemon-reload || rpm_warn daemon-reload
    fi
    if [ "$enable" = yes ]; then
      systemctl enable olivares-appliance-firstboot.service || rpm_warn enable
    fi
    # Once per host, and only once it has worked: a failed preset is named on stderr and tried again
    # by the next upgrade. A unit the operator masked is that operator's choice: it is left out of the
    # preset and stays masked (systemctl refuses to preset a masked unit, which would hold the other
    # one back), and a later unmask leaves it disabled, as systemctl's unmask does. The flag hands the
    # start of what the preset enabled to this package's %posttrans, once the transaction is done.
    if [ ! -e "$entitled_preset" ]; then
      units=
      for u in olivares-entitled-repo.path olivares-entitled-repo.timer; do
        case "$(systemctl is-enabled "$u" 2>/dev/null || :)" in
          masked | masked-runtime) printf 'olivares-appliance-base: %s is masked and stays masked\n' "$u" ;;
          *) units="$units $u" ;;
        esac
      done
      # shellcheck disable=SC2086 # two fixed unit names
      if [ -z "$units" ] || systemctl preset $units; then
        ( : > "$entitled_preset" ) || rpm_warn 'entitled preset marker write'
        ( : > "$entitled_start" ) || rpm_warn 'entitled start flag write'
      else
        rpm_warn 'entitled preset'
      fi
    fi
  fi
  if [ -f /var/lib/olivares-appliance/state.json ]; then
    appliance-firstboot hand-over-host-settings || rpm_warn 'host-settings handoff'
    # An ISO before 1.0 declared the removed console's port as the product address; only that untouched default becomes :8443.
    appliance-firstboot migrate-console-address || rpm_warn 'console address'
  fi
  rm -f "$enabled_at_removal" "$removed" || rpm_warn 'removal marker cleanup'
  exit 0
fi

dpkg_warn() { printf 'olivares-appliance-base: dpkg postinst %s failed\n' "$1" >&2 || :; }
if command -v systemctl >/dev/null 2>&1; then
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || dpkg_warn daemon-reload
  fi
  if [ "$enable" = yes ]; then
    case "$(systemctl is-enabled olivares-appliance-firstboot.service 2>/dev/null || :)" in
      masked | masked-runtime)
        printf 'olivares-appliance-base: olivares-appliance-firstboot.service is masked and stays masked\n' >&2 || :
        ;;
      *)
        systemctl enable olivares-appliance-firstboot.service || dpkg_warn enable
        ;;
    esac
  fi
fi
if [ -f /var/lib/olivares-appliance/state.json ]; then
  appliance-firstboot hand-over-host-settings || printf '%s\n' 'olivares-appliance-base: host-settings handoff refused; inspect first-boot status' >&2
  # An ISO before 1.0 declared the removed console's port as the product address; only that untouched default becomes :8443.
  appliance-firstboot migrate-console-address || printf '%s\n' 'olivares-appliance-base: console address step failed; inspect first-boot status' >&2
fi
rm -f "$enabled_at_removal" "$removed" || dpkg_warn 'removal marker cleanup'
