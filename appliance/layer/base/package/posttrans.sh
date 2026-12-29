#!/bin/sh
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# The rpm %posttrans of olivares-appliance-base: it runs once the whole package transaction is done, after every
# %post, %preun and %postun. It acts only in the transaction whose %post gave the entitled channel's path unit and
# timer the package's preset (once per host: the first installation, or the first upgrade of a host installed before
# that step existed, Server 1.0.0), which leaves a flag for it. Then, on a running systemd:
#   - it starts the path unit and the timer that are enabled, so a host that is not rebooted renews its channel and
#     follows licence changes from now on; a unit the operator masked stays masked, and this says so;
#   - with a licence installed, it starts olivares-edition.service without waiting for it: the edition step makes the
#     installed edition the one the licence earns right after this update, not after the next boot. Its package
#     manager calls wait for this transaction to end, and it waits for a product transaction that still holds the
#     product's lock (an update that started this one);
#   - on a first-booted appliance that holds olivares-business with olivares.service disabled, it enables and starts
#     the product: Server 1.0.0's own edition swap left it so (its replaced package's removal disabled the unit),
#     and an appliance whose product does not start at boot serves nothing.
# In every transaction, before any of that, it says in one line what /etc/yum.repos.d/olivares.repo.rpmnew is when there is
# one: the public repository file is %config(noreplace) and the edition step sets its enabled= line, so rpm keeps the
# host's file and puts this release's beside it. When the two differ in nothing dnf reads but that line, nothing needs
# doing; otherwise the line names the command that compares them.
# In every transaction too, it names olivares-console-certificate.service when that failed under the version of before
# (Server 1.0.5 with Community 1.0.6 or later). It does not start it: a new certificate restarts a running Cockpit, where
# this transaction may be running in a terminal.
# Each action is one line of the transaction's output; a failure is named and fails nothing.
#   rpm  %posttrans [N]   (rpm may pass a count; its value is not used)
set -u

say() { printf 'olivares-appliance-base: %s\n' "$*" || :; }
warn() { printf 'olivares-appliance-base: %s\n' "$*" >&2 || :; }

# repo_settings FILE — the lines dnf reads, without the enabled= line the edition step sets.
repo_settings() { grep -Ev '^[[:space:]]*([#;]|$)|^enabled[[:space:]]*=' "$1" 2>/dev/null || :; }
public_repo=/etc/yum.repos.d/olivares.repo
if [ -f "$public_repo.rpmnew" ] && [ -f "$public_repo" ]; then
  if [ "$(repo_settings "$public_repo")" = "$(repo_settings "$public_repo.rpmnew")" ]; then
    say "$public_repo.rpmnew is this release's copy of $public_repo, which stays in use because the edition step sets its enabled= line; they differ in nothing else dnf reads, so nothing needs doing (the copy may be deleted)"
  else
    say "$public_repo.rpmnew is this release's copy of $public_repo, which stays in use because it was changed on this host; they differ in more than the enabled= line: compare them with sudo diff -u $public_repo $public_repo.rpmnew"
  fi
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] &&
  systemctl --quiet is-failed olivares-console-certificate.service; then
  say "olivares-console-certificate.service failed under the version of before; it runs again at the next start of the product or this machine. To run it now: sudo systemctl start olivares-console-certificate.service (a running Cockpit restarts)"
fi

start_flag=/var/lib/olivares-appliance/.entitled-units-start
[ -e "$start_flag" ] || exit 0
rm -f "$start_flag" || :
command -v systemctl >/dev/null 2>&1 || exit 0
# An image root or an installer has no running systemd: the units start at the first boot.
[ -d /run/systemd/system ] || exit 0

for unit in olivares-entitled-repo.path olivares-entitled-repo.timer; do
  case "$(systemctl is-enabled "$unit" 2>/dev/null || :)" in
    enabled)
      if systemctl start "$unit"; then
        say "started $unit"
      else
        warn "$unit did not start; start it with: sudo systemctl start $unit"
      fi
      ;;
    masked | masked-runtime) say "$unit is masked and stays masked" ;;
  esac
done

if [ -f /var/lib/olivares-appliance/state.json ] && rpm -q --quiet olivares-business 2>/dev/null &&
  [ "$(systemctl is-enabled olivares.service 2>/dev/null || :)" = disabled ]; then
  # Running and disabled is what Server 1.0.0's swap left once someone started the product again: enabling it is the
  # repair. Stopped and disabled may be an administrator's choice, which an update does not change.
  if systemctl --quiet is-active olivares.service; then
    if systemctl enable olivares.service; then
      say "olivares.service was disabled, as Server 1.0.0's edition swap left it; it is enabled again"
    else
      warn "olivares.service could not be enabled; enable it with: sudo systemctl enable olivares"
    fi
  else
    say "olivares.service is disabled and stopped, as Server 1.0.0's edition swap left it or as an administrator chose; the update leaves it so. To run it: sudo systemctl enable --now olivares"
  fi
fi

licensed=no
if [ -f /var/lib/olivares/license.key ]; then
  licensed=yes
elif [ -f /etc/olivares/olivares.env ] &&
  grep -Eq '^[[:space:]]*OLIVARES_LICENSE(_PATH)?[[:space:]]*=[[:space:]]*["'"'"']?[^"'"'"'[:space:]]' /etc/olivares/olivares.env; then
  licensed=yes
fi
if [ "$licensed" = yes ]; then
  case "$(systemctl is-enabled olivares-edition.service 2>/dev/null || :)" in
    masked | masked-runtime) say "olivares-edition.service is masked: the installed edition stays as it is" ;;
    *)
      if systemctl start --no-block olivares-edition.service; then
        say "a licence is installed: olivares-edition.service makes the installed edition the one it earns once this transaction ends (journalctl -u olivares-edition)"
      else
        warn "olivares-edition.service did not start; start it with: sudo systemctl start olivares-edition.service"
      fi
      ;;
  esac
fi
exit 0
