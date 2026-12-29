#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# maintainer-scripts-test.sh — olivares-appliance-base's maintainer scripts under both package
# managers that install it: dpkg, which passes action words (postinst "configure" and the
# version it last configured, prerm "remove" or "upgrade", postrm "remove", "purge" or
# "upgrade"), and rpm, which passes the number of this package's instances left when the step
# completes (%post 1 on an installation and 2 on an upgrade, %preun and %postun 0 on an erase
# and 1 on an upgrade, where rpm runs the new %post before the old %preun and %postun).
#
# Each scenario runs the real scripts, in the order the package manager runs them, against a
# sandbox: every absolute path a script names is rewritten into it (a path the harness does not
# know is refused, so a script cannot reach the host), and systemctl and install are stand-ins
# on PATH that record each call and keep the first-boot unit's enablement in a file. The same
# expectations hold for both conventions:
#   - a first installation enables the first-boot unit, makes no directory for the removed
#     Appliance Console and starts nothing;
#   - an upgrade, or a reinstallation of the installed version, keeps the operator's choice;
#   - a removal disables the unit and keeps the first-boot record, and a reinstallation after
#     it restores the enablement the removal found; after Debian's purge it is a first
#     installation again (rpm has no purge);
#   - under rpm alone, the entitled channel's path unit and timer take the package's preset once per
#     host: on a first installation, and on the first upgrade of a host installed before the step
#     existed (Server 1.0.0, which shipped them disabled); a marker keeps an operator's later
#     disable, a failed preset is named and tried again by the next upgrade, and dpkg never presets;
#   - under rpm, %posttrans says in one line what an olivares.repo.rpmnew beside olivares.repo is, and whether anything
#     needs doing;
#   - no script names any unit but the first-boot unit and that preset, starts anything or exits
#     non-zero.
# Each scenario runs once under dash and once under bash, the two /bin/sh the targets use.
#
# usage: maintainer-scripts-test.sh [SCRIPT_DIR]   (default: this file's directory)
#   exit 0 every scenario held, 1 one did not, 2 the harness could not run
set -uo pipefail

scripts=$(cd "${1:-$(dirname "$0")}" && pwd) || exit 2
work=$(mktemp -d "${TMPDIR:-/tmp}/maintainer-scripts.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT
failures=0
unit=olivares-appliance-firstboot.service
record=/var/lib/olivares-appliance/state.json
entitled_preset="preset olivares-entitled-repo.path olivares-entitled-repo.timer"
entitled_marker=/var/lib/olivares-appliance/.entitled-units-preset

for s in postinstall preremove postremove posttrans; do
  [ -r "$scripts/$s.sh" ] || { echo "UNABLE: $scripts/$s.sh is missing"; exit 2; }
done

# The stand-ins. systemctl keeps the first-boot unit's enablement in $SANDBOX/enabled, the entitled
# channel's units' (which the package's preset enables) in $SANDBOX/entitled-enabled, and logs every call.
mkdir -p "$work/bin"
cat > "$work/bin/systemctl" <<'EOF'
#!/bin/sh
printf 'systemctl %s\n' "$*" >> "$SANDBOX/calls"
[ ! -e "$SANDBOX/fail-$1" ] || exit 23
case "$*" in
  "daemon-reload") ;;
  "enable olivares-appliance-firstboot.service") : > "$SANDBOX/enabled" ;;
  "disable olivares-appliance-firstboot.service") rm -f "$SANDBOX/enabled" ;;
  "--quiet is-enabled olivares-appliance-firstboot.service") [ -e "$SANDBOX/enabled" ] ;;
  "is-enabled olivares-appliance-firstboot.service")
    if [ -e "$SANDBOX/masked-olivares-appliance-firstboot.service" ]; then echo masked; exit 1; fi
    if [ -e "$SANDBOX/enabled" ]; then echo enabled; else echo disabled; exit 1; fi ;;
  "preset olivares-entitled-repo.path olivares-entitled-repo.timer") : > "$SANDBOX/entitled-enabled" ;;
  "preset olivares-entitled-repo.path") : > "$SANDBOX/entitled-enabled" ;;
  "is-enabled olivares-entitled-repo.path" | "is-enabled olivares-entitled-repo.timer")
    if [ -e "$SANDBOX/masked-$2" ]; then echo masked; exit 1; fi
    if [ -e "$SANDBOX/entitled-enabled" ]; then echo enabled; else echo disabled; exit 1; fi ;;
  "is-enabled olivares.service") if [ -e "$SANDBOX/product-enabled" ]; then echo enabled; else echo disabled; exit 1; fi ;;
  "enable olivares.service") : > "$SANDBOX/product-enabled" ;;
  "--quiet is-active olivares.service") [ -e "$SANDBOX/product-active" ] ;;
  "--quiet is-failed olivares-console-certificate.service") [ -e "$SANDBOX/certificate-failed" ] ;;
  "is-enabled olivares-edition.service") if [ -e "$SANDBOX/masked-olivares-edition.service" ]; then echo masked; exit 1; fi; echo static ;;
  *) exit 0 ;;
esac
EOF
cat > "$work/bin/rpm" <<'EOF'
#!/bin/sh
printf 'rpm %s\n' "$*" >> "$SANDBOX/calls"
[ "$*" = "-q --quiet olivares-business" ] && [ -e "$SANDBOX/business" ]
EOF
chmod 0755 "$work/bin/rpm"
cat > "$work/bin/appliance-firstboot" <<'EOF'
#!/bin/sh
printf 'appliance-firstboot %s\n' "$*" >> "$SANDBOX/calls"
case "$*" in
  hand-over-host-settings) [ ! -e "$SANDBOX/fail-handoff" ] || exit 1 ;;
  migrate-console-address) [ ! -e "$SANDBOX/fail-address" ] || exit 1 ;;
  *) exit 24 ;;
esac
EOF
chmod 0755 "$work/bin/systemctl" "$work/bin/appliance-firstboot"

# sandbox NAME — a fresh root in which systemd runs and the state directory exists; prints it.
sandbox() {
  local root="$work/$1"
  rm -rf "$root"
  mkdir -p "$root/var/lib/olivares-appliance" "$root/run/systemd/system" "$root/etc/olivares" "$root/scripts" \
    "$root/var/lib/olivares" "$root/etc/yum.repos.d"
  : > "$root/calls"
  local s text
  for s in postinstall preremove postremove posttrans; do
    text=$(sed -e "s#/var/lib/olivares-appliance#$root/var/lib/olivares-appliance#g" \
      -e "s#/var/lib/olivares/license.key#$root/var/lib/olivares/license.key#g" \
      -e "s#/etc/olivares/olivares.env#$root/etc/olivares/olivares.env#g" \
      -e "s#/etc/yum.repos.d#$root/etc/yum.repos.d#g" \
      -e "s#/etc/systemd/system/olivares.service.d#$root/etc/systemd/system/olivares.service.d#g" \
      -e "s#/usr/libexec/olivares/session-image#$root/usr/libexec/olivares/session-image#g" \
      -e "s#/run/systemd/system#$root/run/systemd/system#g" "$scripts/$s.sh")
    # Past the shebang, the only absolute paths left must be the sandbox's and /dev/null.
    if sed '1d' <<< "$text" | grep -v '^[[:space:]]*#' | sed -e "s#$root/[^[:space:]\"']*##g" -e 's#/dev/null##g' |
      grep -q '/[a-z]'; then
      echo "UNABLE: $s.sh names an absolute path this harness does not sandbox"
      exit 2
    fi
    printf '%s\n' "$text" > "$root/scripts/$s.sh"
  done
  printf '%s\n' "$root"
}

# run ROOT SHELL SCRIPT ARGS... — one maintainer script, as the package manager runs it.
run() {
  local root=$1 shell=$2 script=$3
  shift 3
  if ! SANDBOX=$root PATH="$work/bin:/usr/bin:/bin" "$shell" "$root/scripts/$script.sh" "$@" >> "$root/output" 2>> "$root/stderr"; then
    echo "FAIL $label: $script.sh $* exited non-zero: $(tail -3 "$root/stderr")"
    failures=$((failures + 1))
  fi
}

# expect NAME CONDITION... — a named assertion of the current scenario.
expect() {
  local name=$1
  shift
  if "$@"; then
    echo "PASS $label: $name"
  else
    echo "FAIL $label: $name"
    failures=$((failures + 1))
  fi
}
enabled() { [ -e "$1/enabled" ]; }
disabled() { [ ! -e "$1/enabled" ]; }
called() { grep -qxF "systemctl $2" "$1/calls"; }
not_called() { ! grep -qxF "systemctl $2" "$1/calls"; }
no_console_dir() { [ ! -e "$1/etc/olivares-portal" ]; }
kept_record() { [ -s "$1$record" ]; }
# Every call names the first-boot unit, the entitled channel's preset or none, and none starts anything.
only_first_boot() {
  ! grep -q -v -x -e 'systemctl daemon-reload' -e "systemctl enable $unit" -e "systemctl disable $unit" \
    -e "systemctl --quiet is-enabled $unit" -e "systemctl is-enabled $unit" -e "systemctl $entitled_preset" \
    -e 'systemctl is-enabled olivares-entitled-repo.path' -e 'systemctl is-enabled olivares-entitled-repo.timer' \
    -e 'appliance-firstboot hand-over-host-settings' -e 'appliance-firstboot migrate-console-address' "$1/calls"
}
# The preset's calls in this scenario's log, and whether the entitled channel's units are enabled and recorded.
presets() { grep -cxF "systemctl $entitled_preset" "$1/calls"; }
preset_once() { [ "$(presets "$1")" = 1 ]; }
no_preset() { [ "$(presets "$1")" = 0 ]; }
entitled_enabled() { [ -e "$1/entitled-enabled" ]; }
entitled_disabled() { [ ! -e "$1/entitled-enabled" ]; }
preset_recorded() { [ -f "$1$entitled_marker" ]; }
not_recorded() { [ ! -e "$1$entitled_marker" ] && [ ! -L "$1$entitled_marker" ]; }
# The preset follows the reload that makes systemd read the new unit files (the old package's
# postremove reloads again after both, as rpm runs it last).
preset_after_reload() {
  grep -x -e 'systemctl daemon-reload' -e "systemctl $entitled_preset" "$1/calls" | head -n 2 | tr '\n' '|' |
    grep -qxF "systemctl daemon-reload|systemctl $entitled_preset|"
}
fresh_calls() { : > "$1/calls"; }
reported() { grep -qF "olivares-appliance-base: rpm $2 failed" "$1/stderr"; }

# The package manager's steps, per convention. Debian's first configure passes an empty version.
install_fresh() { case $pm in deb) run "$1" "$sh" postinstall configure '' ;; rpm) run "$1" "$sh" postinstall 1 ;; esac; }
upgrade() {
  case $pm in
    deb) run "$1" "$sh" preremove upgrade 2.0; run "$1" "$sh" postremove upgrade 2.0; run "$1" "$sh" postinstall configure 1.0 ;;
    rpm) run "$1" "$sh" postinstall 2; run "$1" "$sh" preremove 1; run "$1" "$sh" postremove 1 ;;
  esac
}
remove() {
  case $pm in
    deb) run "$1" "$sh" preremove remove; run "$1" "$sh" postremove remove ;;
    rpm) run "$1" "$sh" preremove 0; run "$1" "$sh" postremove 0 ;;
  esac
}
# A reinstallation after removal: dpkg passes the version the kept configuration belongs to.
reinstall_after_removal() { case $pm in deb) run "$1" "$sh" postinstall configure 1.0 ;; rpm) run "$1" "$sh" postinstall 1 ;; esac; }

for sh in dash bash; do
  command -v "$sh" >/dev/null 2>&1 || { echo "UNABLE: $sh is not available"; exit 2; }
  for pm in deb rpm; do
    label="$pm/$sh install"
    r=$(sandbox "$pm-$sh-install") || exit 2
    install_fresh "$r"
    expect "the first-boot unit is enabled" enabled "$r"
    expect "the removed Appliance Console's directory is not made" no_console_dir "$r"
    expect "every call names the first-boot unit or none and starts nothing" only_first_boot "$r"
    if [ "$pm" = rpm ]; then
      expect "the entitled channel's units take the package's preset once" preset_once "$r"
      expect "the entitled channel's units are enabled" entitled_enabled "$r"
      expect "the preset is recorded" preset_recorded "$r"
    else
      expect "dpkg applies no preset" no_preset "$r"
      expect "dpkg records no preset" not_recorded "$r"
    fi

    label="$pm/$sh verified record handoff"
    printf '{}\n' > "$r$record"
    fresh_calls "$r"
    upgrade "$r"
    expect "postinstall delegates only the protected handoff" grep -qxF 'appliance-firstboot hand-over-host-settings' "$r/calls"
    : > "$r/fail-handoff"
    upgrade "$r"
    expect "handoff refusal is reported without starting anything" only_first_boot "$r"
    rm -f "$r/fail-handoff"
    fresh_calls "$r"
    upgrade "$r"
    expect "postinstall runs the console address step after the handoff" \
      sh -c 'grep -x -e "appliance-firstboot hand-over-host-settings" -e "appliance-firstboot migrate-console-address" "$1" |
        tr "\n" " " | grep -qxF "appliance-firstboot hand-over-host-settings appliance-firstboot migrate-console-address "' _ "$r/calls"
    : > "$r/fail-address"
    upgrade "$r"
    expect "a refused console address step is named on stderr" grep -qF 'console address' "$r/stderr"
    expect "a refused console address step starts nothing" only_first_boot "$r"
    rm -f "$r/fail-address" "$r$record"

    label="$pm/$sh upgrade, enabled"
    : > "$r/enabled"
    fresh_calls "$r"
    upgrade "$r"
    expect "the unit stays enabled" enabled "$r"
    expect "the upgrade neither disables nor enables" not_called "$r" "disable $unit"
    expect "no enable on upgrade" not_called "$r" "enable $unit"
    expect "a host that took the preset is not preset again" no_preset "$r"

    label="$pm/$sh upgrade, disabled by the operator"
    r=$(sandbox "$pm-$sh-upgrade-disabled") || exit 2
    install_fresh "$r"
    rm -f "$r/enabled"
    fresh_calls "$r"
    upgrade "$r"
    expect "the operator's choice is kept" disabled "$r"

    label="$pm/$sh removal and reinstallation, enabled"
    r=$(sandbox "$pm-$sh-remove-enabled") || exit 2
    install_fresh "$r"
    : > "$r/enabled"
    printf '{}\n' > "$r$record"
    remove "$r"
    expect "the removal asks systemd to disable the unit" called "$r" "disable $unit"
    expect "the removal disables the unit" disabled "$r"
    expect "the removal keeps the first-boot record" kept_record "$r"
    reinstall_after_removal "$r"
    expect "the reinstallation restores the enablement the removal found" enabled "$r"
    expect "every call names the first-boot unit or none and starts nothing" only_first_boot "$r"

    label="$pm/$sh removal and reinstallation, disabled by the operator"
    r=$(sandbox "$pm-$sh-remove-disabled") || exit 2
    install_fresh "$r"
    rm -f "$r/enabled"
    remove "$r"
    fresh_calls "$r"
    reinstall_after_removal "$r"
    expect "the reinstallation keeps the unit disabled, as the removal found it" disabled "$r"
    expect "no enable" not_called "$r" "enable $unit"

    label="$pm/$sh install into an image root, systemd not running"
    r=$(sandbox "$pm-$sh-image") || exit 2
    rmdir "$r/run/systemd/system"
    install_fresh "$r"
    expect "the first-boot unit is enabled offline" enabled "$r"
    expect "no daemon-reload without a running systemd" not_called "$r" "daemon-reload"
    if [ "$pm" = rpm ]; then
      expect "the entitled channel's units take the preset offline" preset_once "$r"
    else
      expect "dpkg applies no preset offline" no_preset "$r"
    fi

    label="$pm/$sh reinstallation of the installed version"
    r=$(sandbox "$pm-$sh-reinstall") || exit 2
    install_fresh "$r"
    rm -f "$r/enabled"
    upgrade "$r"
    expect "a reinstallation is an upgrade to the same version: the choice is kept" disabled "$r"

    if [ "$pm" = rpm ]; then
      for failure in daemon-reload enable; do
        label="$pm/$sh postinstall $failure failure"
        r=$(sandbox "$pm-$sh-fail-$failure") || exit 2
        : > "$r/fail-$failure"
        install_fresh "$r"
        expect "the failure is named on stderr" reported "$r" "%post $failure"
        if [ "$failure" = enable ]; then
          expect "a failed enable leaves the unit disabled" disabled "$r"
        else
          expect "the remaining installation steps still enable the unit" enabled "$r"
        fi
        rm -f "$r/fail-$failure"
        remove "$r"
        reinstall_after_removal "$r"
        if [ "$failure" = enable ]; then
          expect "reinstallation keeps the failed enable disabled" disabled "$r"
        else
          expect "reinstallation restores the enablement removal found" enabled "$r"
        fi
        expect "failure handling starts no unit" only_first_boot "$r"
      done

      label="$pm/$sh installation marker write failure"
      r=$(sandbox "$pm-$sh-fail-installed-marker") || exit 2
      mkdir "$r/var/lib/olivares-appliance/.package-installed"
      install_fresh "$r"
      expect "the marker failure is named on stderr" reported "$r" "%post installation marker write"
      expect "an unrecorded installation stays disabled" disabled "$r"
      rmdir "$r/var/lib/olivares-appliance/.package-installed"
      remove "$r"
      reinstall_after_removal "$r"
      expect "reinstallation preserves the disabled removal" disabled "$r"

      for choice in enabled disabled; do
        label="$pm/$sh removal marker write failure, $choice"
        r=$(sandbox "$pm-$sh-fail-removed-marker-$choice") || exit 2
        install_fresh "$r"
        if [ "$choice" = disabled ]; then rm -f "$r/enabled"; fi
        mkdir "$r/var/lib/olivares-appliance/.package-removed"
        remove "$r"
        expect "the removal marker failure is named on stderr" reported "$r" "%preun removal marker write"
        expect "removal continues to disable the unit" disabled "$r"
        # Remove the write blocker: no successful %preun removal marker remains.
        rmdir "$r/var/lib/olivares-appliance/.package-removed"
        fresh_calls "$r"
        reinstall_after_removal "$r"
        if [ "$choice" = enabled ]; then
          expect "the successful enablement marker restores the enabled choice" enabled "$r"
        else
          expect "without a removal marker reinstallation still keeps disabled" disabled "$r"
          expect "no enable after the disabled removal" not_called "$r" "enable $unit"
        fi
      done

      label="$pm/$sh enablement marker write failure"
      r=$(sandbox "$pm-$sh-fail-enabled-marker") || exit 2
      install_fresh "$r"
      mkdir "$r/var/lib/olivares-appliance/.firstboot-enabled-at-removal"
      remove "$r"
      expect "the enablement marker failure is named on stderr" reported "$r" "%preun enablement marker write"
      expect "erase continues to disable the unit" disabled "$r"
      rmdir "$r/var/lib/olivares-appliance/.firstboot-enabled-at-removal"
      reinstall_after_removal "$r"
      expect "without an enablement marker reinstallation leaves disabled" disabled "$r"

      label="$pm/$sh upgrade from a host installed before the preset step (Server 1.0.0)"
      r=$(sandbox "$pm-$sh-upgrade-from-100") || exit 2
      # 1.0.0's postinstall recorded the installation and enabled first boot; it never preset the entitled units.
      : > "$r/var/lib/olivares-appliance/.package-installed"
      : > "$r/enabled"
      upgrade "$r"
      expect "the upgrade gives the entitled channel's units the preset once" preset_once "$r"
      expect "the entitled channel's units are enabled" entitled_enabled "$r"
      expect "the preset follows the daemon-reload" preset_after_reload "$r"
      expect "the preset is recorded" preset_recorded "$r"
      expect "the first-boot unit keeps the operator's choice" enabled "$r"
      expect "no enable of the first-boot unit on upgrade" not_called "$r" "enable $unit"
      expect "the upgrade starts nothing" only_first_boot "$r"
      fresh_calls "$r"
      upgrade "$r"
      expect "a second upgrade does not preset again" no_preset "$r"

      label="$pm/$sh upgrade after the operator disabled the entitled channel's units"
      r=$(sandbox "$pm-$sh-upgrade-entitled-disabled") || exit 2
      install_fresh "$r"
      rm -f "$r/entitled-enabled"
      fresh_calls "$r"
      upgrade "$r"
      expect "the operator's disable holds: no preset" no_preset "$r"
      expect "the entitled channel's units stay disabled" entitled_disabled "$r"

      label="$pm/$sh reinstallation after removal keeps the recorded preset"
      r=$(sandbox "$pm-$sh-remove-entitled") || exit 2
      install_fresh "$r"
      rm -f "$r/entitled-enabled"
      remove "$r"
      fresh_calls "$r"
      reinstall_after_removal "$r"
      expect "no preset after a reinstallation" no_preset "$r"
      expect "the entitled channel's units stay as the operator left them" entitled_disabled "$r"

      label="$pm/$sh entitled preset failure"
      r=$(sandbox "$pm-$sh-fail-preset") || exit 2
      : > "$r/var/lib/olivares-appliance/.package-installed"
      : > "$r/fail-preset"
      upgrade "$r"
      expect "the preset failure is named on stderr" reported "$r" "%post entitled preset"
      expect "a failed preset is not recorded" not_recorded "$r"
      expect "the entitled channel's units stay disabled" entitled_disabled "$r"
      rm -f "$r/fail-preset"
      fresh_calls "$r"
      upgrade "$r"
      expect "the next upgrade tries the preset again" preset_once "$r"
      expect "the entitled channel's units are enabled" entitled_enabled "$r"
      expect "the preset is recorded once it worked" preset_recorded "$r"

      label="$pm/$sh entitled preset marker write failure"
      r=$(sandbox "$pm-$sh-fail-preset-marker") || exit 2
      : > "$r/var/lib/olivares-appliance/.package-installed"
      # A link into a directory that does not exist: the marker reads as absent and cannot be written.
      ln -s "$r/missing/marker" "$r$entitled_marker"
      upgrade "$r"
      expect "the marker failure is named on stderr" reported "$r" "%post entitled preset marker write"
      expect "the preset itself was applied" entitled_enabled "$r"
      rm -f "$r$entitled_marker"

      label="$pm/$sh postremove daemon-reload failure"
      r=$(sandbox "$pm-$sh-fail-postremove-reload") || exit 2
      install_fresh "$r"
      run "$r" "$sh" preremove 0
      : > "$r/fail-daemon-reload"
      run "$r" "$sh" postremove 0
      expect "postremove names the reload failure on stderr" reported "$r" "%postun daemon-reload"
      rm -f "$r/fail-daemon-reload"
      reinstall_after_removal "$r"
      expect "reinstallation restores the enabled choice" enabled "$r"
    fi

    if [ "$pm" = deb ]; then
      label="$pm/$sh purge after removal"
      r=$(sandbox "$pm-$sh-purge") || exit 2
      install_fresh "$r"
      rm -f "$r/enabled"
      remove "$r"
      run "$r" "$sh" postremove purge
      run "$r" "$sh" postinstall configure ''
      expect "after a purge the next installation is a first installation" enabled "$r"

      for failure in daemon-reload enable; do
        label="$pm/$sh postinstall $failure failure"
        r=$(sandbox "$pm-$sh-fail-$failure") || exit 2
        : > "$r/fail-$failure"
        install_fresh "$r"
        expect "the failure is named on stderr" grep -qF "olivares-appliance-base: dpkg postinst $failure failed" "$r/stderr"
        if [ "$failure" = enable ]; then
          expect "a failed enable leaves the unit disabled" disabled "$r"
        else
          expect "the remaining installation steps still enable the unit" enabled "$r"
        fi
        expect "failure handling starts no unit" only_first_boot "$r"
      done

      label="$pm/$sh postinstall masked first-boot unit"
      r=$(sandbox "$pm-$sh-masked-firstboot") || exit 2
      : > "$r/masked-olivares-appliance-firstboot.service"
      install_fresh "$r"
      expect "the masked unit is named on stderr" grep -qF 'olivares-appliance-firstboot.service is masked and stays masked' "$r/stderr"
      expect "a masked unit is not enabled" not_called "$r" "enable $unit"
      expect "the masked unit stays disabled" disabled "$r"
      expect "masked handling starts no unit" only_first_boot "$r"

      label="$pm/$sh postinstall offline with failing systemctl enable"
      r=$(sandbox "$pm-$sh-offline-fail-enable") || exit 2
      rmdir "$r/run/systemd/system"
      : > "$r/fail-enable"
      install_fresh "$r"
      expect "no daemon-reload without a running systemd" not_called "$r" "daemon-reload"
      expect "the offline enable failure is named on stderr" grep -qF 'olivares-appliance-base: dpkg postinst enable failed' "$r/stderr"
      expect "offline failure leaves the unit disabled" disabled "$r"

      label="$pm/$sh postinstall without systemctl on PATH"
      r=$(sandbox "$pm-$sh-no-systemctl") || exit 2
      rmdir "$r/run/systemd/system"
      mkdir -p "$r/nosystemctl"
      ln -s "$(command -v rm)" "$r/nosystemctl/rm"
      if ! SANDBOX=$r PATH="$r/nosystemctl" "$(command -v "$sh")" "$r/scripts/postinstall.sh" configure '' >> "$r/output" 2>> "$r/stderr"; then
        echo "FAIL $label: postinstall.sh configure '' exited non-zero without systemctl: $(tail -3 "$r/stderr")"
        failures=$((failures + 1))
      fi
      expect "no systemctl calls without systemctl on PATH" test ! -s "$r/calls"
    fi
  done
done

# The rpm %posttrans: what the preset enabled starts once the transaction is done, in the transaction that preset it.
for sh in dash bash; do
  pm=rpm
  label="rpm/$sh upgrade from a host before the preset step, then %posttrans"
  r=$(sandbox "posttrans-$sh-upgrade") || exit 2
  : > "$r/var/lib/olivares-appliance/.package-installed"
  upgrade "$r"
  fresh_calls "$r"
  run "$r" "$sh" posttrans 1
  expect "the path unit is started" called "$r" "start olivares-entitled-repo.path"
  expect "the timer is started" called "$r" "start olivares-entitled-repo.timer"
  expect "without a licence the edition step is not started" not_called "$r" "start --no-block olivares-edition.service"
  expect "the output names what started" grep -qF 'started olivares-entitled-repo.timer' "$r/output"
  fresh_calls "$r"
  run "$r" "$sh" posttrans 1
  expect "a second %posttrans starts nothing" sh -c '! grep -q "systemctl .*start" "$1"' _ "$r/calls"

  label="rpm/$sh upgrade of a licensed host, then %posttrans"
  r=$(sandbox "posttrans-$sh-licensed") || exit 2
  : > "$r/var/lib/olivares-appliance/.package-installed"
  : > "$r/var/lib/olivares/license.key"
  upgrade "$r"
  run "$r" "$sh" posttrans 1
  expect "the edition step starts without waiting" called "$r" "start --no-block olivares-edition.service"
  expect "the output says the edition step follows" grep -qF 'olivares-edition.service makes the installed edition' "$r/output"

  label="rpm/$sh upgrade of a host licensed through the environment file, edition unit masked"
  r=$(sandbox "posttrans-$sh-env-masked") || exit 2
  : > "$r/var/lib/olivares-appliance/.package-installed"
  printf 'OLIVARES_LICENSE_PATH="/srv/olivares.license"\n' > "$r/etc/olivares/olivares.env"
  : > "$r/masked-olivares-edition.service"
  upgrade "$r"
  run "$r" "$sh" posttrans 1
  expect "a masked edition unit is not started" not_called "$r" "start --no-block olivares-edition.service"
  expect "the output says it stays" grep -qF 'olivares-edition.service is masked' "$r/output"

  label="rpm/$sh upgrade with the timer masked by the operator"
  r=$(sandbox "posttrans-$sh-masked-timer") || exit 2
  : > "$r/var/lib/olivares-appliance/.package-installed"
  : > "$r/masked-olivares-entitled-repo.timer"
  upgrade "$r"
  expect "the path unit alone takes the preset" called "$r" "preset olivares-entitled-repo.path"
  expect "the masked timer is not preset" not_called "$r" "$entitled_preset"
  expect "the preset is recorded" preset_recorded "$r"
  expect "no preset failure is reported" sh -c '! grep -qF "entitled preset" "$1"' _ "$r/stderr"
  run "$r" "$sh" posttrans 1
  expect "the path unit is started" called "$r" "start olivares-entitled-repo.path"
  expect "the masked timer is not started" not_called "$r" "start olivares-entitled-repo.timer"
  expect "the output says the timer stays masked" grep -qF 'olivares-entitled-repo.timer is masked and stays masked' "$r/output"

  # Server 1.0.0's edition swap left olivares.service disabled; an operator who started it again by hand runs it
  # disabled/active, and enabling it is the repair. A product that is disabled and stopped cannot be told from one an
  # operator disabled and stopped on purpose: the update leaves it so and says the command.
  label="rpm/$sh upgrade of a first-booted Business host whose product an earlier swap disabled and runs"
  r=$(sandbox "posttrans-$sh-business-disabled-active") || exit 2
  : > "$r/var/lib/olivares-appliance/.package-installed"
  printf '{}\n' > "$r$record"
  : > "$r/business"
  : > "$r/product-active"
  upgrade "$r"
  run "$r" "$sh" posttrans 1
  expect "the running product is enabled again" called "$r" "enable olivares.service"
  expect "a running product is not started again" not_called "$r" "start --no-block olivares.service"
  expect "the output says why" grep -qF "as Server 1.0.0's edition swap left it" "$r/output"

  label="rpm/$sh upgrade of a first-booted Business host whose product is disabled and stopped"
  r=$(sandbox "posttrans-$sh-business-disabled-inactive") || exit 2
  : > "$r/var/lib/olivares-appliance/.package-installed"
  printf '{}\n' > "$r$record"
  : > "$r/business"
  upgrade "$r"
  run "$r" "$sh" posttrans 1
  expect "the disabled product stays disabled" not_called "$r" "enable olivares.service"
  expect "the stopped product is not started" not_called "$r" "start --no-block olivares.service"
  expect "the output gives the command and why" grep -qF "olivares.service is disabled and stopped, as Server 1.0.0's edition swap left it or as an administrator chose; the update leaves it so. To run it: sudo systemctl enable --now olivares" "$r/output"

  label="rpm/$sh upgrade of a Community host whose operator disabled the product"
  r=$(sandbox "posttrans-$sh-community-disabled") || exit 2
  : > "$r/var/lib/olivares-appliance/.package-installed"
  printf '{}\n' > "$r$record"
  upgrade "$r"
  run "$r" "$sh" posttrans 1
  expect "the operator's disabled product stays disabled" not_called "$r" "enable olivares.service"

  label="rpm/$sh %posttrans of an ordinary upgrade (the preset was taken before)"
  r=$(sandbox "posttrans-$sh-ordinary") || exit 2
  install_fresh "$r"
  run "$r" "$sh" posttrans 1
  fresh_calls "$r"
  upgrade "$r"
  run "$r" "$sh" posttrans 1
  expect "nothing is started" sh -c '! grep -q "systemctl .*start" "$1"' _ "$r/calls"
  expect "it says nothing of the console's certificate" sh -c '! grep -q console-certificate "$1"' _ "$r/output"

  label="rpm/$sh %posttrans after an upgrade under which the console's certificate failed"
  : > "$r/certificate-failed"
  fresh_calls "$r"
  run "$r" "$sh" posttrans 1
  expect "it gives the command that runs the step now" grep -qF 'sudo systemctl start olivares-console-certificate.service' "$r/output"
  expect "it does not start it inside the transaction" sh -c '! grep -q "systemctl start" "$1"' _ "$r/calls"

  label="rpm/$sh install into an image root, then %posttrans"
  r=$(sandbox "posttrans-$sh-image") || exit 2
  rmdir "$r/run/systemd/system"
  install_fresh "$r"
  run "$r" "$sh" posttrans 1
  expect "nothing is started without a running systemd" sh -c '! grep -q "systemctl .*start" "$1"' _ "$r/calls"
  expect "the start flag does not outlive the transaction" test ! -e "$r/var/lib/olivares-appliance/.entitled-units-start"

  # olivares.repo is %config(noreplace) and the edition step sets its enabled= line, so an upgrade of a host where it did
  # leaves this release's file beside it as olivares.repo.rpmnew. The transaction says in one line what it is.
  repo_text='# comment of one release\n[olivares]\nname=Olivares AI Server stable\nbaseurl=https://packages.example.test/stable\nenabled=%s\nskip_if_unavailable=1\ngpgcheck=1\n'
  label="rpm/$sh %posttrans with olivares.repo.rpmnew that differs only in enabled= and comments"
  r=$(sandbox "posttrans-$sh-rpmnew-same") || exit 2
  install_fresh "$r"
  printf "$repo_text" 0 > "$r/etc/yum.repos.d/olivares.repo"
  printf "# another release's comment\n$repo_text" 1 > "$r/etc/yum.repos.d/olivares.repo.rpmnew"
  run "$r" "$sh" posttrans 1
  expect "it says what the copy is and that nothing needs doing" grep -qF "olivares.repo.rpmnew is this release's copy of $r/etc/yum.repos.d/olivares.repo, which stays in use because the edition step sets its enabled= line; they differ in nothing else dnf reads, so nothing needs doing" "$r/output"
  expect "it says it in one line" test "$(grep -c rpmnew "$r/output")" -eq 1
  expect "the files are left as they are" grep -qx 'enabled=0' "$r/etc/yum.repos.d/olivares.repo"

  label="rpm/$sh %posttrans with olivares.repo.rpmnew that differs in a setting"
  r=$(sandbox "posttrans-$sh-rpmnew-differs") || exit 2
  install_fresh "$r"
  printf "$repo_text" 0 | grep -v skip_if_unavailable > "$r/etc/yum.repos.d/olivares.repo"
  printf "$repo_text" 1 > "$r/etc/yum.repos.d/olivares.repo.rpmnew"
  run "$r" "$sh" posttrans 1
  expect "it names the command that compares them" grep -qF "they differ in more than the enabled= line: compare them with sudo diff -u $r/etc/yum.repos.d/olivares.repo $r/etc/yum.repos.d/olivares.repo.rpmnew" "$r/output"

  label="rpm/$sh %posttrans without olivares.repo.rpmnew"
  r=$(sandbox "posttrans-$sh-no-rpmnew") || exit 2
  install_fresh "$r"
  printf "$repo_text" 1 > "$r/etc/yum.repos.d/olivares.repo"
  run "$r" "$sh" posttrans 1
  expect "it says nothing about a copy" sh -c '! grep -q rpmnew "$1"' _ "$r/output"
done

echo "failed: $failures"
[ "$failures" -eq 0 ]
