#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# nocloud-probe.sh — the unattended first boot, on a real machine this time.
#
# The appliance layer's own battery already boots a container from a NoCloud seed and asserts
# what first boot recorded. This boots the IMAGE from the SAME seed, on a virtual machine with
# firmware, a disk and cloud-init doing what it does on a hypervisor, and then asserts the same
# record with the SAME assertions - loaded from the delivered battery, not copied
# (appliance/test/lib/firstboot-predicates.sh).
#
# How the evidence leaves a machine nobody can log into. The appliance ships no credential by
# design, so there is no shell in the guest to read a file from. The probe passes systemd an
# extra unit through the firmware, as an SMBIOS type 11 credential
# (systemd.extra-unit.*, systemd.unit-dropin.*, documented for systemd 256 and later; Debian 13
# carries 257), and that unit prints the record, the journal and the flags to a SECOND serial
# port and powers the machine off. Nothing in the image changes: the observer arrives with the
# test, through a documented interface, and leaves with it.
#
# The same boot measures a container session's folder check on the enforcing image (lib/container-folders-guest.sh):
# the session module's tests, built here from the image's own tree, run in the guest as the engine runs, and a session
# whose folder was swapped after the engine checked it must be refused while one at rest starts. They reach the guest
# on a second medium of their own; without Go here that case is unmeasured, never passed.
#
# usage: nocloud-probe.sh ARTIFACT_DIR EVIDENCE_DIR
#        nocloud-probe.sh --check-preflight ARTIFACT_DIR
#   exit 0  every assertion held and every negative control failed
#   exit 1  an assertion failed or a negative control passed
#   exit 2  it could not be measured: no /dev/kvm, no emulator, no firmware, no artifact, or a
#           guest that never answered. An inability is never a pass.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
formats_json="$repo/appliance/images/formats/formats.json"
# The delivered carrier fixture: the seed the layer's own battery uses, byte for byte.
seed_source="$repo/appliance/answers/carriers/testdata/nocloud"

kvm_device=${APPLIANCE_KVM_DEVICE:-/dev/kvm}
accel=${APPLIANCE_BOOT_ACCEL:-kvm}
qemu=${APPLIANCE_QEMU:-qemu-system-x86_64}
ovmf_dir=${APPLIANCE_OVMF_DIR:-/usr/share/OVMF}
deadline=${APPLIANCE_FIRSTBOOT_TIMEOUT:-1800}
guest_memory=${APPLIANCE_GUEST_MEMORY:-4096}
guest_cpus=${APPLIANCE_GUEST_CPUS:-2}

failures=0
unmeasured=0
children=()

say() { printf '%s\n' "$*"; }
folders_work=
cleanup() {
  local pid
  for pid in "${children[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  [ -n "$folders_work" ] && rm -rf "$folders_work"
}
trap cleanup EXIT
unmeasurable() { say "UNMEASURED: $*"; exit 2; }

# shellcheck source=appliance/test/lib/firstboot-predicates.sh
. "$here/lib/firstboot-predicates.sh"
# The label agetty prints on the console, read from the host layer's own banner (never a second literal here).
# shellcheck source=appliance/test/lib/console-label.sh
. "$here/lib/console-label.sh"
# shellcheck source=appliance/test/lib/cpu-model.sh
. "$here/lib/cpu-model.sh"
# shellcheck source=appliance/test/lib/pid1-denial.sh
. "$here/lib/pid1-denial.sh"
# shellcheck source=appliance/test/lib/guest-health.sh
. "$here/lib/guest-health.sh"
console_label=$(banner_label "$repo/appliance/layer/base/units/tty1-banner.txt") \
  || unmeasurable "the layer's banner (appliance/layer/base/units/tty1-banner.txt) names no console label"
readonly console_label

# The artifact of one format for the edition being booted (APPLIANCE_EDITION, the server
# edition when nothing named one); an edition the declaration does not carry refuses here.
artifact_file() {
  python3 - "$formats_json" "$1" "${APPLIANCE_EDITION:-server}" <<'PY'
import json, sys
body = "\n".join(l for l in open(sys.argv[1]).read().splitlines() if not l.strip().startswith("//"))
edition = sys.argv[3]
for artifact in json.loads(body)["artifacts"]:
    if artifact["format"] == sys.argv[2] and artifact.get("edition", "server") == edition:
        print(artifact["file"])
        break
else:
    raise SystemExit("formats.json declares no format %s for the %s edition" % (sys.argv[2], edition))
PY
}

preflight() {
  local artifacts=$1
  case "$accel" in kvm|tcg) ;; *) unmeasurable "unknown accelerator: $accel" ;; esac
  if [ "$accel" = kvm ]; then
    [ -r "$kvm_device" ] && [ -w "$kvm_device" ] ||
      unmeasurable "$kvm_device is not readable and writable here. A first boot measured under emulation measures the emulator: set APPLIANCE_BOOT_ACCEL=tcg to take that cost on purpose."
  fi
  command -v "$qemu" >/dev/null 2>&1 || [ -x "$qemu" ] || unmeasurable "$qemu is not available"
  for tool in xorriso python3 jq base64; do
    command -v "$tool" >/dev/null 2>&1 || unmeasurable "$tool is not available"
  done
  ovmf_code="$ovmf_dir/OVMF_CODE_4M.fd"
  ovmf_vars="$ovmf_dir/OVMF_VARS_4M.fd"
  [ -r "$ovmf_code" ] && [ -r "$ovmf_vars" ] ||
    unmeasurable "$ovmf_dir does not carry the UEFI firmware: install the ovmf package"
  [ -r "$seed_source/user-data" ] && [ -r "$seed_source/meta-data" ] ||
    unmeasurable "the delivered NoCloud carrier fixture is not at $seed_source"
  [ -d "$artifacts" ] || unmeasurable "no artifact directory at $artifacts"
  disk_artifact="$artifacts/$(artifact_file qcow2)"
  [ -r "$disk_artifact" ] || unmeasurable "no disk artifact at $disk_artifact"
}

if [ "${1:-}" = --check-preflight ]; then
  preflight "${2:-}"
  say "PREFLIGHT ok: $accel, $qemu, $ovmf_dir, seed $seed_source"
  exit 0
fi

artifacts=${1:?usage: nocloud-probe.sh ARTIFACT_DIR EVIDENCE_DIR}
evidence=${2:?usage: nocloud-probe.sh ARTIFACT_DIR EVIDENCE_DIR}
mkdir -p "$evidence"
preflight "$artifacts"
firstboot_predicates_load || unmeasurable "the delivered first-boot battery's assertions could not be loaded"

# ---- the seed ------------------------------------------------------------------------------
# The seed cloud-init reads, from the carrier fixture the layer delivered: its cloud-config
# writes the answers document to the nocloud carrier path and sets the complete host name the
# answers declare. A seed of this script's own would be a second definition of the contract.
seed_dir="$evidence/seed"
rm -rf "$seed_dir"
mkdir -p "$seed_dir"
cp "$seed_source/meta-data" "$seed_source/user-data" "$seed_dir/"
xorriso -as mkisofs -output "$evidence/seed.iso" -volid CIDATA -joliet -rock \
  "$seed_dir/meta-data" "$seed_dir/user-data" > "$evidence/seed.iso.log" 2>&1 ||
  unmeasurable "the NoCloud seed medium could not be written"

# The same document as the systemd credential first boot imports (ImportCredential=): the bytes the seed's cloud-config
# writes to the nocloud carrier path, so the two carriers hold one document and agree. First boot reads the credential
# first, and PID 1 sets it up in "(sd-mkdcreds)", which the enforcing image denied until the policy granted that setup.
answers_credential=$(tail -n +2 "$seed_source/user-data" | jq -er \
  '[.write_files[] | select(.path == "/etc/olivares-appliance/carriers/nocloud.json")]
   | select(length == 1) | .[0] | select(.encoding == "b64") | .content | strings') ||
  unmeasurable "the seed's cloud-config must write exactly one base64 document to the nocloud carrier path"

# ---- the container folder check's medium ------------------------------------------------------
# The session module's tests, static, from this tree (the tree the image's product was built from), the tool stand-in
# (standard library only) and the guest's script, on a medium of their own. A build that fails leaves no medium, and the case below is unmeasured.
folders_work=$(mktemp -d)
folders_medium=
# The phase's PATH is the fixed PHASE_PATH (attempt.py), which never holds the job's Go; attempt.py names the job's
# go binary in OLIVARES_GO instead, and a plain run (Taskfile) finds it on PATH.
go_bin=${OLIVARES_GO:-$(command -v go 2>/dev/null || true)}
if [ -n "$go_bin" ] && [ -x "$go_bin" ]; then
  mkdir -p "$folders_work/medium"
  if (cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local "$go_bin" test -c -trimpath -o "$folders_work/medium/sessions.test" \
        ./modules/sessions &&
      CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local "$go_bin" build -trimpath -o "$folders_work/medium/container-folder-tool" \
        ./modules/sessions/testdata/containerfoldertool/main.go) > "$evidence/container-folders-build.log" 2>&1 &&
     cp "$here/lib/container-folders-guest.sh" "$folders_work/medium/" &&
     xorriso -as mkisofs -output "$folders_work/folders.iso" -volid OLVFOLDERS -joliet -rock "$folders_work/medium" \
       > "$evidence/container-folders-medium.log" 2>&1; then
    folders_medium="$folders_work/folders.iso"
  fi
else
  say "go is not available here: the container folder check cannot be built" > "$evidence/container-folders-build.log"
fi

# ---- the observer ----------------------------------------------------------------------------
# A unit the firmware hands to systemd, ordered after first boot and after the readiness unit
# that measures the product. It waits for both to stop moving, prints framed evidence on the
# second serial port and powers the machine off, so the run ends because the guest finished and
# not because a timeout fired. multi-user.target wants it, and a target orders itself after what
# it wants unless that unit takes no default dependencies: first boot orders after
# multi-user.target, so with them systemd deletes the probe's job to break the cycle (the regression).
# mktemp-keep: m the guest's mount point for the folder medium, made inside the disposable guest that powers off next
probe_unit=$(cat <<'UNIT'
[Unit]
Description=Appliance boot probe of the image test harness (never part of the image)
DefaultDependencies=no
After=olivares-appliance-firstboot.service olivares-appliance-readiness.service cloud-final.service
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'for i in $(seq 1 180); do \
  state=$(systemctl show --property=ActiveState --value olivares-appliance-firstboot.service olivares-appliance-readiness.service | tr "\\n" " "); \
  case "$state" in *activating*) sleep 4 ;; *) break ;; esac; done; \
  for i in $(seq 1 45); do \
  accepted=$(systemctl show --property=NAccepted --value olivares-cockpit-sessions.socket 2>/dev/null); \
  open=$(systemctl show --property=NConnections --value olivares-cockpit-sessions.socket 2>/dev/null); \
  if [ "$accepted" -ge 1 ] 2>/dev/null && [ "$open" -eq 0 ] 2>/dev/null; then break; fi; sleep 2; done; \
  { echo "<<<PROBE state.json"; cat /var/lib/olivares-appliance/state.json 2>/dev/null || echo "{}"; echo ">>>PROBE"; \
    echo "<<<PROBE ready"; if [ -e /var/lib/olivares-appliance/ready ]; then echo present; else echo absent; fi; echo ">>>PROBE"; \
    echo "<<<PROBE product.active"; systemctl is-active olivares.service 2>/dev/null || true; echo ">>>PROBE"; \
    echo "<<<PROBE firstboot.enabled"; systemctl is-enabled olivares-appliance-firstboot.service 2>/dev/null || true; echo ">>>PROBE"; \
    echo "<<<PROBE cloud-init.json"; cloud-init status --format json 2>/dev/null || echo "{}"; echo ">>>PROBE"; \
    echo "<<<PROBE carrier.nocloud"; if [ -s /etc/olivares-appliance/carriers/nocloud.json ]; then echo present; else echo absent; fi; echo ">>>PROBE"; \
    echo "<<<PROBE journal.txt"; journalctl --boot --no-pager 2>/dev/null || true; echo ">>>PROBE"; \
    echo "<<<PROBE cockpit-sessions.read"; echo "accepted $(systemctl show --property=NAccepted --value olivares-cockpit-sessions.socket 2>/dev/null) open $(systemctl show --property=NConnections --value olivares-cockpit-sessions.socket 2>/dev/null)"; echo ">>>PROBE"; \
    echo "<<<PROBE failed-units"; systemctl --failed --no-pager --plain --no-legend 2>&1; echo "exit $?"; echo ">>>PROBE"; \
    echo "<<<PROBE audit.txt"; LC_ALL=C ausearch --input-logs -m AVC,USER_AVC,SELINUX_ERR -ts boot </dev/null 2>&1; echo ">>>PROBE"; \
    tok=/var/lib/olivares-appliance/setup-token; echo "<<<PROBE setup-token"; \
    if [ -r "$tok" ]; then printf "shape "; head -c 4 "$tok"; echo; \
      echo "mode $(stat -c %%a "$tok") owner $(stat -c %%U "$tok")"; \
    else echo absent; fi; echo ">>>PROBE"; \
    echo "<<<PROBE container-folders.txt"; m=$(mktemp -d); \
    if mount -o ro /dev/disk/by-label/OLVFOLDERS "$m" 2>/dev/null; then sh "$m/container-folders-guest.sh" "$m" 2>&1; umount "$m"; \
    else echo "UNMEASURED: no container folder check medium"; fi; echo ">>>PROBE"; \
    echo "<<<PROBE end"; echo ">>>PROBE"; } > /dev/ttyS1; sync; systemctl poweroff --no-block'
UNIT
)
dropin=$'[Unit]\nWants=olivares-appliance-probe.service\n'

mkdir -p "$evidence/guest"
cp "$ovmf_vars" "$evidence/guest/vars.fd"
console="$evidence/guest/console.log"
probe_log="$evidence/guest/probe.log"
: > "$console"
: > "$probe_log"

args=("$qemu" -machine "q35,$( [ "$accel" = tcg ] && printf accel=tcg || printf accel=kvm )"
  -cpu "$(cpu_model "$accel")" -m "$guest_memory" -smp "$guest_cpus"
  -display none -monitor none -no-reboot -rtc base=utc
  -serial "file:$console" -serial "file:$probe_log"
  -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code"
  -drive "if=pflash,format=raw,unit=1,file=$evidence/guest/vars.fd"
  -drive "if=virtio,format=qcow2,file=$disk_artifact,snapshot=on"
  -drive "if=none,id=seed,format=raw,readonly=on,file=$evidence/seed.iso"
  -device ide-cd,drive=seed,bus=ide.0
  -smbios "type=11,value=io.systemd.credential.binary:olivares.appliance.answers=$answers_credential"
  -smbios "type=11,value=io.systemd.credential.binary:systemd.extra-unit.olivares-appliance-probe.service=$(printf '%s' "$probe_unit" | base64 -w0)"
  -smbios "type=11,value=io.systemd.credential.binary:systemd.unit-dropin.multi-user.target=$(printf '%s' "$dropin" | base64 -w0)")
# Each medium names its own bus: a q35 machine's buses hold one drive each, and a second drive with no bus named is put
# on the first one and refused («Can't create IDE unit 1, bus supports only 1 units»): the guest then never starts.
if [ -n "$folders_medium" ]; then
  args+=(-drive "if=none,id=folders,format=raw,readonly=on,file=$folders_medium" -device ide-cd,drive=folders,bus=ide.1)
fi
printf '%s\n' "${args[*]}" > "$evidence/guest/qemu.cmd"

"${args[@]}" > "$evidence/guest/qemu.stdout" 2> "$evidence/guest/qemu.stderr" &
guest=$!
children+=("$guest")
waited=0
while [ "$waited" -lt "$deadline" ]; do
  grep -q '<<<PROBE end' "$probe_log" 2>/dev/null && break
  kill -0 "$guest" 2>/dev/null || break
  sleep 5
  waited=$((waited + 5))
done
kill "$guest" 2>/dev/null
wait "$guest" 2>/dev/null
printf '%s\n' "$waited" > "$evidence/guest/seconds"

grep -q '<<<PROBE end' "$probe_log" ||
  unmeasurable "the guest never answered on its probe console after ${waited}s: read $console"

# ---- the evidence, in the files the delivered assertions read ---------------------------------
python3 - "$probe_log" "$evidence" <<'PY'
import os, re, sys
log, out = sys.argv[1], sys.argv[2]
text = open(log, errors="replace").read()
for name, body in re.findall(r"<<<PROBE (\S+)\n(.*?)>>>PROBE", text, re.S):
    if name == "end":
        continue
    with open(os.path.join(out, name), "w") as handle:
        handle.write(body)
PY
for file in state.json ready product.active carrier.nocloud journal.txt setup-token cockpit-sessions.read failed-units audit.txt; do
  [ -s "$evidence/$file" ] || unmeasurable "the guest sent no $file"
done

# ---- the assertions, the delivered ones --------------------------------------------------------
# The setup-token seam is closed: first boot mints the product's one-time token through its
# owner and delivers it to a root-only file on the machine, so the record reaches ready and
# the product starts. The delivery itself is asserted below on the file the guest sent: its
# SHAPE (the owner's olst_ prefix, never the bytes), its mode and its owner.
check unattended_first_boot_completes record_is "$evidence/state.json" ready ""
control unattended_first_boot_completes record_is \
  "$(counterfeit "$evidence/state.json" '.state = "refused" | .stage = "prepare-setup-delivery"')" ready ""

check first_boot_read_the_systemd_credential_carrier holds "$evidence/state.json" \
  '"source": "systemd-credential:olivares.appliance.answers"'
control first_boot_read_the_systemd_credential_carrier holds \
  "$(counterfeit "$evidence/state.json" '.source = "nocloud:/etc/olivares-appliance/carriers/nocloud.json"')" \
  '"source": "systemd-credential:olivares.appliance.answers"'

# The seed reached the machine as a file as well: the credential alone would let first boot reach ready without ever
# reading the NoCloud carrier (it compares the carriers that are present and takes the credential first).
check cloud_init_wrote_the_nocloud_carrier holds "$evidence/carrier.nocloud" present
control cloud_init_wrote_the_nocloud_carrier holds "$(counterfeit_text absent)" present

# PID 1 set up the unit credentials, bound its sockets and armed its path watches without a denial. The kernel's audit
# line reaches the journal the guest sends (lib/pid1-denial.sh).
check pid1_was_denied_nothing_during_first_boot pid1_was_denied_nothing "$evidence/journal.txt"
control pid1_was_denied_nothing_during_first_boot pid1_was_denied_nothing \
  "$(counterfeit_lines "$evidence/journal.txt" 'audit: type=1400 audit(1.0:2): avc:  denied  { add_name } for  pid=1157 comm="(sd-mkdcreds)" scontext=system_u:system_r:init_t:s0 tcontext=system_u:object_r:olivares_firstboot_cred_t:s0 tclass=dir permissive=0')"

# Once first boot is ready and the product is active, and the engine read the Cockpit sessions helper once (so that
# helper's domain is measured, whatever the timing of the boot), the guest has no failed unit and its boot holds no
# SELinux denial that a row of appliance/selinux/expected-denials.tsv does not name, in any domain (lib/guest-health.sh).
check the_engine_read_the_cockpit_sessions_helper helper_was_read "$evidence/cockpit-sessions.read"
control the_engine_read_the_cockpit_sessions_helper helper_was_read "$(counterfeit_text 'accepted 0 open 0')"
check the_guest_has_no_failed_unit no_failed_unit "$evidence/failed-units"
control the_guest_has_no_failed_unit no_failed_unit "$(counterfeit_text 'olivares-cockpit-sessions@0-1471-997.service loaded failed failed Cockpit sessions helper (1471/997)
exit 0')"
check the_boot_was_denied_nothing_unexpected no_unexpected_denial "$evidence/journal.txt" "$evidence/audit.txt"
control the_boot_was_denied_nothing_unexpected no_unexpected_denial \
  "$(counterfeit_lines "$evidence/journal.txt" 'audit: type=1400 audit(1.0:5): avc:  denied  { execute } for  pid=1471 comm="olivares-cockpi" name="journalctl" dev="vda3" ino=4242 scontext=system_u:system_r:olivares_helper_cockpit_t:s0 tcontext=system_u:object_r:journalctl_exec_t:s0 tclass=file permissive=0')"

check unattended_first_boot_completed_every_stage_in_order completed_are "$evidence/state.json" \
  prepare-identity verify-host-settings hand-over-host-settings generate-product-config initialize-storage \
  prepare-setup-delivery verify-firewall start-services measure-readiness
control unattended_first_boot_completed_every_stage_in_order completed_are \
  "$(counterfeit "$evidence/state.json" '.completed |= reverse')" \
  prepare-identity verify-host-settings hand-over-host-settings generate-product-config initialize-storage \
  prepare-setup-delivery verify-firewall start-services measure-readiness

check the_setup_token_was_delivered_on_the_machine holds "$evidence/setup-token" "shape olst"
control the_setup_token_was_delivered_on_the_machine holds "$(counterfeit_text 'shape nope')" "shape olst"
check the_delivered_token_is_root_only holds "$evidence/setup-token" "mode 600 owner root"
control the_delivered_token_is_root_only holds "$(counterfeit_text 'mode 644 owner root')" "mode 600 owner root"

check unattended_first_boot_verified_what_cloud_init_applied reason_quotes_none "$evidence/state.json" \
  "cloud-init did not" "hostname does not"
control unattended_first_boot_verified_what_cloud_init_applied reason_quotes_none \
  "$(counterfeit "$evidence/state.json" '.reason = "cloud-init did not complete"')" "cloud-init did not"

check unattended_first_boot_printed_no_setup_token no_setup_token "$evidence/journal.txt"
control unattended_first_boot_printed_no_setup_token no_setup_token \
  "$(counterfeit_lines "$evidence/journal.txt" '  Token:    olst_ABCDEFGHIJKLMNOPQRSTUVWXYZ234567')"

check readiness_was_measured_and_marked is "$evidence/ready" present
control readiness_was_measured_and_marked is "$(counterfeit_text absent)" present

# A container session's folder check on the enforcing image (lib/container-folders-guest.sh): a folder at rest starts its
# session, a folder swapped after the engine checked it is refused as not the one checked, a container session's call to
# the engine is admitted as its run's (its folder check and relay read their keys in the run's directory, RELAY-40), a
# native session starts in a repository whose configuration its mount layer binds read-only (SCOPE-15), and nothing in
# the check's domain or the tool's was denied. Without the medium or its answer, the case is unmeasured.
folders="$evidence/container-folders.txt"
# check_denied_nothing FILE — no SELinux denial of the folder check's domain, the tool's or the hooks' in the window FILE
# reports, and none of the engine's (olivares_t, which the test binary runs as) on a session's domain, on any process's
# entry in /proc or on the control groups (cgroup_t, where it reads a container's members): the binding reads the run's
# own processes only, so a denied read is a defect.
check_denied_nothing() {
  grep -q '^denials:' "$1" || return 1
  ! grep -E 'avc: +denied' "$1" | grep -qE 'scontext=[^ ]*:(olivares_container_relay_t|olivares_tool_t|olivares_hook_t|olivares_container_hook_t):' &&
    ! grep -E 'avc: +denied' "$1" | grep -E 'scontext=[^ ]*:olivares_t:' |
      grep -qE 'tcontext=[^ ]*:(olivares_tool_t|olivares_cmd_t|olivares_hook_t|olivares_container_hook_t|olivares_container_relay_t|cgroup_t):|path="/proc/|name="[0-9]+" '
}
if [ -z "$folders_medium" ] || ! grep -q '^tests exit ' "$folders" 2>/dev/null; then
  unable "the container folder check: no medium or no answer from the guest (read $evidence/container-folders-build.log and $folders)"
else
  check the_image_enforces_selinux holds "$folders" "enforcing Enforcing"
  control the_image_enforces_selinux holds "$(counterfeit_text 'enforcing Permissive')" "enforcing Enforcing"
  check a_container_session_starts_in_its_folder_at_rest holds "$folders" \
    "--- PASS: TestAContainerSeesTheDeviceAndInodeOfTheFolderTheEngineHolds"
  control a_container_session_starts_in_its_folder_at_rest holds \
    "$(counterfeit_text '--- FAIL: TestAContainerSeesTheDeviceAndInodeOfTheFolderTheEngineHolds')" \
    "--- PASS: TestAContainerSeesTheDeviceAndInodeOfTheFolderTheEngineHolds"
  check a_swapped_folder_is_not_the_containers holds "$folders" "--- PASS: TestAContainerSessionGetsTheHeldFolderOrDoesNotStart"
  control a_swapped_folder_is_not_the_containers holds \
    "$(counterfeit_text '--- FAIL: TestAContainerSessionGetsTheHeldFolderOrDoesNotStart')" \
    "--- PASS: TestAContainerSessionGetsTheHeldFolderOrDoesNotStart"
  check a_swapped_folder_is_refused_as_not_the_one_checked holds "$folders" \
    "the session did not start: The folder's root was replaced while it was being opened"
  control a_swapped_folder_is_refused_as_not_the_one_checked holds \
    "$(counterfeit_text 'the session did not start: The session was not started: the folder could not be checked')" \
    "the session did not start: The folder's root was replaced while it was being opened"
  check a_container_session_is_its_runs_at_the_engine holds "$folders" "--- PASS: TestContainerSessionOnTheHostNetworkIsItsRun"
  control a_hooks_call_is_its_runs_at_the_engine holds \
    "$(counterfeit_text '--- FAIL: TestAHookOfTheSessionIsItsRun')" "--- PASS: TestAHookOfTheSessionIsItsRun"
  check a_hooks_call_is_its_runs_at_the_engine holds "$folders" "--- PASS: TestAHookOfTheSessionIsItsRun"
  control a_container_session_is_its_runs_at_the_engine holds \
    "$(counterfeit_text '--- FAIL: TestContainerSessionOnTheHostNetworkIsItsRun')" \
    "--- PASS: TestContainerSessionOnTheHostNetworkIsItsRun"
  check a_session_starts_in_a_repository_with_its_configuration_read_only holds "$folders" \
    "--- PASS: TestASessionStartsInARepositoryFolderWithItsConfigurationReadOnly"
  control a_session_starts_in_a_repository_with_its_configuration_read_only holds \
    "$(counterfeit_text '--- FAIL: TestASessionStartsInARepositoryFolderWithItsConfigurationReadOnly')" \
    "--- PASS: TestASessionStartsInARepositoryFolderWithItsConfigurationReadOnly"
  check the_folder_check_was_denied_nothing check_denied_nothing "$folders"
  control the_folder_check_was_denied_nothing check_denied_nothing \
    "$(counterfeit_text 'denials:
audit: type=1400 audit(1.0:9): avc:  denied  { getattr } for  pid=2001 comm="engine" path="/workspace" scontext=system_u:system_r:olivares_container_relay_t:s0:c1,c2 tcontext=system_u:object_r:olivares_workspace_t:s0 tclass=dir permissive=0')"
  control the_engine_read_a_container_group_whole check_denied_nothing \
    "$(counterfeit_text 'denials:
audit: type=1400 audit(1.0:11): avc:  denied  { getattr } for  pid=2003 comm="engine" path="/sys/fs/cgroup/machine.slice/libpod-0.scope/container/cgroup.procs" dev="cgroup2" ino=7 scontext=system_u:system_r:olivares_t:s0 tcontext=system_u:object_r:cgroup_t:s0 tclass=file permissive=0')"
  control the_engine_read_only_the_runs_own_processes check_denied_nothing \
    "$(counterfeit_text 'denials:
audit: type=1400 audit(1.0:10): avc:  denied  { search } for  pid=2002 comm="engine" name="3141" dev="proc" ino=1 scontext=system_u:system_r:olivares_t:s0 tcontext=system_u:system_r:olivares_hook_t:s0 tclass=dir permissive=0')"
fi

check the_console_showed_the_label holds "$console" "$console_label"
control the_console_showed_the_label holds "$(counterfeit_text 'login:')" "$console_label"

say "failed: $failures; unmeasured: $unmeasured"
[ "$failures" -gt 0 ] && exit 1
[ "$unmeasured" -gt 0 ] && exit 2
exit 0
