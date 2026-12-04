# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Sourced by kiwi/build.sh and anaconda/build.sh: the container options of the two image builders (#6739).
# They replace --privileged, which made /proc/sys writable (the host's kernel.* keys are not namespaced) and gave the
# build every capability. A disk image needs loop devices and mounts: KIWI documents SYS_ADMIN and MKNOD for container
# mode (appliance/images/toolchain/almalinux10/input-lock.json: invocation.required_capabilities), AUDIT_WRITE lets its
# package scriptlets (useradd, groupadd) send their audit records, and the device rules open only the loop, loop-control,
# device-mapper and extended-block devices of the host's /dev the build uses. AUDIT_CONTROL is not given: the kernel
# takes audit status and rule messages only from its initial PID namespace (kernel/audit.c, audit_netlink_ok, before it
# reads the capability), and every builder runs in its own, where auditctl -s and -l answer EPERM even with the
# capability (measured 2026-11-27 on a CI host, kernel 6.8; with --pid host the same container reads them), so no
# builder is given the host's PID namespace (test_builder_confinement.py); the loginuid it would also let a process
# change is written through /proc, which confine.sh makes read-only. AppArmor's default profile refuses mount(2) and an SELinux
# label would confine /dev; neither is a capability, so both are lifted for this container only. Seccomp is not
# touched: the runtime's default profile stays. The image's own container build (the session image, rootful Podman
# in the image root) runs in buildah's chroot isolation here (appliance/layer/base/session-image.sh), which asks the
# builder for no keyring, cgroup or BPF call. The container starts through confine.sh, which makes /proc read-only
# for the whole build.
# usage in a script, after sourcing this file:
#   docker run "${CONFINED_BUILDER_ARGS[@]}" [--volume /dev:/dev "${CONFINED_BUILDER_DISK_ARGS[@]}"] ... IMAGE "$CONFINED_BUILDER_ENTRY" COMMAND...
#   docker run "${CONFINED_BUILDER_ARGS[@]}" "${CONFINED_BUILDER_LOOP_ARGS[@]}" ... IMAGE "$CONFINED_BUILDER_ENTRY" COMMAND...
# CONFINED_BUILDER_DISK_ARGS is for a build that creates disk images (KIWI). The installer build makes no disk image, but
# mkksiso rebuilds the medium's EFI boot image with lorax's mkefiboot, which attaches a loop device (`losetup --find`),
# formats it and mounts it (`losetup --find --show` exits 1 without them): CONFINED_BUILDER_LOOP_ARGS gives
# it the host's /dev and the loop and loop-control devices only, with no further capability.
CONFINED_BUILDER_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
CONFINED_BUILDER_ENTRY=/olivares-confine
CONFINED_BUILDER_ARGS=(
  --cap-add SYS_ADMIN
  --security-opt apparmor=unconfined --security-opt label=disable
  --volume "$CONFINED_BUILDER_DIR/confine.sh:$CONFINED_BUILDER_ENTRY:ro"
)
CONFINED_BUILDER_LOOP_ARGS=(
  --volume /dev:/dev --device-cgroup-rule 'b 7:* rwm' --device-cgroup-rule 'c 10:237 rwm'
)
CONFINED_BUILDER_DISK_ARGS=(
  --cap-add MKNOD --cap-add AUDIT_WRITE
  --device-cgroup-rule 'b 7:* rwm' --device-cgroup-rule 'c 10:237 rwm'
  --device-cgroup-rule 'c 10:236 rwm' --device-cgroup-rule 'b 252:* rwm' --device-cgroup-rule 'b 253:* rwm'
  --device-cgroup-rule 'b 254:* rwm' --device-cgroup-rule 'b 259:* rwm'
)
