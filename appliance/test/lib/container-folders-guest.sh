#!/bin/sh
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# container-folders-guest.sh MEDIUM — a container session's folder check on the booted, enforcing image. nocloud-probe.sh
# hands it to the guest on a medium of its own, with sessions.test, the session module's tests built from the same tree
# as the image's product, and container-folder-tool, the tool stand-in (modules/sessions/testdata/containerfoldertool). It runs as root from the probe's unit, never part of the image, and prints what it measured.
#
# The test binary runs as the engine runs: the engine's user, the engine's SELinux domain (olivares_t), its environment
# file and no_new_privileges, and the engine's own launch code for a container (NewContainerRunner), with the image's
# rootless podman and its session image. It is labelled as the engine's program (olivares_exec_t), and a copy of it as an
# installed tool (olivares_tool_exec_t) stands in for the tool; the folders are made under the registered workspaces'
# root, so they carry the workspace's label. The engine's data directory is named to them
# (OLIVARES_TEST_CONTAINER_DATA), so the keys of a container's folder check and relay are in a run's own directory there,
# labelled olivares_run_t, as the engine keeps them. The engine's program is named to them too
# (OLIVARES_TEST_HOOK_PROGRAM), so a session's tool runs its real claude-hook through a shell. Five tests run:
#   TestAContainerSeesTheDeviceAndInodeOfTheFolderTheEngineHolds  a folder at rest: the session starts in it;
#   TestAContainerSessionGetsTheHeldFolderOrDoesNotStart          the folder's name swapped for a link to another folder
#                                                                after the engine checked it (by this root shell, the
#                                                                actor that can): refused, as not the folder checked;
#   TestContainerSessionOnTheHostNetworkIsItsRun                 a container session with no network policy calls the
#                                                                engine's endpoint from its own container: admitted, and
#                                                                another run's process with the same bearer refused;
#   TestAHookOfTheSessionIsItsRun                                a session with no network policy calls the engine's hook
#                                                                endpoint from its hook (tool, shell, hook domains):
#                                                                admitted;
#   TestASessionStartsInARepositoryFolderWithItsConfigurationReadOnly  a native session in a repository, a linked worktree
#                                                                and a repository with a submodule, made under the
#                                                                workspaces' root (OLIVARES_TEST_GIT_FOLDERS): it starts,
#                                                                commits, and cannot write .git/config, .git/hooks or
#                                                                config.worktree, which its mount layer binds read-only.
# Then the kernel's denials of the window. Each line the host asserts on is printed here; nothing is decided here.
set -u
medium=${1:?usage: container-folders-guest.sh MEDIUM}
say() { printf '%s\n' "$*"; }

say "enforcing $(getenforce 2>&1)"
say "policy $(rpm -q olivares-selinux 2>&1)"
uid=$(id -u olivares 2>/dev/null) || { say "UNMEASURED: the image has no olivares user"; exit 0; }
[ -r "$medium/sessions.test" ] || { say "UNMEASURED: the medium carries no sessions.test"; exit 0; }
[ -r "$medium/container-folder-tool" ] || { say "UNMEASURED: the medium carries no container-folder-tool"; exit 0; }

tools=/var/lib/olivares/tools/.folder-check-probe
folders=/var/lib/olivares/workspaces/.folder-check-probe
rm -rf "$tools" "$folders"
for root in /var/lib/olivares/tools /var/lib/olivares/workspaces; do
  [ -d "$root" ] || install -d -o olivares -g olivares -m 0750 "$root"
done
install -d -o olivares -g olivares -m 0755 "$tools" "$folders"
install -o olivares -g olivares -m 0755 "$medium/sessions.test" "$tools/engine"
# The tool is the standard-library stand-in, not a copy of sessions.test: that one links rs/xid, whose init follows
# /sys/class/dmi/id in a session image with an empty machine id, an AVC of olivares_tool_t no real tool causes.
install -o olivares -g olivares -m 0755 "$medium/container-folder-tool" "$tools/tool"
# The repository session's shell (OLIVARES_TEST_GIT_SHELL): a session's program enters the tool's domain only from an
# installed tool's label, which a copy of the image's shell under the tools' root carries.
install -o olivares -g olivares -m 0755 /bin/sh "$tools/sh"
restorecon -R /var/lib/olivares/tools /var/lib/olivares/workspaces
chcon -t olivares_exec_t "$tools/engine"
ls -Zd "$tools/engine" "$tools/tool" "$tools/sh" "$folders" 2>&1 | sed 's/^/label /'

# Wait briefly for the engine user's Podman socket and the image loaded by session-image.sh.
# The socket activates podman.service on demand, so an idle service can coexist with a working engine.
# Asked as the user itself, on the user's own bus. «systemctl --user -M olivares@» reaches the user's manager through a
# transient unit of PID 1 that is handed this script's pipes, and the enforcing policy refuses PID 1 a pipe of the
# probe's domain (avc: denied { write } … scontext=init_t tcontext=initrc_t tclass=fifo_file): the call never answers.
as_user() {
  runuser -u olivares -- env XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" "$@"
}
podman_ready() {
  [ "$(as_user systemctl --user is-active podman.socket 2>&1)" = active ] &&
    as_user podman image exists localhost/olivares-session:latest >/dev/null 2>&1
}
waited=0
until podman_ready || [ "$waited" -ge 60 ]; do
  sleep 2
  waited=$((waited + 2))
done
say "user podman.socket $(as_user systemctl --user is-active podman.socket 2>&1); session image $(as_user podman image exists localhost/olivares-session:latest >/dev/null 2>&1 && echo present || echo absent) after ${waited}s"
say "probe domain $(id -Z 2>&1)"

# The swapped-folder test's attacker step is this root shell's (container_held_folder_linux_test.go swapFolder): the
# engine's domain and a tool's may not make a link in a workspace. The test writes .swap-request in its probe folder
# (the folder, then the folder the link must lead to); this moves the folder aside, links the name to the other folder
# and answers .swap-done. It ends with the tests.
swapper() {
  while :; do
    for request in "$folders"/*/.swap-request; do
      [ -f "$request" ] || continue
      dir=${request%/.swap-request}
      { read -r folder; read -r other; } < "$request"
      case "$folder:$other" in "$dir"/*:"$dir"/*) ;; *) say "swap refused: $folder -> $other is not under $dir"; rm -f "$request"; continue ;; esac
      mv "$folder" "$folder.real" && ln -s "$other" "$folder" && say "swap made: $(ls -ld "$folder" | sed 's/.* \//\//')" &&
        : > "$dir/.swap-done"
      rm -f "$request"
    done
    sleep 0.2
  done
}
swapper &
swapper_pid=$!

# The engine unit's own environment (its drop-ins name the runtime, CONTAINER_HOST and XDG_RUNTIME_DIR).
set --
for kv in $(systemctl show -p Environment --value olivares.service); do
  set -- "$@" -E "$kv"
done
say "engine environment: $*"

# The tests write to the journal, as the engine's own unit does, and are read back from it: with --pipe PID 1 is handed
# this script's descriptors, which the policy refuses it, and the unit never starts («Connection reset by peer»).
unit="olivares-folder-check-$$"
start=$(date +%s)
sleep 1
systemd-run --quiet --wait --unit="$unit" --uid=olivares --gid=olivares \
  -p SELinuxContext=system_u:system_r:olivares_t:s0 -p NoNewPrivileges=yes \
  -p EnvironmentFile=-/etc/olivares/olivares.env -p WorkingDirectory=/var/lib/olivares \
  -E HOME=/var/lib/olivares -E PATH=/usr/local/bin:/usr/bin:/bin -E TMPDIR=/tmp "$@" \
  -E OLIVARES_TEST_CONTAINER_RUNTIME=podman -E OLIVARES_TEST_CONTAINER_IMAGE=localhost/olivares-session:latest \
  -E OLIVARES_TEST_REQUIRE_CONTAINER_RUNTIME=1 -E OLIVARES_TEST_CONTAINER_FOLDERS="$folders" \
  -E OLIVARES_TEST_CONTAINER_TOOL="$tools/tool" -E OLIVARES_TEST_CONTAINER_SWAP=request \
  -E OLIVARES_TEST_CONTAINER_DATA=/var/lib/olivares -E OLIVARES_TEST_HOOK_PROGRAM=/usr/bin/olivares \
  -E OLIVARES_TEST_GIT_FOLDERS="$folders" -E OLIVARES_TEST_GIT_SHELL="$tools/sh" \
  "$tools/engine" -test.v -test.count=1 -test.timeout=10m \
  -test.run '^(TestAContainerSeesTheDeviceAndInodeOfTheFolderTheEngineHolds|TestAContainerSessionGetsTheHeldFolderOrDoesNotStart|TestContainerSessionOnTheHostNetworkIsItsRun|TestAHookOfTheSessionIsItsRun|TestASessionStartsInARepositoryFolderWithItsConfigurationReadOnly)$' 2>&1
rc=$?
kill "$swapper_pid" 2>/dev/null; wait "$swapper_pid" 2>/dev/null
journalctl --sync >/dev/null 2>&1
journalctl -u "$unit.service" --since "@$start" --no-pager -o cat 2>&1
say "unit $(systemctl show -p Result -p ExecMainStatus "$unit.service" 2>&1 | tr '\n' ' ')"
systemctl reset-failed "$unit.service" >/dev/null 2>&1
say "tests exit $rc"
sleep 2
say "denials:"
journalctl --since "@$start" --no-pager -o cat 2>/dev/null | grep -E 'avc: +denied' || say "none"
rm -rf "$tools" "$folders"
