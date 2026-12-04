#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# run.sh [--image ID] [--] COMMAND [ARG...] — run COMMAND in the image build's host toolbox (Containerfile beside this
# file), so the host needs only docker, Go and /dev/kvm. The qualification delivery, attempt.py, the formats, the boot
# battery and the NoCloud seed then take their tools from the toolbox; the AlmaLinux builder still runs on the host's
# docker, through its socket. The toolbox is privileged (KIWI and the preflight loop-mount images) and gets /dev, so a
# loop device created during the build is there too. The builder is started by the host's docker and names host paths,
# so the current directory, TMPDIR, RUNNER_TEMP and the Go caches are mounted at their own paths, and the host's Go
# toolchain read-only. When COMMAND ends, the files root wrote in the writable ones are handed back to the caller; the
# Go toolchain is never written or handed back. Without --image the toolbox
# is built first (docker's cache makes a rebuild of the same Containerfile instant).
# Why the toolbox stays privileged: it holds the host's docker socket, through which it starts the builders, and that
# socket alone gives whatever runs here root on the host (`docker run --privileged -v /:/host` is one call away), so no
# capability set would confine it; it runs this repository's scripts, and the package scriptlets run in the builders
# it starts. What a scriptlet in an image root could reach by mistake is held where the kernel does not namespace it:
# the host's kernel.* sysctls are compared around the whole run (sysctl-guard.sh, below), and its audit configuration
# answers no container in its own PID namespace, as the toolbox and every builder are (confined-builder.sh;
# test_builder_confinement.py).
# Exit: COMMAND's status; 2 usage; 3 docker not usable; 4 COMMAND ended well but changed a host kernel.* sysctl.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
image=
while [ $# -gt 0 ]; do
  case $1 in
    --image) image=${2:?run.sh: --image needs an image ID}; shift 2 ;;
    --) shift; break ;;
    *) break ;;
  esac
done
[ $# -gt 0 ] || { echo "usage: run.sh [--image ID] [--] COMMAND [ARG...]" >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "run.sh: docker is not usable by $(id -un)" >&2; exit 3; }
if [ -z "$image" ]; then
  iid=$(mktemp)
  trap 'rm -f -- "$iid"' EXIT   # the trap below keeps removing it
  docker build --quiet --iidfile "$iid" --file "$here/Containerfile" "$here" >/dev/null
  image=$(cat "$iid")
  rm -f "$iid"
fi
goroot=${GOROOT:-$(go env GOROOT 2>/dev/null || true)}
mounts=() dirs=()
[ -n "$goroot" ] && [ -d "$goroot" ] && mounts+=(-v "$goroot:$goroot:ro")
for dir in "$PWD" "${TMPDIR:-}" "${RUNNER_TEMP:-}" "${GOPATH:-}" "${GOCACHE:-}" "${GOMODCACHE:-}"; do
  [ -n "$dir" ] && [ -d "$dir" ] || continue
  case " ${dirs[*]-} " in *" $dir "*) continue ;; esac
  mounts+=(-v "$dir:$dir") dirs+=("$dir")
done
envs=()
for name in GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GITHUB_JOB GITHUB_REF GITHUB_SHA GITHUB_REPOSITORY GITHUB_WORKSPACE \
            GITHUB_OUTPUT GITHUB_ENV GITHUB_STEP_SUMMARY RUNNER_TEMP RUNNER_NAME TMPDIR VERSION EDITION FIRMWARE \
            ACCELERATOR GOPATH GOCACHE GOMODCACHE GOFLAGS GOTOOLCHAIN PYTHONDONTWRITEBYTECODE; do
  [ -n "${!name:-}" ] && envs+=(-e "$name")
done
kvm=()
[ -c /dev/kvm ] && kvm=(--device /dev/kvm)
# The toolbox is privileged, where the host's kernel.* sysctls are writable (the builders' /proc is read-only): the
# build must leave them as it found them (sysctl-guard.sh). A change fails the step with status 4 and names the key.
before=$(mktemp)
trap 'rm -rf -- "${iid:-}"; rm -f "$before"' EXIT
bash "$here/sysctl-guard.sh" snapshot "$before"
status=0
# The preflight records the runner image in its receipt; here that is the toolbox itself.
docker run --rm --privileged "${kvm[@]}" -v /dev:/dev -v /var/run/docker.sock:/var/run/docker.sock \
  "${mounts[@]}" -w "$PWD" "${envs[@]}" -e ImageOS=debian13-toolbox -e ImageVersion="$image" \
  -e PATH="${goroot:+$goroot/bin:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  -e HOST_IDS="$(id -u):$(id -g)" -e HOST_DIRS="${dirs[*]}" "$image" \
  bash -c 'status=0; "$@" || status=$?; for d in $HOST_DIRS; do chown -R --from=0:0 "$HOST_IDS" "$d"; done; exit "$status"' run.sh "$@" ||
  status=$?
if ! bash "$here/sysctl-guard.sh" compare "$before" && [ "$status" -eq 0 ]; then
  status=4
fi
exit "$status"
