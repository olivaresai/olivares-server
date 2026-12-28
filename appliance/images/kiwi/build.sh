#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# build.sh — one appliance root, built by the pinned KIWI NG inside the pinned container.
#
# It stages what the build may read (the description, the appliance's own packages, and the
# dracut modules of the same pinned KIWI release as the package dracut-kiwi-oem-dump, which
# KIWI's runtime check for an installer medium requires by name and neither Debian 13 nor AlmaLinux 10
# (EPEL 10 packages 11.1.1 only) ships at that release, built in the builder by dracut_package.py), runs the builder in a
# container with the capabilities KIWI documents for container mode and the host's /dev shared - a
# disk image needs loop devices; host/confined-builder.sh lists them, and /proc is read-only for the whole build so the
# build cannot change the host's kernel settings - and writes a manifest naming every input by digest. The
# formats (appliance/images/formats) are assembled from what it leaves in the target
# directory; this script formats nothing itself.
#
# usage: build.sh [--base almalinux10|debian13] [--edition server|desktop] [--arch amd64] [--firmware nonfree|free]
#                 --receipt FILE --attempt ID --image-id sha256:ID --accelerator kvm|tcg
#                 [--package-dir DIR] [--qualification-key FINGERPRINT] [--target-dir DIR]
#                 --channel release|rc-test --channel-key FILE
#        build.sh --config-preflight [the same inputs] prepares the root and runs its config.sh, then stops before disk creation.
#        build.sh --print-plan [any option above]
#   --base almalinux10, the default, is the shipping AlmaLinux 10 base on the AlmaLinux builder
#   (toolchain/almalinux10); debian13 is the Debian 13 base, not shipping, on the Debian builder
#   with the product's .debs, which --deb-dir (the same option as --package-dir, for debian13 only)
#   names.
#   --edition server, the default, builds the almalinux10-server-amd64 profile; desktop builds
#   almalinux10-desktop-amd64, the server profile plus GNOME, on the almalinux10 base only.
#   On AlmaLinux, --package-dir is the signed rpm-md tree the product package pipeline delivers with its delivery.json and
#   the package-repository key; delivery_check.py refuses it before KIWI unless its key is the
#   release key pinned in package-repository-key.json, or the throwaway key --qualification-key
#   names, and the manifest then records the build as not a release. That key verifies the packages at build time only:
#   the image trusts its channel's key, the one public key --channel-key names, which channel_key.py checks against the
#   fingerprint package-repository-key.json pins for --channel (release: the production key; rc-test: the rehearsal key
#   of the private candidate channel). A build of the AlmaLinux base without both, with another channel, another key or a
#   file of more than one key does not start; the key is installed at /etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository
#   and the manifest records the channel and its key. The channel's repository file and licensing origin go with its key
#   (channel_routes of package-repository-key.json, checked with it by channel_key.py): a channel whose origin is not the
#   product's default replaces the image's /etc/yum.repos.d/olivares.repo with its own and names its origin in
#   /etc/olivares-appliance/licensing-endpoint; the release channel keeps the public repository olivares-appliance-base
#   ships and names none. config.sh checks the root against the record (channel_route.sh). VERSION (from the environment:
#   X.Y for a release, 0.0.0-dev for a qualification) names the release outputs
#   release_outputs.py writes beside the images after KIWI, from the source pin of this checkout,
#   which must be clean.
#   --print-plan prints the two builder commands offline and runs nothing. It reads no receipt,
#   package or WORK_DIR; an identity not given is shown as a placeholder, one given must be exact.
#   exit 0  the build finished and the manifest is written, or the plan was printed
#   exit 1  the build ran and failed, including any builder command after admission whatever
#           status it returned (logged raw), or current admission of the builder was refused, or
#           (AlmaLinux) the delivered product repository or the channel key was refused before any container
#   exit 2  it could not run: an unknown option, base, edition, architecture or firmware; a package
#           the image must install that nobody staged; no receipt; a malformed attempt, image
#           or accelerator; no WORK_DIR; a work or output directory that is not new; or (AlmaLinux) no
#           VERSION of X.Y or 0.0.0-dev, no clean source pin, no channel of release or rc-test, or no channel key.
#           An inability is never a pass.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)

base=${BASE:-almalinux10}
edition=server
arch=amd64
firmware=${FIRMWARE:-nonfree}
package_dir=${PACKAGE_DIR:-${DEB_DIR:-$repo/dist}}
target_dir=${TARGET_DIR:-$repo/dist/appliance}
print_plan=false
config_preflight=false
runtime=docker
receipt=""
attempt=""
image_id=""
accelerator=""
qualification_key=""
channel=""
channel_key=""
product_source_root=${PRODUCT_SOURCE_ROOT:-}
expected_product_tree=${EXPECTED_PRODUCT_TREE:-}
expected_product_commit=${EXPECTED_PRODUCT_COMMIT:-}
recipe_source_root=${RECIPE_SOURCE_ROOT:-}
expected_recipe_tree=${EXPECTED_RECIPE_TREE:-}
expected_recipe_commit=${EXPECTED_RECIPE_COMMIT:-}
deb_dir_option=false

die() { printf 'build.sh: %s\n' "$*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case $1 in
    --base) base=${2:?}; shift 2 ;;
    --edition) edition=${2:?}; shift 2 ;;
    --arch) arch=${2:?}; shift 2 ;;
    --firmware) firmware=${2:?}; shift 2 ;;
    --package-dir) package_dir=${2:?}; shift 2 ;;
    --deb-dir) package_dir=${2:?}; deb_dir_option=true; shift 2 ;;
    --qualification-key) qualification_key=${2:?}; shift 2 ;;
    --channel) channel=${2:?}; shift 2 ;;
    --channel-key) channel_key=${2:?}; shift 2 ;;
    --product-source-root) product_source_root=${2:?}; shift 2 ;;
    --expected-product-tree) expected_product_tree=${2:?}; shift 2 ;;
    --expected-product-commit) expected_product_commit=${2:?}; shift 2 ;;
    --recipe-source-root) recipe_source_root=${2:?}; shift 2 ;;
    --expected-recipe-tree) expected_recipe_tree=${2:?}; shift 2 ;;
    --expected-recipe-commit) expected_recipe_commit=${2:?}; shift 2 ;;
    --target-dir) target_dir=${2:?}; shift 2 ;;
    --receipt) receipt=${2:?}; shift 2 ;;
    --attempt) attempt=${2:?}; shift 2 ;;
    --image-id) image_id=${2:?}; shift 2 ;;
    --accelerator) accelerator=${2:?}; shift 2 ;;
    --config-preflight) config_preflight=true; shift ;;
    --print-plan) print_plan=true; shift ;;
    -h|--help) awk 'NR >= 6 { if (!/^#/) exit; print }' "$0"; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

# The server and desktop profiles use the same image description. The desktop profile adds
# GNOME to the server package set. Both build for amd64.
case $edition in
  server|desktop) ;;
  *) die "EDITION is server or desktop, not $edition" ;;
esac
[ "$arch" = amd64 ] || die "this recipe delivers amd64 only, not $arch"
case $firmware in
  nonfree|free) ;;
  *) die "FIRMWARE is nonfree or free, not $firmware" ;;
esac

# The base: its profile, its firmware profile, its builder (toolchain and lock) and the kind of
# package its local repository holds. AlmaLinux 10 ships; Debian 13 stays buildable
# by name while its own tests hold.
case $base in
  almalinux10)
    overlay="almalinux10-$edition-amd64"; firmware_profile=almalinux10-firmware; kind=rpm
    toolchain="$repo/appliance/images/toolchain/almalinux10" ;;
  debian13)
    [ "$edition" = server ] || die "the Debian 13 base builds the server profile only, not $edition"
    overlay=debian13-server-amd64; firmware_profile=firmware-nonfree; kind=deb
    toolchain="$repo/appliance/images/toolchain" ;;
  *) die "BASE is almalinux10 (shipping) or debian13, not $base" ;;
esac
profiles=("$overlay")
lock="$toolchain/input-lock.json"
# The release outputs are named from VERSION alone (olivares-appliance-VERSION-...): X.Y for a release, X.Y-rc.N for a candidate,
# or the development version for a qualification. It is never derived from git, a date or a file; a build that cannot name its
# outputs does not start.
version=${VERSION:-}
if [ "$kind" = rpm ] && [ "$print_plan" != true ] && ! python3 -I "$here/image_version.py" "$version" >/dev/null; then
  die "VERSION is X.Y.Z, X.Y.Z-rc.N or 0.0.0-dev, not '$version'"
fi
if [ "$deb_dir_option" = true ] && [ "$base" != debian13 ]; then
  die "--deb-dir names .debs, for --base debian13 only; the AlmaLinux base reads --package-dir"
fi
if [ "$kind" = deb ] && { [ -n "$channel" ] || [ -n "$channel_key" ]; }; then
  die "--channel and --channel-key name the AlmaLinux image's package-repository key; the Debian 13 base installs none"
fi
# Redistributable firmware by default: it is what the official Debian installer has carried
# since bookworm, it is AlmaLinux's linux-firmware, and it is the difference between booting and
# not booting on most server network and storage controllers. FIRMWARE=free omits it for a
# 100% free image.
if [ "$firmware" = nonfree ]; then
  profiles+=("$firmware_profile")
fi

# The two packages the image installs from the appliance's own repository. The product is the
# community edition that the image ships installed; the layer provides first boot.
required_packages=(olivares olivares-appliance-base)

# The prerequisite is the only builder owner. A proposed identity is not admission, and an
# identity must be exact: only --print-plan may leave one open, and shows a placeholder.
exact() {  # VALUE PATTERN MESSAGE
  if [ -z "$1" ] && [ "$print_plan" = true ]; then
    return 0
  fi
  [[ "$1" =~ $2 ]] || die "$3"
}
exact "$attempt" '^[0-9a-f]{32}$' "an exact attempt ID is required"
exact "$image_id" '^sha256:[0-9a-f]{64}$' "an immutable builder image ID is required"
exact "$accelerator" '^(kvm|tcg)$' "an explicit kvm or tcg accelerator is required"

# The product repository's key (AlmaLinux): the release key the recipe pins, or a throwaway key a
# qualification build names explicitly. The package repository scripts sign the in-build dracut RPM with a per-build
# key; they are composed into scripts/ before this recipe (REPO_SCRIPTS_DIR names another place).
expected_key=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_fingerprint"])' \
  "$here/package-repository-key.json")
release=true
if [ -n "$qualification_key" ]; then
  [[ "$qualification_key" =~ ^[0-9A-F]{40}$ ]] || die "--qualification-key is an upper-case 40-hex OpenPGP fingerprint"
  expected_key=$qualification_key
  release=false
fi
repo_scripts=${REPO_SCRIPTS_DIR:-$repo/scripts}
# The key the image trusts once installed (AlmaLinux): its channel's, never the delivery's, checked before any container.
channel_fingerprint=""
channel_route=""
if [ "$print_plan" != true ] && [ "$kind" = rpm ]; then
  case $channel in
    release|rc-test) ;;
    *) die "--channel is release or rc-test, not '$channel': the image trusts its channel's package-repository key" ;;
  esac
  [ -n "$channel_key" ] || die "no --channel-key: the $channel channel's package-repository key must reach the build"
  status=0
  channel_route=$(python3 "$here/channel_key.py" "$channel" "$channel_key") || status=$?
  if [ "$status" -eq 1 ]; then
    printf 'build.sh: the %s channel key %s is refused\n' "$channel" "$channel_key" >&2
    exit 1
  fi
  [ "$status" -eq 0 ] || die "the $channel channel key $channel_key cannot be checked"
  read -r channel_fingerprint channel_baseurl channel_endpoint channel_repository <<< "$channel_route"
fi

# NAME_VERSION_ARCH.deb, or NAME-VERSION-RELEASE.ARCH.rpm, whose version starts with a digit.
staged_package() {
  if [ "$kind" = deb ]; then
    find "$package_dir" -maxdepth 1 \( -name "$1_*.deb" -o -name "$1.deb" \) 2>/dev/null | sort | head -n 1
  else
    find "$package_dir" -maxdepth 1 \( -name "$1-[0-9]*.rpm" -o -name "$1.rpm" \) 2>/dev/null | sort | head -n 1
  fi
}
delivery_record=""
if [ "$print_plan" != true ] && [ "$kind" = rpm ]; then
  status=0
  delivery_record=$(python3 "$here/delivery_check.py" --package-dir "$package_dir" --expected-fingerprint "$expected_key") \
    || status=$?
  if [ "$status" -eq 1 ]; then
    printf 'build.sh: the delivered product repository is refused (expected key %s)\n' "$expected_key" >&2
    exit 1
  fi
  [ "$status" -eq 0 ] || die "the delivered product repository cannot be checked (expected key $expected_key)"
  for script in rpm-payload-sign.py render-rpm-repodata.py; do
    [ -f "$repo_scripts/$script" ] || die "the package repository script $script is not in $repo_scripts: compose the package repository scripts before this recipe"
  done
  source_verify_args=()
  [ -z "$product_source_root" ] || source_verify_args+=(--product-source-root "$product_source_root")
  [ -z "$expected_product_tree" ] || source_verify_args+=(--expected-product-tree "$expected_product_tree")
  [ -z "$expected_product_commit" ] || source_verify_args+=(--expected-product-commit "$expected_product_commit")
  [ -z "$recipe_source_root" ] || source_verify_args+=(--recipe-source-root "$recipe_source_root")
  [ -z "$expected_recipe_tree" ] || source_verify_args+=(--expected-recipe-tree "$expected_recipe_tree")
  [ -z "$expected_recipe_commit" ] || source_verify_args+=(--expected-recipe-commit "$expected_recipe_commit")
  source_pin=$(python3 "$here/release_outputs.py" pin --source-root "$repo" --version "$version" --edition "$edition" "${source_verify_args[@]}") \
    || die "the release outputs need the verified source pin for $version"
  printf 'source pin: %s\n' "$source_pin"
fi
if [ "$print_plan" != true ]; then
  if [ ! -d "$package_dir" ]; then
    die "no package directory at $package_dir: build the packages first (task appliance:package:base and the product package)"
  fi
  missing=()
  for pkg in "${required_packages[@]}"; do
    if [ "$kind" = deb ] && [ -z "$(staged_package "$pkg")" ]; then
      missing+=("$pkg")
    fi
  done
  if [ ${#missing[@]} -gt 0 ]; then
    die "the image must install ${missing[*]}, and no such $kind package is in $package_dir"
  fi
  [ -r "$receipt" ] || die "a same-job prerequisite receipt is required"
  [ -n "${WORK_DIR:-}" ] || die "the same-job owner must provide its exclusive WORK_DIR"
fi
kiwi_version=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["toolchain"]["kiwi"]["upstream_version"])' "$lock")
base_image=$(sed -n 's/^FROM //p' "$toolchain/Containerfile" | head -n 1)
work=${WORK_DIR:-<WORK_DIR>}
attempt=${attempt:-<attempt-id>}
image_id=${image_id:-<admitted-sha256-image-id>}
accelerator=${accelerator:-<kvm|tcg>}
stage="$work/description"
packages="$work/packages"
build_packages="$work/build-packages"
almalinux="$work/almalinux"

profile_args=()
for profile in "${profiles[@]}"; do profile_args+=(--profile "$profile"); done

# The two commands this build is. They are printed before they run - and printed INSTEAD of
# running with --print-plan - because a build nobody can read is a build nobody can repeat.
# The stage step: the dracut package from the admitted builder's modules, then the local
# repository's index (dpkg-scanpackages on Debian; createrepo_c with gzip metadata on AlmaLinux, which
# the index check reads), and the check that the index lists the dracut package.
stage_modules='set -eux
    mkdir -p /work/stage/usr/lib/dracut/modules.d
    modules=$(python3 -c "import json; print(json.load(open(\"/toolchain/input-lock.json\"))[\"toolchain\"][\"dracut_modules_dir\"])")
    cp -a "$modules/." /work/stage/usr/lib/dracut/modules.d/
    converter="/work/description/$OLIVARES_DOCUMENT_OVERLAY/usr/lib/olivares/markitdown"
    python3 -m venv --copies --without-pip "$converter"
    python3 -m pip --python "$converter/bin/python3" install --only-binary=:all: --require-hashes -r "/work/description/$OLIVARES_DOCUMENT_OVERLAY/usr/share/olivares/documents/requirements.txt"'
if [ "$kind" = deb ]; then
  stage_index='
    python3 /work/dracut_package.py --lock /toolchain/input-lock.json --root /work/stage --output /packages
    cd /packages && dpkg-scanpackages --multiversion . > Packages && gzip -kf Packages
    python3 /work/dracut_package.py --lock /toolchain/input-lock.json --indexed /packages/Packages'
else
  # The product repository stays the signed tree as delivered; the dracut RPM and Docker's locked RPMs go to a signed
  # repository of their own (stage_almalinux.py).
  stage_index='
    python3 /work/stage_almalinux.py --lock /toolchain/input-lock.json --root /work/stage --build-packages /build-packages --description /work/description --repo-scripts /work/repo-scripts --container-runtime-key /work/RPM-GPG-KEY-docker'
fi
local_volumes=(--volume "$packages:/packages")
if [ "$kind" = rpm ]; then
  local_volumes+=(--volume "$build_packages:/build-packages")
fi
# KIWI's AlmaLinux repositories: almalinux-repo-pinned.sh makes them there, from the metadata retained in the work directory.
kiwi_volumes=()
if [ "$kind" = rpm ]; then
  kiwi_volumes=(--volume "$almalinux:/almalinux")
fi
plan_stage=("$runtime" run --cidfile "$work/stage.cid" --label "org.olivares.appliance.attempt=$attempt"
  --volume "$work:/work" --env "OLIVARES_DOCUMENT_OVERLAY=$overlay"
  "${local_volumes[@]}"
  "$image_id"
  bash -c "$stage_modules$stage_index")
# Both KIWI commands install the description's packages, import the selected
# profiles' overlays and run config.sh inside the root. Only build creates media.
kiwi_action=(build --description /description --target-dir /target)
if [ "$config_preflight" = true ]; then
  kiwi_action=(prepare --description /description --root /target/build/image-root)
fi
. "$repo/appliance/images/host/confined-builder.sh"
plan_kiwi=("$runtime" run --cidfile "$work/build.cid" --label "org.olivares.appliance.attempt=$attempt"
  "${CONFINED_BUILDER_ARGS[@]}" "${CONFINED_BUILDER_DISK_ARGS[@]}"
  --volume /dev:/dev
  --volume "$work:/work"
  --volume "$stage:/description"
  "${local_volumes[@]}"
  "${kiwi_volumes[@]}"
  --volume "$target_dir:/target"
  "$image_id"
  "$CONFINED_BUILDER_ENTRY" kiwi-ng "${profile_args[@]}" --logfile /work/kiwi.log --color-output system "${kiwi_action[@]}")

print_plan() {
  printf 'base:          %s\n' "$base"
  printf 'edition:       %s\n' "$edition"
  printf 'architecture:  %s\n' "$arch"
  printf 'profiles:      %s\n' "${profiles[*]}"
  printf 'firmware:      %s\n' "$firmware"
  printf 'kiwi:          %s\n' "$kiwi_version"
  printf 'base image:    %s\n' "$base_image"
  printf 'runtime:       %s\n' "$runtime"
  printf 'builder image: %s\n' "$image_id"
  printf 'accelerator:   %s\n' "$accelerator"
  printf 'packages from: %s\n' "$package_dir"
  if [ "$kind" = rpm ]; then
    printf 'version:       %s\n' "${version:-<X.Y>}"
  fi
  if [ "$kind" = rpm ] && [ "$release" = true ]; then
    printf 'release:       yes, package repository key %s\n' "$expected_key"
  elif [ "$kind" = rpm ]; then
    printf 'release:       no, qualification key %s\n' "$expected_key"
  fi
  if [ "$kind" = rpm ]; then
    printf 'channel:       %s, trusted key %s\n' "${channel:-<release|rc-test>}" "${channel_fingerprint:-${channel_key:-<channel key>}}"
  fi
  printf 'target:        %s\n' "$target_dir"
  printf 'stage inputs:  %s\n' "${plan_stage[*]}"
  printf 'build image:   %s\n' "${plan_kiwi[*]}"
}

if [ "$print_plan" = true ]; then
  printf 'UNADMITTED PLAN: no builder or runtime qualification performed\n'
  print_plan
  exit 0
fi

# The actual owner rechecks current context, live image and capacity. Validate the reply
# before creating directories, and never substitute a tag or silently change accelerator.
python3 "$repo/appliance/test/runner/admit.py" --lock "$lock" --receipt "$receipt" \
  --attempt "$attempt" --image-id "$image_id" --accelerator "$accelerator" | \
  python3 "$here/consume.py" "$attempt" "$image_id" "$accelerator"
mkdir "$work" || die "the recipe work directory must be exclusively new"
mkdir "$stage" "$packages"
mkdir "$target_dir" || die "the output directory must be exclusively new"
cp "$here/config.xml" "$here/config.sh" "$here/images.sh" "$stage/"
cp "$here/archive-signed-by.sh" "$here/archive-keys.json" "$stage/"
cp "$here/almalinux-repo-pinned.sh" "$here/almalinux-repositories.json" "$stage/"
cp "$here/post_bootstrap.sh" "$stage/"
cp "$here/dracut_package.py" "$work/"
if [ "$kind" = deb ]; then
  for pkg in "${required_packages[@]}"; do
    cp "$(staged_package "$pkg")" "$packages/"
  done
else
  # the tree as delivered and checked, never re-indexed; its key beside the description, pinned.
  cp -a "$package_dir/." "$packages/"
  mkdir "$build_packages" "$work/repo-scripts"
  # KIWI skips a local repository whose directory does not exist: both are there, empty, before it starts.
  mkdir "$almalinux" "$almalinux/almalinux-baseos" "$almalinux/almalinux-appstream"
  cp "$repo/appliance/images/anaconda/snapshot.py" "$stage/"
  cp "$package_dir/olivares-package-repository.asc" "$stage/"
  # The profile overlay KIWI copies into the root before config.sh (system/setup.py
  # import_overlay_files: a directory named exactly like each selected profile), with the
  # channel's checked key at the path the repository file names, and its record for config.sh: the channel, the
  # fingerprint and the sha256 of the bytes installed, the channel's repository and the licensing endpoint the image
  # names (- for none), with the check that reads it back (channel_route.sh). A channel that names an endpoint replaces
  # the public repository file with its own and writes the endpoint.
  cp -a "$here/$overlay" "$stage/"
  mkdir -p "$stage/$overlay/etc/pki/rpm-gpg" "$stage/$overlay/var/lib/olivares-appliance-build"
  trusted="$stage/$overlay/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository"
  cp "$channel_key" "$trusted"
  # The copy is checked again: the bytes the image installs are the bytes that passed, whatever the file became since.
  [ "$(python3 "$here/channel_key.py" "$channel" "$trusted")" = "$channel_route" ] || {
    printf 'build.sh: the %s channel key changed after its check\n' "$channel" >&2; exit 1; }
  printf '%s %s %s %s %s\n' "$channel" "$channel_fingerprint" "$(sha256sum "$trusted" | cut -d' ' -f1)" "$channel_baseurl" \
    "$channel_endpoint" > "$stage/$overlay/var/lib/olivares-appliance-build/channel-key"
  install -m 0755 "$here/channel_route.sh" "$stage/$overlay/var/lib/olivares-appliance-build/channel-route.sh"
  if [ "$channel_endpoint" != - ]; then
    mkdir -p "$stage/$overlay/etc/yum.repos.d" "$stage/$overlay/etc/olivares-appliance"
    install -m 0644 "$channel_repository" "$stage/$overlay/etc/yum.repos.d/olivares.repo"
    printf '%s\n' "$channel_endpoint" > "$stage/$overlay/etc/olivares-appliance/licensing-endpoint"
    chmod 0644 "$stage/$overlay/etc/olivares-appliance/licensing-endpoint"
  fi
  printf '{"olivares-appliance-rpms": {"key": "olivares-package-repository.asc", "fingerprint": "%s"}}\n' \
    "$expected_key" > "$stage/olivares-repositories.json"
  cp "$here/olivares-repo-pinned.sh" "$here/delivery_check.py" "$stage/"
  cp "$here/stage_almalinux.py" "$here/container_runtime.py" "$here/RPM-GPG-KEY-docker" "$work/"
  cp "$repo_scripts/rpm-payload-sign.py" "$repo_scripts/render-rpm-repodata.py" "$work/repo-scripts/"
  printf 'delivered product repository accepted: %s\n' "$delivery_record"
fi
# The document converter's pinned requirements and its license, in the overlay as the repository carries them; the
# stage step installs the converter from them with the builder's qualified python3 alone.
mkdir -p "$stage/$overlay/usr/share/olivares/documents" "$stage/$overlay/usr/share/doc/markitdown"
cp "$repo/modules/documents/requirements.txt" "$stage/$overlay/usr/share/olivares/documents/requirements.txt"
cp "$repo/modules/documents/MarkItDown-LICENSE.txt" "$stage/$overlay/usr/share/doc/markitdown/LICENSE"

# After current admission a failed builder command is an observed defect, whatever status the
# container or its tool returned (GNU tar's fatal status is 2): exit 1, with the raw status in
# the log. A signal is not trapped, so an interrupted build still ends by that signal.
builder() {  # NAME COMMAND...
  local name=$1 status=0
  shift
  "$@" || status=$?
  if [ "$status" -ne 0 ]; then
    printf 'build.sh: builder command %s exited with status %s after admission\n' "$name" "$status" >&2
    exit 1
  fi
}

print_plan
builder stage "${plan_stage[@]}"
build_key=""
if [ "$kind" = rpm ]; then
  # config.sh erases the per-build key, and the vendor keys of the same repository (Docker's release key), from the image's
  # rpm keyring by these two records, then removes them: the host trusts AlmaLinux's key and the product's alone.
  build_key=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["olivares-appliance-build"]["fingerprint"])' \
    "$stage/olivares-build-repository.json")
  mkdir -p "$stage/$overlay/var/lib/olivares-appliance-build"
  printf '%s\n' "$build_key" > "$stage/$overlay/var/lib/olivares-appliance-build/per-build-key.fingerprint"
  python3 -c 'import json,sys; print("\n".join(k["fingerprint"] for k in json.load(open(sys.argv[1]))["olivares-appliance-build"]["vendor_keys"]))' \
    "$stage/olivares-build-repository.json" > "$stage/$overlay/var/lib/olivares-appliance-build/vendor-keys.fingerprint"
fi
# The local repositories' packages are named by digest here, after the stage step and before KIWI
# reads any of them: on Debian the one KIWI trusts without a signature, on AlmaLinux the two it reads
# with both checks.
if [ "$kind" = deb ]; then
  printf 'local repository before KIWI trusts it (%s):\n' "$packages"
  (cd "$packages" && sha256sum -- *."$kind")
else
  printf 'local repositories before KIWI reads them (%s):\n' "$work"
  (cd "$work" && sha256sum -- packages/*.rpm build-packages/*.rpm)
fi
if [ "$kind" = rpm ]; then
  # The pinned metadata of the AlmaLinux trees, kept now and checked against the pins: the copy KIWI installs from and the
  # release outputs read after it. It comes from the job's one read (APPLIANCE_TREE_METADATA) or, without one, from one read
  # here; nothing after this line fetches metadata. A tree that differs from its pin refuses here.
  status=0
  python3 "$here/release_outputs.py" retain --repositories "$here/almalinux-repositories.json" \
    --metadata "$work/release-metadata" || status=$?
  if [ "$status" -ne 0 ]; then
    printf 'build.sh: the AlmaLinux metadata could not be retained as pinned (release_outputs.py exited %s)\n' "$status" >&2
    exit 1
  fi
fi
builder kiwi "${plan_kiwi[@]}"
if [ "$config_preflight" = true ]; then
  printf 'Prepared %s with config.sh (%s)\n' "$overlay" "$(sha256sum "$stage/config.sh")"
  exit 0
fi
if [ "$kind" = rpm ]; then
  # The release outputs beside the images, from the image's rpm database as KIWI exported it into the target directory
  # and the metadata retained before KIWI. Then the corresponding source bundle from the same inputs, and the consumer's
  # check of it.
  for step in sbom bundle; do
    status=0
    python3 "$here/release_outputs.py" "$step" --target-dir "$target_dir" --version "$version" --lock "$lock" \
      --repositories "$here/almalinux-repositories.json" --metadata "$work/release-metadata" \
      --delivery "$packages" --build-packages "$build_packages" --source-root "$repo" --edition "$edition" \
      "${source_verify_args[@]}" || status=$?
    if [ "$status" -ne 0 ]; then
      printf 'build.sh: the %s was not written (release_outputs.py exited %s)\n' "$step" "$status" >&2
      exit 1
    fi
  done
  status=0
  python3 "$here/release_outputs.py" verify-bundle --target-dir "$target_dir" --version "$version" || status=$?
  if [ "$status" -ne 0 ]; then
    printf 'build.sh: the source bundle does not verify (release_outputs.py exited %s)\n' "$status" >&2
    exit 1
  fi
  # Its measured size, in the build log (and, with every output, in the manifest below): the one file, or each numbered part
  # (formats.json declares which for the edition).
  bundle_file="$target_dir/olivares-appliance-$version-source.tar.zst"
  for file in "$bundle_file" "$bundle_file".[0-9][0-9][0-9]; do
    if [ -e "$file" ]; then
      printf 'source bundle: %s, %s bytes (a release asset may not pass 2147483648)\n' "$(basename "$file")" \
        "$(stat -c %s "$file")"
    fi
  done
fi

# The manifest: what went in, by digest, beside what came out. The release process turns this into the release
# evidence of an image artifact; here it is what lets a second build be compared with a first.
manifest="$target_dir/build.manifest.json"
{
  printf '{\n'
  printf '  "schema": "olivares-appliance-build/v1",\n'
  printf '  "base": "%s",\n' "$base"
  printf '  "edition": "%s",\n' "$edition"
  printf '  "arch": "%s",\n' "$arch"
  printf '  "firmware": "%s",\n' "$firmware"
  printf '  "profiles": ['
  separator=""
  for profile in "${profiles[@]}"; do
    printf '%s"%s"' "$separator" "$profile"
    separator=", "
  done
  printf '],\n'
  printf '  "kiwi_version": "%s",\n' "$kiwi_version"
  printf '  "base_image": "%s",\n' "$base_image"
  printf '  "builder_image_id": "%s",\n' "$image_id"
  printf '  "attempt_id": "%s",\n' "$attempt"
  printf '  "accelerator": "%s",\n' "$accelerator"
  printf '  "lock_sha256": "%s",\n' "$(sha256sum "$lock" | cut -d' ' -f1)"
  if [ "$kind" = rpm ]; then
    printf '  "version": "%s",\n' "$version"
    printf '  "release": %s,\n' "$release"
    printf '  "package_repository_key": "%s",\n' "$expected_key"
    printf '  "channel": "%s",\n' "$channel"
    printf '  "channel_key": "%s",\n' "$channel_fingerprint"
    printf '  "build_key": "%s",\n' "$build_key"
  fi
  printf '  "built_at": "%s",\n' "$(date -u +%FT%TZ)"
  printf '  "inputs": [\n'
  first=true
  while IFS= read -r file; do
    [ "$first" = true ] || printf ',\n'
    first=false
    if [ "$kind" = deb ]; then name=$(basename "$file"); else name=${file#"$work"/}; fi
    printf '    {"file": "%s", "sha256": "%s"}' "$name" "$(sha256sum "$file" | cut -d' ' -f1)"
  done < <(if [ "$kind" = deb ]; then find "$packages" -maxdepth 1 -name '*.deb'; else
           find "$packages" "$build_packages" -maxdepth 1 -name '*.rpm'; fi | sort)
  printf '\n  ],\n'
  printf '  "outputs": [\n'
  first=true
  while IFS= read -r file; do
    [ "$first" = true ] || printf ',\n'
    first=false
    printf '    {"file": "%s", "bytes": %s, "sha256": "%s"}' \
      "$(basename "$file")" "$(stat -c %s "$file")" "$(sha256sum "$file" | cut -d' ' -f1)"
  done < <(find "$target_dir" -maxdepth 1 -type f ! -name '*.json' | sort)
  printf '\n  ]\n}\n'
} > "$manifest"

printf 'build.sh: wrote %s\n' "$manifest"
