#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
#
# qualification-delivery.sh OUT_DIR — the product delivery a qualification build reads, made the way the package build makes the
# release one, but with a throwaway key. Run from the pinned source root. The nfpm configurations read VERSION and ARCH
# from the environment: ARCH is amd64 here, and VERSION is X.Y, a candidate of the current series, or 0.0.0-dev, the qualification's, which an unset
# VERSION means; any other value is refused before anything is written.
#
#   1. go builds bin/appliance-firstboot, bin/appliance-answers and bin/olivares (static), and installs nfpm v2.47.0 into
#      a private GOBIN;
#   2. nfpm packages packaging/nfpm/olivares-appliance-base.yaml and appliance/images/kiwi/product-dev.nfpm.yaml as RPMs
#      into OUT_DIR/packages, and rpmbuild builds olivares-selinux from appliance/selinux/olivares-selinux.spec in the
#      recipe's own builder (toolchain/almalinux10: its base image by digest and its packages, the policy toolchain
#      among them, pinned by the lock), as the runner's user and without a network, into the same directory;
#   3. generate-package-repository-test-key.sh makes a throwaway key under its test-only latch, in a private
#      directory; rpm-payload-sign.py signs each RPM's header and render-rpm-repodata.py renders and signs the
#      repodata with it;
#   4. render-rpm-repodata.py render signs the repodata and writes delivery.json, the tree's only writer of it; the public key
#      the build reads is copied beside the tree before the render, so the render's checksums cover it. The key is also
#      OUT_DIR/qualification-key.asc, with its fingerprint in OUT_DIR/qualification-key.fingerprint;
#   5. delivery_check.py checks the delivery as the build will, with that fingerprint; the private directory, and with
#      it the secret key, is removed whatever happened.
# PRODUCT_RPM takes an already verified product RPM instead of building bin/olivares and its development RPM. Without it,
# the console must be built first (task build:web; scripts/check-web-bundle-freshness.sh --built accepts it).
# The caller authenticates it first (images/ci/fetch-community.sh); signing changes only a copy in OUT_DIR.
# The package repository scripts come from REPO_SCRIPTS_DIR (default: scripts/ of the source root).
# EVIDENCE_OVERLAY, for a candidate VERSION only, names the candidate's sealed installed evidence (the seal job's
# olivares-evidence-*.tar.gz, scripts/release/installed-evidence/CONTRACT.md): evidence_package.py stage refuses it unless
# its engine record names the delivered product's /usr/bin/olivares by its SHA-256, the delivery gains olivares-evidence
# (the records at /usr/share/olivares/evidence/v1/ and the root-owned /etc/olivares/trust) and olivares-appliance-base
# requires it, so the KIWI image and the Anaconda install both install it from this signed delivery; evidence_package.py
# check reads the signed package back against the overlay, byte for byte, before the delivery's own check.
# qualification-delivery.sh --product-only OUT_DIR builds only what a candidate's installed evidence is sealed over, before
# the delivery that carries it: bin/olivares of a candidate VERSION, as step 1 builds it, copied to OUT_DIR/olivares, and
# its development RPM in OUT_DIR/packages; nothing is signed, and no builder or key is made. Its RPM is the PRODUCT_RPM of
# the delivery that then takes EVIDENCE_OVERLAY, so the sealed engine and the delivered one are the same bytes. Its engine
# embeds OLIVARES_OTA_PUBKEY, the REHEARSAL update key whose private half seals the evidence, in the OTA slot: the installed
# engine verifies the receipt with it (olivares release install-trust), and its `version -o json` must name that key.
# OLIVARES_PRODUCTION_OTA_PUBKEY names the production anchor so that it is refused there: it never enters a rehearsal.
#   exit 0  written, and the build's own check accepts it
#   exit 1  written, and the build's own check refuses it
#   exit 2  it could not run: no new OUT_DIR, a VERSION of another form, not the source root, no built console, a missing tool or
#           package repository script, or a step
#           that failed
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
die() { printf 'qualification-delivery.sh: %s\n' "$*" >&2; exit 2; }

product_only=false
if [ "${1:-}" = --product-only ]; then
  product_only=true
  shift
fi
if [ "$#" -ne 1 ] || [ -z "${1:-}" ]; then
  die "usage: qualification-delivery.sh [--product-only] OUT_DIR (a new directory)"
fi
out=$1
VERSION=${VERSION-0.0.0-dev}
native_version=$(python3 -I "$here/image_version.py" "$VERSION") || die "VERSION is X.Y.Z, X.Y.Z-rc.N or 0.0.0-dev, not '$VERSION'"
source_root=$(pwd)
if [ -n "${PRODUCT_RPM:-}" ]; then
  [ -f "$PRODUCT_RPM" ] || die "PRODUCT_RPM is not a file: $PRODUCT_RPM"
fi
if [ "$product_only" = true ]; then
  [[ "$VERSION" == *-rc.* ]] || die "--product-only builds a candidate's product: VERSION must be X.Y.Z-rc.N, not '$VERSION'"
  [ -z "${PRODUCT_RPM:-}" ] && [ -z "${EVIDENCE_OVERLAY:-}" ] || die "--product-only builds the product: no PRODUCT_RPM or EVIDENCE_OVERLAY"
  [ -n "${OLIVARES_OTA_PUBKEY:-}" ] && [ -n "${OLIVARES_PRODUCTION_OTA_PUBKEY:-}" ] ||
    die "--product-only needs the rehearsal key in OLIVARES_OTA_PUBKEY and the production anchor named in OLIVARES_PRODUCTION_OTA_PUBKEY"
  [ "$OLIVARES_OTA_PUBKEY" != "$OLIVARES_PRODUCTION_OTA_PUBKEY" ] ||
    die "the production OTA key never enters a rehearsal: OLIVARES_OTA_PUBKEY must be the rehearsal key"
  # The key's own display fingerprint (core/release.Fingerprint): the built engine must report it as its ota_key.
  ota_key=$(python3 -I -c 'import base64, binascii, hashlib, sys
try:
    raw = base64.b64decode(sys.argv[1].strip(), validate=True)
except binascii.Error:
    sys.exit(1)
sys.exit(1) if len(raw) != 32 else print("release/" + hashlib.sha256(raw).hexdigest()[:8])' "$OLIVARES_OTA_PUBKEY") ||
    die "OLIVARES_OTA_PUBKEY is not the standard base64 of a 32-byte Ed25519 public key"
fi
if [ -n "${EVIDENCE_OVERLAY:-}" ]; then
  [[ "$VERSION" == *-rc.* ]] || die "EVIDENCE_OVERLAY is a candidate's sealed evidence: VERSION must be X.Y.Z-rc.N, not '$VERSION'"
  [ -f "$EVIDENCE_OVERLAY" ] && [ ! -L "$EVIDENCE_OVERLAY" ] || die "EVIDENCE_OVERLAY is not a regular file: $EVIDENCE_OVERLAY"
  EVIDENCE_OVERLAY=$(realpath "$EVIDENCE_OVERLAY")
  for tool in rpm rpm2cpio cpio; do
    command -v "$tool" >/dev/null || die "$tool is not on PATH: the evidence package is read back with it"
  done
fi
builder_dir=appliance/images/toolchain/almalinux10
for config in packaging/nfpm/olivares-appliance-base.yaml appliance/logos/olivares-logos.yaml \
    appliance/images/kiwi/product-dev.nfpm.yaml appliance/selinux/olivares-selinux.spec "$builder_dir/Containerfile"; do
  [ -f "$source_root/$config" ] || die "run from the pinned source root: $source_root has no $config"
done
# bin/olivares embeds the console built into core/internal/webui/dist; built without it, the installed product answers
# GET / with HTTP 500.
if [ -z "${PRODUCT_RPM:-}" ] && ! bash scripts/check-web-bundle-freshness.sh --built >&2; then
  die "the product is built from this tree and its console is not: run task build:web first"
fi
repo_scripts=${REPO_SCRIPTS_DIR:-$source_root/scripts}
missing=()
for script in generate-package-repository-test-key.sh rpm-payload-sign.py render-rpm-repodata.py; do
  [ -f "$repo_scripts/$script" ] || missing+=("$script")
done
[ ${#missing[@]} -eq 0 ] || die "the package repository scripts ${missing[*]} are not in $repo_scripts"
tools=(go docker gpg gpgconf python3)
[ "$product_only" = false ] || tools=(go python3)
for tool in "${tools[@]}"; do
  command -v "$tool" >/dev/null || die "$tool is not on PATH"
done
mkdir "$out" 2>/dev/null || die "OUT_DIR must be new: $out"
out=$(cd "$out" && pwd)

# The secret key lives only here, in $private/k, with the GnuPG home in $private/k/gnupg. The names are short because
# GnuPG's socket paths below them (S.gpg-agent.browser, the longest) must fit a Unix socket name under any usual TMPDIR.
private=$(mktemp -d "${TMPDIR:-/tmp}/qXXX")
cleanup() {
  local status=$?
  if [ -d "$private/k/gnupg" ]; then
    gpgconf --homedir "$private/k/gnupg" --kill all >/dev/null 2>&1 || true
  fi
  # The workspace build rewrites the tracked go.work.sum: its copy is put back on exit, whatever the outcome, so the
  # delivery leaves the tree as it found it. A restore that fails makes the delivery fail too.
  if [ -f "$private/go.work.sum" ] && ! cp -p "$private/go.work.sum" "$source_root/go.work.sum"; then
    printf 'qualification-delivery.sh: could not restore go.work.sum\n' >&2
    status=2
  fi
  # In a development root the appliance commands build under appliance/go.work, and go writes the checksums its modules'
  # go.sum files lack into appliance/go.work.sum, a file the tree does not track: one this run created is removed, or
  # attempt.py refuses to bind the checkout as clean.
  if [ "$appliance_sum_existed" = false ] && ! rm -f "$source_root/appliance/go.work.sum"; then
    printf 'qualification-delivery.sh: could not remove appliance/go.work.sum\n' >&2
    status=2
  fi
  rm -rf "$private"
  exit "$status"
}
appliance_sum_existed=false
[ ! -e "$source_root/appliance/go.work.sum" ] || appliance_sum_existed=true
trap cleanup EXIT
if [ -f "$source_root/go.work.sum" ]; then cp -p "$source_root/go.work.sum" "$private/go.work.sum"; fi

step() {  # a step that fails means the delivery could not be made
  local status=0
  "$@" || status=$?
  [ "$status" -eq 0 ] || die "$(basename "$1") ${2:-} exited $status"
}

export ARCH=amd64 VERSION
# A development root's workspace does not list the appliance module (the release export derives that file), so the
# module's builds run under the module's own workspace, appliance/go.work; a composed root lists the module and then
# wins. The same selection as appliance/Taskfile.yml's GOWORK_FILE, and an empty value leaves go on the root's
# workspace. The product command, cmd/olivares, is in the root's workspace either way.
if grep -Eq '^[[:space:]]*(use[[:space:]]+)?\./appliance/?[[:space:]]*(//.*)?$' "$source_root/go.work" 2>/dev/null; then
  gowork=
else
  gowork=$source_root/appliance/go.work
fi
step env GOBIN="$private/gobin" go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.47.0
if [ -z "${PRODUCT_RPM:-}" ]; then
  product_flags=()
  if [[ "$VERSION" == *-rc.* ]]; then
    commit=${APPLIANCE_PRODUCT_COMMIT-$(git rev-parse --verify HEAD)}
    [[ $commit =~ ^[0-9a-f]{40}$ ]] || die "a candidate requires the reviewed product commit"
    flags=$(sh scripts/build-ldflags.sh "$VERSION" "$commit")
    [ "$product_only" = false ] || flags="$flags -X github.com/olivaresai/olivares/core/release.artifactVerifyKeyB64=$OLIVARES_OTA_PUBKEY"
    product_flags=(-ldflags "$flags")
  fi
  step env CGO_ENABLED=0 go build -trimpath -buildvcs=false "${product_flags[@]}" -o bin/olivares ./cmd/olivares
  if [[ "$VERSION" == *-rc.* ]]; then
    bin/olivares version -o json | python3 -I -c 'import json, sys
info = json.load(sys.stdin)
if (info.get("version"), info.get("commit")) != tuple(sys.argv[1:3]):
    sys.exit("the built binary does not identify the candidate and its source")
if sys.argv[3] and info.get("ota_key") != sys.argv[3]:
    sys.exit("the built binary embeds OTA key %r, not the rehearsal key %s" % (info.get("ota_key"), sys.argv[3]))' \
      "$VERSION" "$commit" "${ota_key:-}"
  fi
fi
mkdir "$out/packages"
if [ "$product_only" = true ]; then
  step env VERSION="$native_version" "$private/gobin/nfpm" package --config appliance/images/kiwi/product-dev.nfpm.yaml \
    --packager rpm --target "$out/packages/"
  step cp -- bin/olivares "$out/olivares"
  printf 'qualification-delivery.sh: %s/packages, the product of %s only (nothing signed)\n' "$out" "$VERSION"
  exit 0
fi
# The appliance layer's commands, which only its package ships: a product-only build has exited above without them.
for command in appliance/cmd/appliance-firstboot appliance/cmd/appliance-answers appliance/cmd/olivares-entitled-repo appliance/cmd/olivares-cockpit-sessions appliance/cmd/olivares-host-admin appliance/cmd/olivares-console-port-label; do
  step env GOWORK="$gowork" CGO_ENABLED=0 go build -trimpath -buildvcs=false -o "bin/$(basename "$command")" "./$command"
done
# The native PAM worker links libpam (cgo, the olivares_pam tag); any other build is the refusing stub.
step env GOWORK="$gowork" CGO_ENABLED=1 go build -tags olivares_pam -trimpath -buildvcs=false -o bin/olivares-native-pam ./appliance/cmd/olivares-native-pam
# The appliance layer is packaged after the product: with evidence, its configuration requires olivares-evidence.
base_config=packaging/nfpm/olivares-appliance-base.yaml
configs=(appliance/logos/olivares-logos.yaml)
if [ -n "${PRODUCT_RPM:-}" ]; then
  product_name=$(python3 -c 'import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from write_delivery import ARCH, EPOCH, NAME, RELEASE, VERSION, header_fields
from release_outputs import nevra
fields = header_fields(Path(sys.argv[2]).read_bytes())
if fields[NAME] != "olivares" or fields[ARCH] != "x86_64":
    sys.exit("PRODUCT_RPM must be the olivares x86_64 package")
name = nevra(fields[NAME], fields.get(EPOCH), fields[VERSION], fields[RELEASE], fields[ARCH]) + ".rpm"
if Path(name).name != name:
    sys.exit("PRODUCT_RPM has an unsafe package filename")
print(name)' "$here" "$PRODUCT_RPM") || die "cannot name PRODUCT_RPM from its header"
  step cp -- "$PRODUCT_RPM" "$out/packages/$product_name"
else
  configs+=(appliance/images/kiwi/product-dev.nfpm.yaml)
fi
for config in "${configs[@]}"; do
  step env VERSION="$native_version" "$private/gobin/nfpm" package --config "$config" --packager rpm --target "$out/packages/"
done
single() {  # single GLOB_RESULT...: exactly one regular file
  [ "$#" -eq 1 ] && [ -f "$1" ] && [ ! -L "$1" ] && printf '%s' "$1"
}
evidence_rpm=""
if [ -n "${EVIDENCE_OVERLAY:-}" ]; then
  product=$(single "$out"/packages/olivares-[0-9]*.rpm) || die "the delivery holds no single product package"
  step python3 -I "$here/evidence_package.py" stage --overlay "$EVIDENCE_OVERLAY" --product-rpm "$product" \
    --version "$VERSION" --native-version "$native_version" --base-config "$base_config" --out "$private/evidence"
  base_config=$private/evidence/olivares-appliance-base.yaml
  step env VERSION="$native_version" "$private/gobin/nfpm" package --config "$private/evidence/olivares-evidence.yaml" \
    --packager rpm --target "$out/packages/"
  evidence_rpm=$(single "$out"/packages/olivares-evidence-[0-9]*.rpm) || die "nfpm left no single olivares-evidence package"
fi
step env VERSION="$native_version" "$private/gobin/nfpm" package --config "$base_config" --packager rpm --target "$out/packages/"
# The builder's context carries the trees' metadata the job read once (APPLIANCE_TREE_METADATA, the relock's), never a
# second read of a tree that updates in place.
step python3 -I "$builder_dir/context.py" "$private/builder-context"
step docker build --iidfile "$private/builder.iid" --file "$private/builder-context/Containerfile" "$private/builder-context"
mkdir "$private/rpmbuild"
step docker run --rm --network none --user "$(id -u):$(id -g)" --env HOME=/rpmbuild \
  --volume "$source_root/appliance/selinux:/sources:ro" --volume "$private/rpmbuild:/rpmbuild" "$(cat "$private/builder.iid")" \
  rpmbuild -bb --define "_topdir /rpmbuild" --define "_sourcedir /sources" /sources/olivares-selinux.spec
for package in olivares-selinux olivares-appliance-selinux; do
  built=("$private"/rpmbuild/RPMS/noarch/"$package"-[0-9]*.noarch.rpm)
  if [ "${#built[@]}" -ne 1 ] || [ ! -f "${built[0]}" ]; then
    die "rpmbuild left no single $package package"
  fi
  cp "${built[0]}" "$out/packages/"
done

# A supplied package can have the requested RPM header and a differently stamped executable.
if [[ -n ${PRODUCT_RPM:-} && $VERSION == *-rc.* ]]; then
  commit=${APPLIANCE_PRODUCT_COMMIT-$(git rev-parse --verify HEAD)}
  step python3 -I "$here/rpm_identity.py" "$out/packages" "$VERSION" "$commit" > /dev/null
fi

step env OLIVARES_PACKAGE_REPO_TEST_ONLY=1 bash "$repo_scripts/generate-package-repository-test-key.sh" "$private/k"
key=(env OLIVARES_PACKAGE_REPO_TEST_ONLY=1 OLIVARES_PACKAGE_REPO_KEY_DESCRIPTOR_FILE="$private/k/descriptor.json"
     OLIVARES_PACKAGE_REPO_OPENPGP_SECRET_KEY_FILE="$private/k/openpgp-secret.asc" TMPDIR="$private")
rpms=()
for rpm in "$out/packages"/*.rpm; do rpms+=(--rpm "$rpm"); done
step "${key[@]}" python3 "$repo_scripts/rpm-payload-sign.py" "${rpms[@]}"
# render writes delivery.json and checksums.txt over the tree, so the key the build reads is copied in before it runs.
key_name=$(python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
from delivery_check import KEY_FILE
print(KEY_FILE)' "$here") || die "the key file name cannot be read"
cp "$private/k/openpgp-public.asc" "$out/packages/$key_name" || die "could not copy the key beside the tree"
step "${key[@]}" python3 "$repo_scripts/render-rpm-repodata.py" render --repo "$out/packages"
# The signed evidence package holds the overlay's records, byte for byte, and nothing else.
if [ -n "$evidence_rpm" ]; then
  step python3 -I "$here/evidence_package.py" check --overlay "$EVIDENCE_OVERLAY" --rpm "$evidence_rpm"
fi

cp "$private/k/openpgp-public.asc" "$out/qualification-key.asc"
# The fingerprint is the key's own (delivery_check.fingerprint), and must be the one the key descriptor names.
fingerprint=$(python3 -c 'import json, sys
sys.path.insert(0, sys.argv[1])
from delivery_check import fingerprint
found = fingerprint(open(sys.argv[2], "rb").read())
named = json.load(open(sys.argv[3]))["openpgp_fingerprint"]
sys.exit("the key is %s and its descriptor names %s" % (found, named)) if found != named else print(found)' \
  "$here" "$out/qualification-key.asc" "$private/k/descriptor.json") || die "the throwaway key cannot be named"
printf '%s\n' "$fingerprint" > "$out/qualification-key.fingerprint"

status=0
python3 "$here/delivery_check.py" --package-dir "$out/packages" --expected-fingerprint "$fingerprint" >/dev/null || status=$?
if [ "$status" -eq 1 ]; then
  printf 'qualification-delivery.sh: the build would refuse this delivery (key %s)\n' "$fingerprint" >&2
  exit 1
fi
[ "$status" -eq 0 ] || die "the delivery cannot be checked (delivery_check.py exited $status)"
printf 'qualification-delivery.sh: %s/packages, throwaway key %s (not a release)\n' "$out" "$fingerprint"
