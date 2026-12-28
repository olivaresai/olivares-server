#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""release_outputs.py — what the AlmaLinux build writes beside the images for the public repository's release: the SPDX 2.3
SBOM of the image root and the corresponding source bundle. Run by build.sh on the host after KIWI; every input is an
argument.

  release_outputs.py pin --source-root R
      prints the source pin {repository, commit, tree} of the git checkout R, whose tracked files must be unchanged from
      its HEAD commit (a build of uncommitted changes has no pin).
  release_outputs.py retain --repositories P --metadata DIR
      keeps the pinned metadata of the image trees and the source trees in DIR, which must not exist yet, each checked
      against its pin: a copy of APPLIANCE_TREE_METADATA (the relock's --metadata layout) when the job names it, one read
      by GET otherwise. build.sh runs it before KIWI; KIWI installs from DIR (almalinux-repo-pinned.sh) and the sbom and
      the bundle read it, and none of them fetches metadata: a tree that moves after the read refuses no image.
  release_outputs.py sbom --target-dir T --version VERSION --lock L --repositories P --metadata DIR
                          --delivery D --build-packages B --source-root R
      writes T/olivares-appliance-VERSION-x86_64.spdx.json and the same bytes as T/sbom.spdx.json. VERSION is X.Y
      (a release) or 0.0.0-dev (a qualification), the build's environment VERSION; any other value is refused
      before any output.
  release_outputs.py bundle (the sbom options) [--srpms DIR] [--almalinux-key FILE]
      writes T/olivares-appliance-VERSION-source.tar.zst and T/source-bundle.json (schemas/sources.schema.json and
      schemas/source-bundle.schema.json beside this directory), and T/olivares-appliance-VERSION-source-nevras.txt:
      one row per source RPM of the bundle, its NEVRA and its sha256, for the written offer of the corresponding source.
      The sbom options include --edition server|desktop (server when omitted): when formats.json declares that edition's
      source bundle split, an archive over the declared part size is written as T/olivares-appliance-VERSION-source.tar.zst.001,
      .002, ... instead, each part at most that size, and source-bundle.json adds parts (each part's name, size and sha256) to
      the whole stream's size and sha256. An archive that fits one part stays the one file.
  release_outputs.py verify-bundle --target-dir T --version VERSION [--edition server|desktop]
      checks the bundle against source-bundle.json and its own SOURCES.json, as the public repository's consumer does; of a
      split bundle it checks each part and the joined stream, and that no other part sits beside them.
  release_outputs.py check-size --file F
      the appliance payload limit alone: F must stay below the R2 single-PUT bound of 5363466240 bytes.
      A bundle over it is refused by name while or after it is written, is removed, and gets no source-bundle.json. An edition
      whose source bundle formats.json declares split has no such limit on the stream, only on each part.

The installed packages are the image's rpm database as KIWI 11.0.4 exports it into T (<name>.<arch>-<version>.packages:
NAME|EPOCH|VERSION|RELEASE|ARCH|DISTURL|LICENSE per package, system/setup.py _export_rpm_package_list); gpg-pubkey entries
are keys, not packages. Each package is resolved to exactly one pinned source, which gives its sha256:
  * the delivery (delivery.json, already checked by delivery_check.py): the two product RPMs;
  * the build repository B: the in-build dracut RPM, named by its own header, and Docker's four RPMs (container_runtime in
    the lock), each of which must be the lock's NEVRA and sha256: Docker publishes no source RPM of these versions and
    all four are Apache-2.0, so the SBOM names them with Docker as supplier, their locked URL and their upstream release,
    and the source bundle carries the lock in its recipe member instead of a source RPM;
  * the AlmaLinux 10 metadata the lock pins (P, almalinux-repositories.json: each tree's repomd.xml by sha256 and its primary),
    read from DIR (baseos/, appstream/, as retain kept them), which gives the sha256,
    the source RPM and the URL of the signed copy (the tree's own) of each AlmaLinux package.
A package of no pinned source, a package the lock (L) pins installed at another NEVRA or sha256, and metadata other than
the pinned metadata are refused. The license is the RPM header's License tag: an SPDX expression as it stands, anything
else as NOASSERTION with the tag kept in licenseComments; each LicenseRef used is defined in the document.
The source bundle is a zstd-compressed POSIX (ustar) tar of regular files: SOURCES.json alone at its root, then
  * srpms/<file>: the source RPM of every installed AlmaLinux package, found by its SOURCERPM in the pinned AlmaLinux 10
    source trees (P's source_repositories, read like the binary ones; vault.almalinux.org serves them), fetched from the
    tree's own copy, signed with the AlmaLinux key (or taken from --srpms), and admitted only when its sha256 is the
    source metadata's (and the lock's, for a locked binary) and its header signature verifies with gpg as the locked
    AlmaLinux key; its member names the image's binaries built from it and that key's fingerprint;
  * product/olivares.tar and recipe/appliance-images.tar: `git archive` of the pinned commit, whole and appliance/images,
    the sources of the product RPMs and of the in-build dracut RPM.
The AlmaLinux key is --almalinux-key or AlmaLinux's published file (the lock's key basis), either one checked against the lock's
sha256 and fingerprint. SOURCES.json lists every other member with its path, kind, size, sha256 and origin, never itself;
source-bundle.json names the archive, its size and sha256, the member count with SOURCES.json, and SOURCES.json's sha256.
exit 0 written (or verified); exit 1 refused (RPM, lock, size or bundle verification); exit 2 leak-refused (checkout is not a verified public repository tree: missing .olivares-public-export, forbidden private path, disallowed origin, or tree/commit mismatch); exit 3 could-not-look (usage, unreadable inputs, missing origin remote, dirty checkout, no clean source pin)."""
import argparse
import datetime
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from image_version import native_build_version  # noqa: E402
from delivery_check import fingerprint  # noqa: E402
from write_delivery import ARCH, EPOCH, NAME, RELEASE, VERSION, header_fields  # noqa: E402

ALLOWED_PRODUCT_REPOSITORY = "https://github.com/olivaresai/olivares"
ALLOWED_RECIPE_REPOSITORIES = (
    "https://github.com/olivaresai/olivares-server",
    ALLOWED_PRODUCT_REPOSITORY,
)
PRIVATE_PRODUCT_PATHS = (
    "commercial",
    "assessments",
    "design",
    ".claude",
    "cloud/control-plane",
    "docs/ai-context",
    "docs/launch",
    "docs/plans",
    "enterprise",
    ".briefs",
    "sessions/status",
    "openspec",
    "lote",
    ".superpowers",
    ".codex-input",
)
SHA1_HEX = re.compile(r"^[0-9a-f]{40}$")
# The image's trees: the two AlmaLinux ones. EPEL and CRB serve the builder alone and are not read here.
TREES = {"almalinux-baseos": "baseos", "almalinux-appstream": "appstream"}
SOURCE_TREES = {"almalinux-baseos-source": "baseos-source", "almalinux-appstream-source": "appstream-source"}
ALMALINUX_KEY_URL = "https://repo.almalinux.org/almalinux/RPM-GPG-KEY-AlmaLinux-10"
SOURCES_SCHEMA = "olivares.ai/appliance-sources/v1"
BUNDLE_SCHEMA = "olivares.ai/appliance-source-bundle/v1"
BUNDLE_FIELDS = ("schema", "name", "size", "sha256", "members", "sources_sha256")
# Signature header tags holding an OpenPGP signature over the main header: DSAHEADER 267 and RSAHEADER 268 (binary), and
# OPENPGP 278 (rpm 6: base64 strings).
HEADER_SIGNATURES = (268, 267, 278)
CHUNK = 1024 * 1024
# Match formats.json’s unsplit ceiling below R2’s single-PUT bound; GitHub routing happens at publication.
APPLIANCE_PAYLOAD_MAX_BYTES = 5363466239
LICENSE_ID = re.compile(r"^(LicenseRef-[A-Za-z0-9.-]+|[A-Za-z0-9][A-Za-z0-9.-]*\+?)$")


class Refused(Exception):
    """Non-leak refusal (exit 1): package, lock, metadata, size or bundle verification failure."""


class LeakRefused(Exception):
    """Leak refusal (exit 2): checkout is not a verified public repository tree."""


class Unable(Exception):
    """Could not look (exit 3): missing origin remote, dirty tree, unreadable input or CLI error."""


def relock_module():
    spec = importlib.util.spec_from_file_location("relock_almalinux",
                                                  HERE.parent / "toolchain/almalinux10/relock-almalinux.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def normalize_repository_url(raw):
    """Canonicalize a GitHub origin URL to https://github.com/<owner>/<repo>, or '' when unrecognized."""
    text = (raw or "").strip()
    if not text:
        return ""
    match = re.fullmatch(
        r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?/?",
        text,
    )
    if not match:
        return ""
    return "https://github.com/" + match.group(1)


def is_release_version(version):
    """True when VERSION names a published release (X.Y.Z or 0.Y), false for 0.0.0-dev and -rc.N."""
    return bool(version) and version != "0.0.0-dev" and "-rc." not in version


def read_checkout_pin(root, *, require_appliance_images=False):
    def git(*args, check=True):
        result = subprocess.run(["git", "-C", str(root)] + list(args), capture_output=True, text=True, timeout=60)
        if check and result.returncode != 0:
            raise Unable("git %s in %s: %s" % (" ".join(args), root, result.stderr.strip()))
        return result

    where = "build the image from a clean git checkout root, not an assembled tree"
    top = Path(git("rev-parse", "--show-toplevel").stdout.strip()).resolve()
    if top != Path(root).resolve():
        raise Unable("the source root %s is not a repository root (git answers for %s): %s" % (root, top, where))
    if require_appliance_images and git("ls-tree", "-d", "--name-only", "HEAD", "appliance/images").stdout.strip() != "appliance/images":
        raise Unable("the source root's commit has no appliance/images: %s" % where)
    changed = git("status", "--porcelain", "--untracked-files=no").stdout.splitlines()
    if changed:
        raise Unable("the source root's tracked files differ from its commit, so the build has no source pin: %s"
                     % ", ".join(line[3:] for line in changed))
    remote_res = git("remote", "get-url", "origin", check=False)
    if remote_res.returncode != 0 or not remote_res.stdout.strip():
        raise Unable("checkout %s has no git origin remote; refusing to guess repository URL" % root)
    repository = normalize_repository_url(remote_res.stdout)
    if not repository:
        raise Unable("checkout %s has unrecognized git origin URL %r; refusing to guess repository URL" % (
            root, remote_res.stdout.strip()))
    return {
        "repository": repository,
        "commit": git("rev-parse", "HEAD").stdout.strip(),
        "tree": git("rev-parse", "HEAD^{tree}").stdout.strip(),
    }


def private_paths_in_checkout(root):
    """Return sorted private paths present in HEAD of the git checkout ROOT."""
    found = []
    for path in PRIVATE_PRODUCT_PATHS:
        res = subprocess.run(["git", "-C", str(root), "ls-tree", "--name-only", "HEAD", path],
                             capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            raise Unable("git ls-tree %s in %s: %s" % (path, root, res.stderr.strip()))
        if res.stdout.strip():
            found.append(path)
    return sorted(found)


def has_public_export_marker(root):
    res = subprocess.run(["git", "-C", str(root), "ls-tree", "--name-only", "HEAD", ".olivares-public-export"],
                         capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise Unable("git ls-tree .olivares-public-export in %s: %s" % (root, res.stderr.strip()))
    return res.stdout.strip() == ".olivares-public-export"


def source_pin(root):
    return read_checkout_pin(root, require_appliance_images=True)


def resolve_source_pins(options):
    """Resolve and verify (product_root, product_pin, recipe_root, recipe_pin).

    The repository URL of every archived member is read strictly from its git checkout's origin remote
    (never guessed or defaulted). For a release version (X.Y.Z / 0.Y) or whenever --product-source-root
    is supplied, product/olivares.tar MUST come from a verified public checkout of
    olivaresai/olivares carrying .olivares-public-export, zero private paths, and the exact expected
    public tag git tree; any unverified checkout is refused with LeakRefused (exit 2), distinct
    from Unable / could-not-look (exit 3).
    """
    version = getattr(options, "version", "")
    release_mode = is_release_version(version)
    product_root_arg = getattr(options, "product_source_root", "") or ""
    recipe_root_arg = getattr(options, "recipe_source_root", "") or ""
    expected_product_tree = getattr(options, "expected_product_tree", "") or ""
    expected_product_commit = getattr(options, "expected_product_commit", "") or ""
    expected_recipe_tree = getattr(options, "expected_recipe_tree", "") or ""
    expected_recipe_commit = getattr(options, "expected_recipe_commit", "") or ""

    for flag, val in (("--expected-product-tree", expected_product_tree),
                      ("--expected-product-commit", expected_product_commit),
                      ("--expected-recipe-tree", expected_recipe_tree),
                      ("--expected-recipe-commit", expected_recipe_commit)):
        if val and not SHA1_HEX.fullmatch(val):
            raise Unable("%s must be a 40-hex SHA-1, got %r" % (flag, val))

    if release_mode:
        if not product_root_arg:
            raise LeakRefused("a release build requires --product-source-root pointing to the published %s tag checkout" % ALLOWED_PRODUCT_REPOSITORY)
        if not expected_product_tree:
            raise LeakRefused("a release build requires --expected-product-tree matching the published %s tag tree" % ALLOWED_PRODUCT_REPOSITORY)

    if product_root_arg:
        product_root = Path(product_root_arg)
        product_pin = read_checkout_pin(product_root, require_appliance_images=False)
        leaked = private_paths_in_checkout(product_root)
        if leaked:
            raise LeakRefused("product checkout %s contains private paths: %s" % (product_root, ", ".join(leaked)))
        if product_pin["repository"] != ALLOWED_PRODUCT_REPOSITORY:
            raise LeakRefused("product checkout %s has origin %r; only %s is permitted" % (
                product_root, product_pin["repository"], ALLOWED_PRODUCT_REPOSITORY))
        if not has_public_export_marker(product_root):
            raise LeakRefused("product checkout %s lacks .olivares-public-export; refusing unverified tree" % product_root)
        if expected_product_tree and product_pin["tree"] != expected_product_tree:
            raise LeakRefused("product checkout tree %s does not match --expected-product-tree %s" % (
                product_pin["tree"], expected_product_tree))
        if expected_product_commit and product_pin["commit"] != expected_product_commit:
            raise LeakRefused("product checkout commit %s does not match --expected-product-commit %s" % (
                product_pin["commit"], expected_product_commit))
    else:
        product_root = Path(options.source_root)
        product_pin = read_checkout_pin(product_root, require_appliance_images=True)
        if expected_product_tree and product_pin["tree"] != expected_product_tree:
            raise LeakRefused("source checkout tree %s does not match --expected-product-tree %s" % (
                product_pin["tree"], expected_product_tree))
        if expected_product_commit and product_pin["commit"] != expected_product_commit:
            raise LeakRefused("source checkout commit %s does not match --expected-product-commit %s" % (
                product_pin["commit"], expected_product_commit))

    if recipe_root_arg:
        recipe_root = Path(recipe_root_arg)
        recipe_pin = read_checkout_pin(recipe_root, require_appliance_images=True)
        leaked = private_paths_in_checkout(recipe_root)
        if leaked:
            raise LeakRefused("recipe checkout %s contains private paths: %s" % (recipe_root, ", ".join(leaked)))
        if recipe_pin["repository"] not in ALLOWED_RECIPE_REPOSITORIES:
            raise LeakRefused("recipe checkout %s has origin %r; only %s are permitted" % (
                recipe_root, recipe_pin["repository"], ", ".join(ALLOWED_RECIPE_REPOSITORIES)))
        if release_mode and not expected_recipe_tree:
            raise LeakRefused("a release build with --recipe-source-root requires --expected-recipe-tree matching the public tag tree")
        if expected_recipe_tree and recipe_pin["tree"] != expected_recipe_tree:
            raise LeakRefused("recipe checkout tree %s does not match --expected-recipe-tree %s" % (
                recipe_pin["tree"], expected_recipe_tree))
        if expected_recipe_commit and recipe_pin["commit"] != expected_recipe_commit:
            raise LeakRefused("recipe checkout commit %s does not match --expected-recipe-commit %s" % (
                recipe_pin["commit"], expected_recipe_commit))
    elif product_root_arg and Path(options.source_root).resolve() != product_root.resolve():
        # Product and recipe roots differ, but no explicit --recipe-source-root was passed.
        # Server releases must pin a public recipe root; private desktop builds keep their composed recipe root.
        if release_mode and getattr(options, "edition", "server") == "server":
            raise LeakRefused("a release build with --product-source-root requires --recipe-source-root and --expected-recipe-tree")
        recipe_root = Path(options.source_root)
        recipe_pin = read_checkout_pin(recipe_root, require_appliance_images=True)
    else:
        recipe_root = product_root
        recipe_pin = product_pin
        if expected_recipe_tree and recipe_pin["tree"] != expected_recipe_tree:
            raise LeakRefused("recipe checkout tree %s does not match --expected-recipe-tree %s" % (
                recipe_pin["tree"], expected_recipe_tree))
        if expected_recipe_commit and recipe_pin["commit"] != expected_recipe_commit:
            raise LeakRefused("recipe checkout commit %s does not match --expected-recipe-commit %s" % (
                recipe_pin["commit"], expected_recipe_commit))

    return product_root, product_pin, recipe_root, recipe_pin


def nevra(name, epoch, version, release, arch):
    epoch = "" if str(epoch or "0") in ("0", "(none)") else "%s:" % epoch
    return "%s-%s%s-%s.%s" % (name, epoch, version, release, arch)


def spdx_expression(text):
    """True when TEXT parses as an SPDX license expression (SPDX 2.3 Annex D: identifiers, AND, OR, WITH, parentheses).
    The identifiers are checked for form, not against the license list."""
    tokens = re.findall(r"\(|\)|[^\s()]+", text)
    position = 0

    def term():
        nonlocal position
        if position < len(tokens) and tokens[position] == "(":
            position += 1
            expression()
            if position >= len(tokens) or tokens[position] != ")":
                raise ValueError(text)
            position += 1
            return
        if position >= len(tokens) or tokens[position] in ("AND", "OR", "WITH") or not LICENSE_ID.match(tokens[position]):
            raise ValueError(text)
        position += 1
        if position < len(tokens) and tokens[position] == "WITH":
            position += 1
            if position >= len(tokens) or not LICENSE_ID.match(tokens[position]):
                raise ValueError(text)
            position += 1

    def expression():
        nonlocal position
        term()
        while position < len(tokens) and tokens[position] in ("AND", "OR"):
            position += 1
            term()
    try:
        expression()
    except ValueError:
        return False
    return bool(tokens) and position == len(tokens)


def pinned_metadata(options, trees, section):
    """The packages of the pinned trees (SECTION of the pins file), each tree's repomd.xml checked against its pin, read from
    the metadata retain_metadata kept in --metadata."""
    relock = relock_module()
    pins = json.loads(Path(options.repositories).read_text())[section]
    metadata = Path(options.metadata)
    packages = []
    for alias, short in trees.items():
        repomd = (metadata / short / "repomd.xml").read_bytes()
        digest = hashlib.sha256(repomd).hexdigest()
        if digest != pins[alias]["repomd_sha256"]:
            raise Refused("%s: repomd.xml sha256 %s is not the pinned %s" % (alias, digest, pins[alias]["repomd_sha256"]))
        try:
            _, primary_sha256, found = relock.read_tree(metadata, short, ("src",) if section == "source_repositories"
                                                        else ("x86_64", "noarch"))
        except relock.Refused as issue:
            raise Refused("%s: %s" % (alias, issue))
        if primary_sha256 != pins[alias]["primary_sha256"]:
            raise Refused("%s: the primary's sha256 %s is not the pinned %s" % (alias, primary_sha256,
                                                                              pins[alias]["primary_sha256"]))
        packages += [dict(entry, repo=alias) for entries in found.values() for entry in entries]
    return packages


def retain_metadata(options):
    """The pinned metadata of the image trees and the source trees in --metadata, each checked against its pin
    (pinned_metadata refuses a tree that differs). It is a copy of the metadata the job read once, when the job names it
    (APPLIANCE_TREE_METADATA, the relock's), since AlmaLinux updates its trees in place and a second read can return
    another repomd.xml minutes later; without it, one read by GET here. It runs before KIWI: what it keeps is what KIWI
    installs from and what the outputs read after it."""
    metadata, job = Path(options.metadata), os.environ.get("APPLIANCE_TREE_METADATA")
    if job:
        metadata.mkdir()
        for short in (*TREES.values(), *("complete/" + short for short in TREES.values()), *SOURCE_TREES.values()):
            shutil.copytree(Path(job) / short, metadata / short)
    else:
        relock = relock_module()
        pins = json.loads(Path(options.repositories).read_text())
        for section, trees in (("repositories", TREES), ("source_repositories", SOURCE_TREES)):
            try:
                relock.fetch(pins[section], metadata, trees)
            except relock.Refused as issue:
                raise Refused(str(issue)) from issue
    pinned_metadata(options, TREES, "repositories")
    pinned_metadata(options, SOURCE_TREES, "source_repositories")


def installed(target):
    listed = sorted(Path(target).glob("*.packages"))
    if len(listed) != 1:
        raise Unable("%s holds %d KIWI package lists, not one" % (target, len(listed)))
    rows = []
    for line in listed[0].read_text().splitlines():
        if not line.strip():
            continue
        name, epoch, version, release, arch, _, license = line.split("|", 6)
        if name != "gpg-pubkey":
            rows.append({"name": name, "epoch": epoch, "version": version, "release": release, "arch": arch,
                         "license": license})
    return listed[0].name, rows


def resolve(options):
    """Every installed package with its origin (almalinux, product, build or container-runtime), sha256 and, for AlmaLinux,
    source RPM."""
    lock = json.loads(Path(options.lock).read_text())
    runtime = lock.get("container_runtime", {}).get("packages", {})
    pins = json.loads(Path(options.repositories).read_text())["repositories"]
    almalinux = {}
    for entry in pinned_metadata(options, TREES, "repositories"):
        almalinux[nevra(entry["name"], entry["epoch"], entry["version"], entry["release"], entry["arch"])] = entry
    delivery = json.loads((Path(options.delivery) / "delivery.json").read_text())
    products = {row["nevra"]: row for row in delivery["packages"]}
    built, vendored, refused = {}, {}, []
    if not runtime:
        refused.append("the lock pins no container runtime package, so Docker's RPMs would be taken for the product's own")
    for rpm in sorted(Path(options.build_packages).glob("*.rpm")):
        data = rpm.read_bytes()
        fields = header_fields(data)
        name = nevra(fields[NAME], fields.get(EPOCH), fields[VERSION], fields[RELEASE], fields[ARCH])
        digest = hashlib.sha256(data).hexdigest()
        # Docker's RPMs are the lock's, byte for byte: a file of their names that is another build is not the stage step's.
        if fields[NAME] in runtime:
            if (name, digest) != (runtime[fields[NAME]]["nevra"], runtime[fields[NAME]]["sha256"]):
                refused.append("%s in the build repository is %s (sha256 %s); the lock pins %s (sha256 %s)" % (
                    fields[NAME], name, digest, runtime[fields[NAME]]["nevra"], runtime[fields[NAME]]["sha256"]))
            vendored[name] = runtime[fields[NAME]]
        else:
            built[name] = digest
    listing, rows = installed(options.target_dir)
    resolved = []
    for row in rows:
        name = nevra(row["name"], row["epoch"], row["version"], row["release"], row["arch"])
        record = dict(row, nevra=name)
        if name in products:
            record.update(origin="product", sha256=products[name]["sha256"])
        elif name in vendored:
            entry = vendored[name]
            record.update(origin="container-runtime", sha256=entry["sha256"], url=entry["url"],
                          upstream=entry["upstream"])
        elif name in built:
            record.update(origin="build", sha256=built[name])
        elif name in almalinux:
            entry = almalinux[name]
            record.update(origin="almalinux", sha256=entry["sha256"], sourcerpm=entry["sourcerpm"], repo=entry["repo"],
                          url=pins[entry["repo"]]["baseurl"].rstrip("/") + "/" + entry["href"])
        else:
            refused.append("%s comes from no pinned repository, the delivery or the build repository" % name)
            continue
        locked = lock["image_packages"].get(row["name"])
        if locked and (locked["nevra"] != name or locked["sha256"] != record["sha256"]):
            refused.append("%s is installed as %s (sha256 %s); the lock pins %s (sha256 %s)" % (
                row["name"], name, record["sha256"], locked["nevra"], locked["sha256"]))
        resolved.append(record)
    if refused:
        raise Refused("; ".join(refused))
    return listing, lock, sorted(resolved, key=lambda r: r["nevra"])


def spdx_id(text):
    return re.sub(r"[^A-Za-z0-9.-]", "-", text)


def sbom(options, pin, listing, lock_sha256, packages, minor, recipe_pin=None):
    version = options.version
    image_id = "SPDXRef-Image"
    product_repo = pin["repository"]
    product_source = "%s commit %s, tree %s" % (product_repo, pin["commit"], pin["tree"])
    if recipe_pin and recipe_pin != pin:
        source = "%s; recipe %s commit %s, tree %s" % (
            product_source, recipe_pin["repository"], recipe_pin["commit"], recipe_pin["tree"])
    else:
        source = product_source
    documents, relationships, references = [], [], set()
    for record in packages:
        epoch = "" if record["epoch"] in ("0", "(none)", "") else record["epoch"] + ":"
        evr = "%s%s-%s" % (epoch, record["version"], record["release"])
        package = {"SPDXID": "SPDXRef-RPM-" + spdx_id(record["nevra"]), "name": record["name"], "versionInfo": evr,
                   "supplier": {"almalinux": "Organization: AlmaLinux OS Foundation",
                                "container-runtime": "Organization: Docker, Inc."}.get(record["origin"],
                                                                                       "Organization: Olivares AI"),
                   "downloadLocation": record.get("url") or "NOASSERTION", "filesAnalyzed": False,
                   "checksums": [{"algorithm": "SHA256", "checksumValue": record["sha256"]}],
                   "licenseConcluded": "NOASSERTION", "copyrightText": "NOASSERTION"}
        if spdx_expression(record["license"]):
            package["licenseDeclared"] = record["license"]
            references |= set(re.findall(r"LicenseRef-[A-Za-z0-9.-]+", record["license"]))
        else:
            package["licenseDeclared"] = "NOASSERTION"
            package["licenseComments"] = "The RPM License tag reads %r, which is not an SPDX license expression." \
                % record["license"]
        qualifiers = "arch=%s%s" % (record["arch"], "&epoch=" + record["epoch"] if epoch else "")
        if record["origin"] == "almalinux":
            locator = "pkg:rpm/almalinux/%s@%s-%s?%s&distro=almalinux-%s" % (record["name"], record["version"],
                                                                              record["release"], qualifiers, minor)
            package["sourceInfo"] = "built from the source RPM %s (AlmaLinux %s, %s)" % (record["sourcerpm"], minor,
                                                                                         record["repo"])
        elif record["origin"] == "container-runtime":
            locator = "pkg:rpm/docker/%s@%s-%s?%s" % (record["name"], record["version"], record["release"], qualifiers)
            upstream = record["upstream"]
            package["sourceInfo"] = ("binary RPM of Docker's rhel/10 repository, pinned by sha256 in the lock (container_runtime), "
                                     "which the recipe member of the source bundle carries; Docker publishes no source RPM of "
                                     "this version, so the source is the upstream release %s of %s (commit %s)"
                                     % (upstream["tag"], upstream["repository"], upstream["commit"]))
        else:
            locator = "pkg:rpm/olivares/%s@%s-%s?%s" % (record["name"], record["version"], record["release"], qualifiers)
            package["sourceInfo"] = "built from %s: the product and recipe members of the source bundle" % source
        package["externalRefs"] = [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                    "referenceLocator": locator}]
        documents.append(package)
        relationships.append({"spdxElementId": image_id, "relationshipType": "CONTAINS",
                              "relatedSpdxElement": package["SPDXID"]})
    image = {"SPDXID": image_id, "name": "olivares-appliance", "versionInfo": version, "supplier": "Organization: Olivares AI",
             "downloadLocation": "git+%s@%s" % (product_repo, pin["commit"]), "filesAnalyzed": False,
             "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
             "primaryPackagePurpose": "OPERATING_SYSTEM",
             "sourceInfo": "the recipe and product at %s; the AlmaLinux %s lock sha256 %s" % (source, minor, lock_sha256)}
    document = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "olivares-appliance-%s-x86_64" % version,
        "documentNamespace": "https://images.olivares.ai/spdx/olivares-appliance-%s-x86_64/%s" % (version, pin["commit"]),
        "creationInfo": {"created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "creators": ["Organization: Olivares AI", "Tool: olivares-appliance-release-outputs"]},
        "comment": "The image root of olivares-appliance %s (x86_64), built from %s with the AlmaLinux %s lock sha256 %s. "
                   "The packages are the image's rpm database as KIWI exported it (%s)." % (version, source, minor,
                                                                                           lock_sha256, listing),
        "packages": [image] + documents,
        "relationships": [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                           "relatedSpdxElement": image_id}] + relationships,
    }
    if references:
        document["hasExtractedLicensingInfos"] = [
            {"licenseId": reference, "name": reference,
             "extractedText": "%s is a license identifier AlmaLinux uses outside the SPDX License List, as an RPM License tag "
                              "of this image names it; the text is in the package that names it." % reference}
            for reference in sorted(references)]
    return document


def write_new(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "wb") as out:
        out.write(data)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def libzstd():
    import ctypes
    try:
        lib = ctypes.CDLL("libzstd.so.1")
    except OSError:
        raise Unable("neither Python's compression.zstd nor libzstd.so.1 is here")

    class Buffer(ctypes.Structure):
        _fields_ = [("data", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]
    lib.Buffer = Buffer
    for name in ("ZSTD_createCCtx", "ZSTD_createDStream"):
        getattr(lib, name).restype = ctypes.c_void_p
    for name in ("ZSTD_freeCCtx", "ZSTD_freeDStream", "ZSTD_initDStream"):
        getattr(lib, name).argtypes = [ctypes.c_void_p]
    lib.ZSTD_compressStream2.argtypes = [ctypes.c_void_p, ctypes.POINTER(Buffer), ctypes.POINTER(Buffer), ctypes.c_int]
    lib.ZSTD_compressStream2.restype = ctypes.c_size_t
    lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(Buffer), ctypes.POINTER(Buffer)]
    lib.ZSTD_decompressStream.restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    lib.ZSTD_CStreamOutSize.restype = ctypes.c_size_t
    lib.ZSTD_DStreamOutSize.restype = ctypes.c_size_t
    return lib


def size_guard(path, size=None):
    """The size of PATH (or SIZE, already measured), refused by name over the appliance payload limit."""
    size = Path(path).stat().st_size if size is None else size
    if size > APPLIANCE_PAYLOAD_MAX_BYTES:
        raise Refused("%s is %d bytes, over the appliance payload limit of %d bytes" % (
            Path(path).name, size, APPLIANCE_PAYLOAD_MAX_BYTES))
    return size


def source_bundle_part_max(edition):
    """The part size formats.json declares for EDITION's source bundle: 0 when the bundle stays one file."""
    text = (HERE.parent / "formats/formats.json").read_text()
    declared = json.loads("\n".join(line for line in text.splitlines() if not line.lstrip().startswith("//")))
    split = declared.get("source_bundle", {}).get(edition)
    if split is None:
        raise Unable("formats.json declares no source bundle for the %s edition" % edition)
    if not split["split"]:
        return 0
    if not 0 < split["split_part_max_bytes"] <= APPLIANCE_PAYLOAD_MAX_BYTES:
        raise Unable("formats.json: the %s source bundle's parts of %d bytes do not fit the appliance payload limit of %d"
                     % (edition, split["split_part_max_bytes"], APPLIANCE_PAYLOAD_MAX_BYTES))
    return split["split_part_max_bytes"]


PARTS_MAX = 999  # source-bundle.schema.json numbers parts NAME.001 to NAME.999


def part_name(name, number):
    return "%s.%03d" % (name, number)


class PartsFile:
    """A write-only file that continues in PATH.001, PATH.002, ... each of at most PART_MAX bytes. It keeps the sha256 of each
    part and of the whole stream, which are the descriptor's."""

    def __init__(self, path, part_max):
        self.path, self.part_max, self.size, self.digest = Path(path), part_max, 0, hashlib.sha256()
        self.parts, self.out, self.part_digest = [], None, None

    def _finish(self):
        if self.out:
            self.out.close()
            self.parts[-1]["sha256"] = self.part_digest.hexdigest()

    def write(self, data):
        view = memoryview(data)
        self.digest.update(view)
        self.size += len(view)
        while len(view):
            if self.out is None or self.parts[-1]["size"] == self.part_max:
                self._finish()
                if len(self.parts) == PARTS_MAX:
                    raise Refused("the source bundle is over %d parts of %d bytes; source-bundle.json numbers parts with three digits"
                                  % (PARTS_MAX, self.part_max))
                name = part_name(self.path.name, len(self.parts) + 1)
                self.out, self.part_digest = open(self.path.with_name(name), "xb"), hashlib.sha256()
                self.parts.append({"name": name, "size": 0})
            take = view[:self.part_max - self.parts[-1]["size"]]
            self.out.write(take)
            self.part_digest.update(take)
            self.parts[-1]["size"] += len(take)
            view = view[len(take):]
        return len(data)

    def close(self):
        self._finish()
        self.out = None


class ZstdWriter:
    """A write-only zstd file (level 3, zstd's default): Python's compression.zstd where it exists (3.14), else libzstd's
    streaming API (zstd.h ZSTD_compressStream2). With GUARD, it stops as soon as what it wrote passes the appliance payload
    limit, so no file over it is ever completed. It writes into OUT (a PartsFile, say) instead of the file PATH when given."""

    def __init__(self, path, guard=False, out=None):
        self.path, self.guard, self.written = Path(path), guard, 0
        self.out = out or open(path, "xb")
        try:
            from compression import zstd
            self.native = zstd.ZstdCompressor(level=3)
        except ImportError:
            import ctypes
            self.native, self.ctypes, self.lib = None, ctypes, libzstd()
            self.ctx = self.lib.ZSTD_createCCtx()
            self.size = self.lib.ZSTD_CStreamOutSize()
            self.target = ctypes.create_string_buffer(self.size)

    def _stream(self, data, end):
        Buffer = self.lib.Buffer
        source = self.ctypes.create_string_buffer(data, len(data))
        in_buf = Buffer(self.ctypes.cast(source, self.ctypes.c_void_p), len(data), 0)
        while True:
            out_buf = Buffer(self.ctypes.cast(self.target, self.ctypes.c_void_p), self.size, 0)
            left = self.lib.ZSTD_compressStream2(self.ctx, self.ctypes.byref(out_buf), self.ctypes.byref(in_buf),
                                                 2 if end else 0)
            if self.lib.ZSTD_isError(left):
                raise Unable("libzstd could not compress the bundle")
            self._emit(self.target.raw[:out_buf.pos])
            if (end and left == 0) or (not end and in_buf.pos == in_buf.size):
                return

    def _emit(self, data):
        self.out.write(data)
        self.written += len(data)
        if self.guard:
            size_guard(self.path, self.written)

    def write(self, data):
        if self.native:
            self._emit(self.native.compress(bytes(data)))
        elif data:
            self._stream(bytes(data), False)
        return len(data)

    def close(self):
        try:
            if self.native:
                self._emit(self.native.flush())
            else:
                self._stream(b"", True)
        finally:
            if not self.native:
                self.lib.ZSTD_freeCCtx(self.ctx)
            self.out.close()


class Concatenated:
    """The files of PATHS read in order as one stream."""

    def __init__(self, paths):
        self.paths, self.handle = list(paths), None

    def read(self, size):
        while True:
            if self.handle is None:
                if not self.paths:
                    return b""
                self.handle = open(self.paths.pop(0), "rb")
            data = self.handle.read(size)
            if data:
                return data
            self.handle.close()
            self.handle = None

    def close(self):
        if self.handle:
            self.handle.close()


class ZstdReader:
    """A read-only zstd stream over the files of PATHS in order, for tarfile's stream mode: compression.zstd where it exists,
    else libzstd."""

    def __init__(self, paths):
        self.source = Concatenated(paths)
        self.pending = b""
        try:
            from compression import zstd
            self.native = zstd.ZstdDecompressor()
        except ImportError:
            import ctypes
            self.native, self.ctypes, self.lib = None, ctypes, libzstd()
            self.stream = self.lib.ZSTD_createDStream()
            self.lib.ZSTD_initDStream(self.stream)
            self.size = self.lib.ZSTD_DStreamOutSize()
            self.target = ctypes.create_string_buffer(self.size)

    def _more(self):
        data = self.source.read(CHUNK)
        if not data:
            return False
        if self.native:
            self.pending += self.native.decompress(data)
            return True
        Buffer = self.lib.Buffer
        source = self.ctypes.create_string_buffer(data, len(data))
        in_buf = Buffer(self.ctypes.cast(source, self.ctypes.c_void_p), len(data), 0)
        while in_buf.pos < in_buf.size:
            out_buf = Buffer(self.ctypes.cast(self.target, self.ctypes.c_void_p), self.size, 0)
            if self.lib.ZSTD_isError(self.lib.ZSTD_decompressStream(self.stream, self.ctypes.byref(out_buf),
                                                                    self.ctypes.byref(in_buf))):
                raise Refused("the bundle does not decompress as zstd")
            self.pending += self.target.raw[:out_buf.pos]
        return True

    def read(self, size=-1):
        while (size < 0 or len(self.pending) < size) and self._more():
            pass
        if size < 0:
            size = len(self.pending)
        data, self.pending = self.pending[:size], self.pending[size:]
        return data

    def close(self):
        self.source.close()
        if not self.native:
            self.lib.ZSTD_freeDStream(self.stream)


def header_signature(data):
    """(signature packet bytes, main header bytes) of an RPM file: the signature header's OpenPGP entry and the main header
    from its magic through its data store, the range rpm's header signature covers."""
    if data[:4] != b"\xed\xab\xee\xdb" or data[96:99] != b"\x8e\xad\xe8":
        raise Refused("not an RPM file with a signature header")
    count, size = int.from_bytes(data[104:108], "big"), int.from_bytes(data[108:112], "big")
    store, entries = 112 + 16 * count, {}
    for i in range(count):
        tag, kind, where, n = (int.from_bytes(data[112 + 16 * i + 4 * j:116 + 16 * i + 4 * j], "big") for j in range(4))
        entries[tag] = (kind, where, n)
    main = store + size + (-(store + size) % 8)
    if data[main:main + 3] != b"\x8e\xad\xe8":
        raise Refused("no main header")
    mcount, msize = int.from_bytes(data[main + 8:main + 12], "big"), int.from_bytes(data[main + 12:main + 16], "big")
    body = data[main:main + 16 + 16 * mcount + msize]
    for tag in HEADER_SIGNATURES:
        if tag in entries:
            kind, where, n = entries[tag]
            if kind == 7:
                return data[store + where:store + where + n], body
            import base64
            end = data.index(b"\0", store + where)
            return base64.b64decode(data[store + where:end]), body
    raise Refused("its signature header carries no OpenPGP signature")


class Verifier:
    """gpg with only the locked AlmaLinux key, in a private home."""

    def __init__(self, key, expected):
        self.expected = expected
        self.home = tempfile.mkdtemp(prefix="g.")
        os.chmod(self.home, 0o700)
        self.gpg = ["gpg", "--homedir", self.home, "--batch", "--no-tty"]
        with tempfile.NamedTemporaryFile(dir=self.home) as handle:
            handle.write(key)
            handle.flush()
            if subprocess.run(self.gpg + ["--import", handle.name], capture_output=True, timeout=60).returncode != 0:
                raise Refused("the AlmaLinux key does not import")

    def verify(self, data):
        signature, body = header_signature(data)
        with tempfile.NamedTemporaryFile(dir=self.home) as sig, tempfile.NamedTemporaryFile(dir=self.home) as signed:
            sig.write(signature)
            sig.flush()
            signed.write(body)
            signed.flush()
            result = subprocess.run(self.gpg + ["--status-fd", "1", "--verify", sig.name, signed.name], capture_output=True,
                                    text=True, timeout=60)
        valid = [line.split() for line in result.stdout.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
        return result.returncode == 0 and len(valid) == 1 and valid[0][-1].upper() == self.expected

    def close(self):
        subprocess.run(["gpgconf", "--homedir", self.home, "--kill", "all"], capture_output=True, timeout=30)
        shutil.rmtree(self.home, ignore_errors=True)


def almalinux_key(options, lock):
    pinned = lock["distribution"]["key"]
    if options.almalinux_key:
        key = Path(options.almalinux_key).read_bytes()
    else:
        with urllib.request.urlopen(ALMALINUX_KEY_URL, timeout=60) as response:
            key = response.read()
    if hashlib.sha256(key).hexdigest() != pinned.get("sha256"):
        raise Refused("the AlmaLinux key has sha256 %s; the lock pins %s" % (hashlib.sha256(key).hexdigest(), pinned["sha256"]))
    if fingerprint(key) != pinned["fingerprint"].upper():
        raise Refused("the AlmaLinux key is %s; the lock pins %s" % (fingerprint(key), pinned["fingerprint"]))
    return key, pinned["fingerprint"].upper()


def git_archive(root, commit, output, *paths):
    with open(output, "xb") as out:
        result = subprocess.run(["git", "-C", str(root), "archive", "--format=tar", commit] + list(paths), stdout=out,
                                stderr=subprocess.PIPE, timeout=1800)
    if result.returncode != 0:
        raise Unable("git archive %s: %s" % (commit, result.stderr.decode(errors="replace").strip()))


def bundle(options, product_root, pin, recipe_root=None, recipe_pin=None):
    listing, lock, packages = resolve(options)
    lock_sha256 = hashlib.sha256(Path(options.lock).read_bytes()).hexdigest()
    key, key_fingerprint = almalinux_key(options, lock)
    source_pins = json.loads(Path(options.repositories).read_text())["source_repositories"]
    # AlmaLinux files a source RPM in either source tree, and some in both, with the same bytes (the relock refuses
    # otherwise); the first tree's copy is the one fetched.
    sources = {}
    for e in pinned_metadata(options, SOURCE_TREES, "source_repositories"):
        sources.setdefault(Path(e["href"]).name, dict(e, url=source_pins[e["repo"]]["baseurl"].rstrip("/") + "/" + e["href"]))
    built_from = {}
    for record in packages:
        if record["origin"] == "almalinux":
            built_from.setdefault(record["sourcerpm"], []).append(record)
    staging = Path(options.metadata) / "bundle"
    (staging / "srpms").mkdir(parents=True)
    try:
        return write_bundle(options, product_root, pin, recipe_root or product_root, recipe_pin or pin,
                            lock, lock_sha256, key, key_fingerprint, sources, built_from, staging)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def write_bundle(options, product_root, pin, recipe_root, recipe_pin, lock, lock_sha256, key, key_fingerprint,
                 sources, built_from, staging):
    members, files, refused, nevras = [], {}, [], []
    verifier = Verifier(key, key_fingerprint)
    try:
        for file, binaries in sorted(built_from.items()):
            entry = sources.get(file)
            if entry is None:
                refused.append("%s, the source of %s, is in neither pinned source tree" % (
                    file, ", ".join(r["nevra"] for r in binaries)))
                continue
            origin = entry["url"]
            cached = Path(options.srpms) / file if options.srpms else None
            path = staging / "srpms" / file
            if cached and cached.is_file():
                shutil.copyfile(cached, path)
            else:
                with urllib.request.urlopen(origin, timeout=600) as response, open(path, "xb") as out:
                    shutil.copyfileobj(response, out, CHUNK)
            digest = sha256_file(path)
            locked = [lock["image_packages"][r["name"]]["srpm"]["sha256"] for r in binaries
                      if r["name"] in lock["image_packages"] and "srpm" in lock["image_packages"][r["name"]]]
            if digest != entry["sha256"] or any(d != digest for d in locked):
                refused.append("%s: sha256 %s is not the pinned source metadata's %s" % (file, digest, entry["sha256"]))
                continue
            if not verifier.verify(path.read_bytes()):
                refused.append("%s: its header signature does not verify as the AlmaLinux key %s" % (file, key_fingerprint))
                continue
            member = "srpms/" + file
            nevras.append("%s  %s\n" % (nevra(entry["name"], entry["epoch"], entry["version"], entry["release"], "src"),
                                        digest))
            files[member] = path
            members.append({"path": member, "kind": "srpm", "size": path.stat().st_size, "sha256": digest,
                            "origin": origin, "binaries": sorted(r["nevra"] for r in binaries),
                            "signed_by": key_fingerprint})
    finally:
        verifier.close()
    if refused:
        raise Refused("; ".join(refused))
    for member, kind, src_root, src_pin, paths, origin in (
            ("product/olivares.tar", "product", product_root, pin, (),
             "git+%s@%s" % (pin["repository"], pin["commit"])),
            ("recipe/appliance-images.tar", "recipe", recipe_root, recipe_pin, ("appliance/images",),
             "git+%s@%s#appliance/images" % (recipe_pin["repository"], recipe_pin["commit"]))):
        path = staging / Path(member).name
        git_archive(src_root, src_pin["commit"], path, *paths)
        files[member] = path
        members.append({"path": member, "kind": kind, "size": path.stat().st_size, "sha256": sha256_file(path),
                        "origin": origin})
    sources_doc = {"schema": SOURCES_SCHEMA, "version": options.version, "source": pin,
                   "lock_sha256": lock_sha256, "members": members}
    if recipe_pin != pin:
        sources_doc["recipe_source"] = recipe_pin
    index = (json.dumps(sources_doc, indent=2) + "\n").encode()
    committed = int(subprocess.run(["git", "-C", str(product_root), "show", "-s", "--format=%ct", pin["commit"]],
                                   capture_output=True, text=True, check=True, timeout=60).stdout.strip())
    name = "olivares-appliance-%s-source.tar.zst" % options.version
    archive = Path(options.target_dir) / name
    # The release asset limit, before source-bundle.json: the writer stops once it passes the limit, and the finished
    # archive is measured again; a refused archive does not stay. An edition that declares its bundle split has no such
    # limit on the stream: it is written as parts, each within the declared part size.
    part_max = source_bundle_part_max(options.edition)
    if part_max and os.path.lexists(archive):  # the unsplit write creates NAME exclusively; a split one must not take it either
        raise FileExistsError(errno.EEXIST, "File exists", str(archive))
    parts = PartsFile(archive, part_max) if part_max else None
    writer = ZstdWriter(archive, guard=not part_max, out=parts)
    try:
        try:
            with tarfile.open(fileobj=writer, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
                for member, size, stream in [("SOURCES.json", len(index), None)] + [
                        (m["path"], m["size"], files[m["path"]]) for m in members]:
                    info = tarfile.TarInfo(member)
                    info.size, info.mode, info.mtime, info.type = size, 0o644, committed, tarfile.REGTYPE
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    if stream is None:
                        import io
                        tar.addfile(info, io.BytesIO(index))
                    else:
                        with open(stream, "rb") as handle:
                            tar.addfile(info, handle)
        finally:
            writer.close()
        if parts and len(parts.parts) == 1:  # it fits one part: one file, as an edition that is not split writes it
            os.rename(archive.with_name(parts.parts[0]["name"]), archive)
            parts = None
        size = parts.size if parts else size_guard(archive)
    except BaseException:  # no archive and no part this write created stays
        for leftover in [archive.with_name(p["name"]) for p in parts.parts] if parts else [archive]:
            leftover.unlink(missing_ok=True)
        raise
    descriptor = {"schema": BUNDLE_SCHEMA, "name": name, "size": size,
                  "sha256": parts.digest.hexdigest() if parts else sha256_file(archive),
                  "members": len(members) + 1, "sources_sha256": hashlib.sha256(index).hexdigest()}
    if parts:
        descriptor["parts"] = parts.parts
    write_new(Path(options.target_dir) / "source-bundle.json", (json.dumps(descriptor, indent=2) + "\n").encode())
    write_new(Path(options.target_dir) / ("olivares-appliance-%s-source-nevras.txt" % options.version),
              "".join(sorted(nevras)).encode())
    return descriptor, len([m for m in members if m["kind"] == "srpm"])


def bundle_files(target, name, descriptor):
    """The files of the bundle's stream in order, each checked against the descriptor: the archive NAME, or the numbered parts
    the descriptor lists (and no other), each within the appliance payload limit and the whole stream's size and sha256."""
    parts = descriptor.get("parts", False)
    if parts is False:
        names = [name]
        listed = [{"name": name, "size": descriptor["size"], "sha256": descriptor["sha256"]}]
    else:
        listed = parts
        if not isinstance(parts, list) or len(parts) < 2 \
                or not all(isinstance(p, dict) and sorted(p) == ["name", "sha256", "size"] for p in parts):
            raise Refused("source-bundle.json lists parts that are not at least two of name, size and sha256")
        names = [part_name(name, number) for number in range(1, len(parts) + 1)]
        if [p["name"] for p in parts] != names:
            raise Refused("source-bundle.json lists the parts %s, which are not %s.001 and on in order" % (
                [p["name"] for p in parts], name))
    numbered = re.compile(re.escape(name) + r"(\.[0-9]{3})?")
    stray = sorted(set(p.name for p in target.iterdir() if numbered.fullmatch(p.name)) - set(names))
    if stray:
        raise Refused("%s is beside the %s source-bundle.json lists" % (", ".join(stray), "parts" if parts is not False else "archive"))
    whole, total, files = hashlib.sha256(), 0, []
    for part in listed:
        files.append(target / part["name"])
        try:
            regular = stat.S_ISREG(os.lstat(files[-1]).st_mode)
        except FileNotFoundError:
            regular = False
        if not regular:
            raise Refused("%s is not a regular file here" % part["name"])
        digest, size = hashlib.sha256(), 0
        with open(files[-1], "rb") as handle:
            for chunk in iter(lambda: handle.read(CHUNK), b""):
                digest.update(chunk)
                whole.update(chunk)
                size += len(chunk)
        if (size, digest.hexdigest()) != (part["size"], part["sha256"]) or size > APPLIANCE_PAYLOAD_MAX_BYTES:
            raise Refused("%s is not the size and sha256 source-bundle.json names, or is over the appliance payload limit"
                          % part["name"])
        total += size
    if (total, whole.hexdigest()) != (descriptor["size"], descriptor["sha256"]):
        raise Refused("the parts of %s are not the size and sha256 of the stream source-bundle.json names" % name)
    return files


def verify_bundle(target, version, edition=None):
    """The consumer's checks: the descriptor's fields, the archive's size and sha256, regular files
    only, SOURCES.json alone at the root with the descriptor's digest, and every other member exactly as SOURCES.json
    lists it, nothing more or less."""
    target = Path(target)
    stem = "olivares-appliance-%s%s" % ((edition + "-") if edition else "", version)
    descriptor_name = stem + "-source-bundle.json" if edition else "source-bundle.json"
    descriptor = json.loads((target / descriptor_name).read_text())
    name = stem + "-source.tar.zst"
    if sorted(k for k in descriptor if k != "parts") != sorted(BUNDLE_FIELDS) or descriptor["schema"] != BUNDLE_SCHEMA \
            or descriptor["name"] != name:
        raise Refused("%s is not %s for %s: %s" % (descriptor_name, BUNDLE_SCHEMA, name, sorted(descriptor)))
    files = bundle_files(target, name, descriptor)
    seen, index = {}, None
    reader = ZstdReader(files)
    try:
        with tarfile.open(fileobj=reader, mode="r|") as tar:
            for info in tar:
                if not info.isreg():
                    raise Refused("%s is not a regular file" % info.name)
                if info.name in seen:
                    raise Refused("%s is in the archive twice" % info.name)
                digest, handle = hashlib.sha256(), tar.extractfile(info)
                data = b""
                for chunk in iter(lambda: handle.read(CHUNK), b""):
                    digest.update(chunk)
                    if info.name == "SOURCES.json":
                        data += chunk
                seen[info.name] = (info.size, digest.hexdigest())
                if info.name == "SOURCES.json":
                    index = data
    finally:
        reader.close()
    roots = sorted(n for n in seen if "/" not in n)
    if roots != ["SOURCES.json"] or index is None:
        raise Refused("the archive's root holds %s; it holds exactly SOURCES.json" % roots)
    if hashlib.sha256(index).hexdigest() != descriptor["sources_sha256"]:
        raise Refused("SOURCES.json is not the bytes source-bundle.json's sources_sha256 names")
    parsed_index = json.loads(index)
    src_obj = parsed_index.get("source")
    if is_release_version(version):
        if not isinstance(src_obj, dict) or src_obj.get("repository") != ALLOWED_PRODUCT_REPOSITORY:
            raise LeakRefused("SOURCES.json source.repository must be %s, got %r" % (
                ALLOWED_PRODUCT_REPOSITORY, src_obj.get("repository") if isinstance(src_obj, dict) else src_obj))
        recipe_obj = parsed_index.get("recipe_source")
        if recipe_obj is not None and (not isinstance(recipe_obj, dict)
                                       or recipe_obj.get("repository") not in ALLOWED_RECIPE_REPOSITORIES):
            raise LeakRefused("SOURCES.json recipe_source.repository is not an allowed repository: %r" % recipe_obj)
    else:
        if not isinstance(src_obj, dict) or not normalize_repository_url(src_obj.get("repository", "")):
            raise Refused("SOURCES.json source.repository is missing or malformed: %r" % src_obj)
    listed = {m["path"]: (m["size"], m["sha256"]) for m in parsed_index["members"]}
    if "SOURCES.json" in listed:
        raise Refused("SOURCES.json lists itself")
    problems = ["%s: %s in the archive, %s in SOURCES.json" % (path, seen.get(path), listed.get(path))
                for path in sorted(set(seen) - {"SOURCES.json"} | set(listed)) if seen.get(path) != listed.get(path)]
    if problems:
        raise Refused("; ".join(problems))
    if descriptor["members"] != len(listed) + 1:
        raise Refused("source-bundle.json counts %d members; the archive holds %d" % (descriptor["members"], len(seen)))
    return len(seen)


def add_source_verification_args(parser):
    parser.add_argument("--product-source-root", default="")
    parser.add_argument("--expected-product-tree", default="")
    parser.add_argument("--expected-product-commit", default="")
    parser.add_argument("--recipe-source-root", default="")
    parser.add_argument("--expected-recipe-tree", default="")
    parser.add_argument("--expected-recipe-commit", default="")


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    pin_cmd = commands.add_parser("pin")
    pin_cmd.add_argument("--source-root", required=True)
    pin_cmd.add_argument("--version", default="0.0.0-dev")
    pin_cmd.add_argument("--edition", choices=("server", "desktop"), default="server")
    add_source_verification_args(pin_cmd)
    retained = commands.add_parser("retain")
    retained.add_argument("--repositories", required=True)
    retained.add_argument("--metadata", required=True)
    for command in ("sbom", "bundle"):
        build = commands.add_parser(command)
        for name in ("--target-dir", "--version", "--lock", "--repositories", "--metadata", "--delivery",
                     "--build-packages", "--source-root"):
            build.add_argument(name, required=True)
        build.add_argument("--edition", choices=("server", "desktop"), default="server")
        add_source_verification_args(build)
        if command == "bundle":
            build.add_argument("--srpms", default="")
            build.add_argument("--almalinux-key", default="")
    check = commands.add_parser("verify-bundle")
    check.add_argument("--target-dir", required=True)
    check.add_argument("--version", required=True)
    check.add_argument("--edition", choices=("server", "desktop"))
    commands.add_parser("check-size").add_argument("--file", required=True)
    try:
        options = parser.parse_args(argv)
    except SystemExit:
        return 3
    try:
        if options.command == "check-size":
            size = size_guard(options.file)
            print("release_outputs.py: %s is %d bytes, within the appliance payload limit of %d bytes" % (
                Path(options.file).name, size, APPLIANCE_PAYLOAD_MAX_BYTES))
            return 0
        if options.command == "retain":
            retain_metadata(options)
            print("release_outputs.py: the pinned metadata of %d trees is kept in %s" % (
                len(TREES) + len(SOURCE_TREES), options.metadata))
            return 0
        if options.command != "pin":
            try:
                native_build_version(options.version)
            except ValueError as error:
                raise Unable("VERSION is X.Y.Z, X.Y.Z-rc.N or 0.0.0-dev, not %r" % options.version) from error
        if options.command == "verify-bundle":
            count = verify_bundle(options.target_dir, options.version, options.edition)
            print("release_outputs.py: the source bundle holds %d regular files as SOURCES.json lists them" % count)
            return 0
        product_root, pin, recipe_root, recipe_pin = resolve_source_pins(options)
        if options.command == "pin":
            out = dict(pin)
            if recipe_pin != pin:
                out["recipe_source"] = recipe_pin
            print(json.dumps(out, sort_keys=True))
            return 0
        if options.command == "bundle":
            descriptor, srpms = bundle(options, product_root, pin, recipe_root, recipe_pin)
            print("release_outputs.py: %s, %d bytes, %d members (%d source RPMs)" % (
                descriptor["name"], descriptor["size"], descriptor["members"], srpms))
            return 0
        listing, lock, packages = resolve(options)
        lock_sha256 = hashlib.sha256(Path(options.lock).read_bytes()).hexdigest()
        data = (json.dumps(sbom(options, pin, listing, lock_sha256, packages, lock["distribution"]["minor"],
                                recipe_pin=recipe_pin), indent=2)
                + "\n").encode()
        target = Path(options.target_dir)
        write_new(target / ("olivares-appliance-%s-x86_64.spdx.json" % options.version), data)
        write_new(target / "sbom.spdx.json", data)
        print("release_outputs.py: SBOM of %d packages, source %s, lock %s" % (len(packages), pin["commit"], lock_sha256))
        return 0
    except Refused as issue:
        print("release_outputs.py: refused: %s" % issue, file=sys.stderr)
        return 1
    except LeakRefused as issue:
        print("release_outputs.py: leak-refused: %s" % issue, file=sys.stderr)
        return 2
    except (Unable, OSError, ValueError, KeyError, IndexError, tarfile.TarError, subprocess.SubprocessError) as issue:
        print("release_outputs.py: could-not-look: %s" % issue, file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
