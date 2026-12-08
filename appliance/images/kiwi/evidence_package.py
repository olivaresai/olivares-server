#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The Server image's installed evidence, as one package of its signed delivery.

  evidence_package.py stage --overlay OVERLAY --product-rpm RPM --version VERSION --native-version NATIVE
                            --base-config BASE.yaml --out DIR
  evidence_package.py check --overlay OVERLAY --rpm EVIDENCE_RPM

OVERLAY is a candidate's sealed overlay, olivares-evidence-<version>-<sha12>-linux-amd64.tar.gz as the seal job packs it
(scripts/release/installed-evidence/CONTRACT.md): rootfs/usr/share/olivares/evidence/v1/<component>/ with exactly
manifest.json, manifest.sig, provenance.json, sbom.spdx.json and scan.json per component, and transaction/ with the
installation's signed release receipt (installed-release.json and installed-release.sig).

stage refuses an overlay holding anything else (a link, a device, a path that leaves the archive, a duplicate, an
unexpected name), an overlay with no engine record, an engine record whose subject is not the product RPM's
/usr/bin/olivares by its SHA-256, a record of another version or of a release other than the others and the receipt.
It writes into the new directory DIR the evidence files (files/), the nfpm configuration of olivares-evidence
(olivares-evidence.yaml: the records at /usr/share/olivares/evidence/v1/, root's, 0644 in 0755 directories, and the
root-owned 0755 directory of the installation's trust, /etc/olivares/trust, which the policy labels olivares_trust_t)
and BASE.yaml's configuration again with olivares-evidence of NATIVE as a dependency, in the list the RPM takes
(overrides.rpm.depends when the configuration has one, as nfpm replaces the top level's with it), in olivares-appliance-base.yaml: the
appliance layer both recipes install pulls the evidence from the same signed delivery, the KIWI image and the Anaconda
install alike. The receipt is not installed: authenticated provisioning (olivares release install-trust, with the pin
selected from the dispatch) places it under /etc/olivares/trust on the installed system.

check reads the built package back: its payload holds exactly the overlay's records at their installed paths, byte for
byte, root's, 0644 regular files in 0755 directories, the trust directory and nothing else, no link among them.

Exit 0 accepted; 1 refused (the reason on stderr); 2 could not run (a missing tool or file).
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

EVIDENCE_ROOT = "/usr/share/olivares/evidence/v1"
TRUST_DIR = "/etc/olivares/trust"
# The payload names the executable as ./usr/bin/olivares (rpmbuild) or /usr/bin/olivares (nfpm, the product-dev package
# qualification-delivery.sh --product-only builds).
ENGINE_MEMBERS = ("./usr/bin/olivares", "usr/bin/olivares", "/usr/bin/olivares")
RECORD_FILES = ("manifest.json", "manifest.sig", "provenance.json", "sbom.spdx.json", "scan.json")
RECEIPT_FILES = ("installed-release.json", "installed-release.sig")
ROOTFS_PREFIX = "rootfs/usr/share/olivares/evidence/v1/"
# The directories above the records, as the seal job's tar lists them.
PARENTS = {"rootfs", "rootfs/usr", "rootfs/usr/share", "rootfs/usr/share/olivares", "rootfs/usr/share/olivares/evidence",
           "rootfs/usr/share/olivares/evidence/v1", "transaction"}
COMPONENT = re.compile(r"[a-z0-9][a-z0-9-]*")
MAX_MEMBER = 64 * 1024 * 1024


class Refused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise Refused(message)


def strict_json(raw, what):
    def pairs(items):
        keys = [k for k, _ in items]
        require(len(keys) == len(set(keys)), f"{what}: a duplicate key")
        return dict(items)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, ValueError) as error:
        raise Refused(f"{what} is not UTF-8 JSON: {error}")


def read_overlay(path):
    """The overlay's records {component: {file: bytes}} and its receipt {file: bytes}, refusing anything else."""
    records, receipt, seen = {}, {}, set()
    try:
        with tarfile.open(path, "r:gz") as tar:
            for member in tar:
                name = member.name[2:] if member.name.startswith("./") else member.name
                name = name.rstrip("/") if member.isdir() else name
                parts = PurePosixPath(name).parts
                require(name and not name.startswith("/") and ".." not in parts and "." not in parts
                        and "/".join(parts) == name, f"the overlay holds a path outside its tree: {member.name!r}")
                require(name not in seen, f"the overlay names {name} twice")
                seen.add(name)
                # Only files and directories: a link, a FIFO or a device would escape the per-file checks.
                require(member.isreg() or member.isdir(),
                        f"the overlay holds {name}, which is neither a regular file nor a directory")
                if member.isdir():
                    inside = name.startswith(ROOTFS_PREFIX) and COMPONENT.fullmatch(name[len(ROOTFS_PREFIX):])
                    require(name in PARENTS or inside, f"the overlay holds an unexpected directory {name}")
                    continue
                require(member.size <= MAX_MEMBER, f"{name} is larger than an evidence document")
                if name.startswith(ROOTFS_PREFIX):
                    component, _, file = name[len(ROOTFS_PREFIX):].partition("/")
                    require(COMPONENT.fullmatch(component) and file in RECORD_FILES,
                            f"the overlay holds {name}, which is not a component's evidence record")
                    target = records.setdefault(component, {})
                elif name.startswith("transaction/"):
                    file = name[len("transaction/"):]
                    require(file in RECEIPT_FILES, f"the overlay holds {name}, which is not the release receipt")
                    target = receipt
                else:
                    raise Refused(f"the overlay holds {name}, outside {ROOTFS_PREFIX} and transaction/")
                with tar.extractfile(member) as source:
                    target[file] = source.read()
    except (OSError, EOFError, tarfile.TarError) as error:
        raise Refused(f"the overlay is not a gzip tar archive: {error}")
    return records, receipt


def check_overlay(records, receipt, engine_sha256, version):
    """The records the image installs are the sealed records of this product's engine and of one release."""
    require("olivares" in records, "the overlay holds no evidence of the engine (v1/olivares/)")
    for component, files in records.items():
        require(sorted(files) == sorted(RECORD_FILES), f"{component}: the record holds exactly {', '.join(RECORD_FILES)}")
    require(sorted(receipt) == sorted(RECEIPT_FILES), "the overlay holds the release receipt and its signature")
    receipt_release = strict_json(receipt["installed-release.json"], "installed-release.json").get("release")
    require(isinstance(receipt_release, dict) and receipt_release.get("version") == version,
            f"the release receipt is not of {version}")
    for component, files in sorted(records.items()):
        manifest = strict_json(files["manifest.json"], f"{component}/manifest.json")
        require(isinstance(manifest.get("component"), dict) and manifest["component"].get("id") == component,
                f"{component}/manifest.json names another component")
        require(manifest.get("release") == receipt_release,
                f"{component}/manifest.json is of another release than the receipt")
        documents = manifest.get("documents")
        require(isinstance(documents, dict), f"{component}/manifest.json names no documents")
        for key, file in (("provenance", "provenance.json"), ("sbom", "sbom.spdx.json"), ("scan", "scan.json")):
            entry = documents.get(key)
            require(isinstance(entry, dict) and entry.get("file") == file
                    and entry.get("sha256") == hashlib.sha256(files[file]).hexdigest(),
                    f"{component}/{file} is not the document its manifest signs")
    engine = strict_json(records["olivares"]["manifest.json"], "olivares/manifest.json")["subject"]
    # The engine record must name the product's engine, by its name and its bytes: the evidence the installed
    # engine reads is the evidence of the binary it runs.
    require(isinstance(engine, dict) and engine.get("name") == "olivares" and engine.get("sha256") == engine_sha256,
            f"the sealed evidence is not of the product's engine (/usr/bin/olivares SHA-256 {engine_sha256})")


def rpm_engine_sha256(rpm):
    """The SHA-256 of the product RPM's /usr/bin/olivares, read from its payload."""
    with subprocess.Popen(["rpm2cpio", str(rpm)], stdout=subprocess.PIPE) as source:
        try:
            out = subprocess.run(["cpio", "--quiet", "-i", "--to-stdout", *ENGINE_MEMBERS],
                                 stdin=source.stdout, capture_output=True, check=True).stdout
        finally:
            source.stdout.close()
        # rpm2cpio exits 1 on an nfpm-built package whose payload it writes in full (rpm2cpio of rpm 4, measured on
        # the build host): cpio's own status (check=True) says whether the archive it read was complete.
        source.wait()
        require(out, "the product RPM holds no readable /usr/bin/olivares")
    return hashlib.sha256(out).hexdigest()


def write_stage(records, out, native_version, base_config):
    """The evidence files, the evidence package's configuration and the base layer's that requires it."""
    files = out / "files"
    contents = [{"dst": TRUST_DIR, "type": "dir", "file_info": {"mode": 0o755, "owner": "root", "group": "root"}},
                {"dst": EVIDENCE_ROOT, "type": "dir", "file_info": {"mode": 0o755, "owner": "root", "group": "root"}}]
    for component, documents in sorted(records.items()):
        directory = files / component
        directory.mkdir(parents=True)
        contents.append({"dst": f"{EVIDENCE_ROOT}/{component}", "type": "dir",
                         "file_info": {"mode": 0o755, "owner": "root", "group": "root"}})
        for name in RECORD_FILES:
            with (directory / name).open("xb") as target:
                target.write(documents[name])
            contents.append({"src": str(directory / name), "dst": f"{EVIDENCE_ROOT}/{component}/{name}",
                             "file_info": {"mode": 0o644, "owner": "root", "group": "root"}})
    config = {
        "name": "olivares-evidence", "arch": "all", "platform": "linux", "version": native_version,
        "version_schema": "none", "section": "admin", "priority": "optional",
        "maintainer": "Olivares AI <enterprise@olivares.ai>", "vendor": "Olivares AI", "homepage": "https://olivares.ai",
        "license": "AGPL-3.0-only",
        "description": "Installed evidence of the Olivares AI engine and the connectors it embeds.\nThe sealed records "
                       "the engine verifies under the installation's trust, and the root-owned directory that trust "
                       "is provisioned into.",
        "contents": contents,
    }
    (out / "olivares-evidence.yaml").write_text(json.dumps(config, indent=2) + "\n")
    # The base configuration is the JSON subset of YAML under a block of # comment lines.
    text = "\n".join(line for line in base_config.read_text().splitlines() if not line.lstrip().startswith("#"))
    base = strict_json(text.encode(), str(base_config))
    require(isinstance(base, dict) and base.get("name") == "olivares-appliance-base",
            f"{base_config} is not the configuration of olivares-appliance-base")
    requirement = f"olivares-evidence = {native_version}"
    # nfpm merges overrides.rpm over the top level and a list there replaces the top level's (mergo, no append): the RPM
    # requires what overrides.rpm.depends lists when it lists anything, so the requirement goes there, and to the top
    # level for an RPM without that override.
    rpm = (base.get("overrides") or {}).get("rpm") or {}
    for holder in (base, rpm):
        require("depends" not in holder or isinstance(holder["depends"], list), f"{base_config}: depends is not a list")
    base["depends"] = [*base.get("depends", []), requirement]
    if rpm.get("depends"):
        rpm["depends"] = [*rpm["depends"], requirement]
    (out / "olivares-appliance-base.yaml").write_text(json.dumps(base, indent=2) + "\n")


def stage(overlay, product_rpm, version, native_version, base_config, out):
    require(not out.exists() and not out.is_symlink(), f"{out} must be new")
    records, receipt = read_overlay(overlay)
    check_overlay(records, receipt, rpm_engine_sha256(product_rpm), version)
    out.mkdir()
    write_stage(records, out, native_version, base_config)


def expected_payload(records):
    """{path: (kind, sha256 or None)} the evidence package installs."""
    expected = {TRUST_DIR: ("dir", None), EVIDENCE_ROOT: ("dir", None)}
    for component, documents in records.items():
        expected[f"{EVIDENCE_ROOT}/{component}"] = ("dir", None)
        for name in RECORD_FILES:
            expected[f"{EVIDENCE_ROOT}/{component}/{name}"] = ("file", hashlib.sha256(documents[name]).hexdigest())
    return expected


def compare_payload(expected, dump, extracted):
    """DUMP is `rpm -qp --dump` (path size mtime digest mode owner group config doc rdev symlink per line); EXTRACTED,
    the payload unpacked: every path is the expected kind, root's, 0644 or 0755, its bytes the overlay's."""
    seen = {}
    for line in dump.splitlines():
        fields = line.split(" ")
        require(len(fields) >= 11, f"an unreadable payload line: {line!r}")
        path, mode, owner, group, link = fields[0], int(fields[4], 8), fields[5], fields[6], " ".join(fields[10:])
        require(path not in seen, f"the package names {path} twice")
        require(owner == "root" and group == "root", f"{path} is not root's ({owner}:{group})")
        require(link == "X" and not stat.S_ISLNK(mode), f"{path} is a link")
        if stat.S_ISDIR(mode):
            require(stat.S_IMODE(mode) == 0o755, f"{path} is a directory of mode {stat.S_IMODE(mode):o}, not 755")
            seen[path] = ("dir", None)
        else:
            require(stat.S_ISREG(mode) and stat.S_IMODE(mode) == 0o644, f"{path} is not a 0644 regular file")
            local = extracted / path.lstrip("/")
            require(local.is_file() and not local.is_symlink(), f"{path} is not in the unpacked payload")
            seen[path] = ("file", hashlib.sha256(local.read_bytes()).hexdigest())
    missing = sorted(set(expected) - set(seen))
    extra = sorted(set(seen) - set(expected))
    require(not missing and not extra, f"the package payload differs from the overlay: missing {missing}, extra {extra}")
    differ = sorted(p for p in expected if expected[p] != seen[p])
    require(not differ, f"the package holds other bytes or kinds than the overlay at {differ}")


def check(overlay, rpm):
    records, _ = read_overlay(overlay)
    dump = subprocess.run(["rpm", "-qp", "--dump", str(rpm)], capture_output=True, text=True, check=True).stdout
    with tempfile.TemporaryDirectory() as tmp:
        with subprocess.Popen(["rpm2cpio", str(rpm)], stdout=subprocess.PIPE) as source:
            try:
                subprocess.run(["cpio", "--quiet", "-i", "-d", "--no-absolute-filenames"], stdin=source.stdout,
                               cwd=tmp, check=True)
            finally:
                source.stdout.close()
            # As above, cpio's status, not rpm2cpio's, says the payload was read in full; compare_payload then needs
            # every file of the dump in the unpacked tree.
            source.wait()
        compare_payload(expected_payload(records), dump, Path(tmp))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    sub = parser.add_subparsers(dest="mode", required=True)
    staged = sub.add_parser("stage")
    staged.add_argument("--overlay", type=Path, required=True)
    staged.add_argument("--product-rpm", type=Path, required=True)
    staged.add_argument("--version", required=True, help="the candidate version, X.Y.Z-rc.N")
    staged.add_argument("--native-version", required=True, help="the delivery's package version (image_version.py)")
    staged.add_argument("--base-config", type=Path, required=True)
    staged.add_argument("--out", type=Path, required=True)
    checked = sub.add_parser("check")
    checked.add_argument("--overlay", type=Path, required=True)
    checked.add_argument("--rpm", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.mode == "stage":
            stage(args.overlay, args.product_rpm, args.version, args.native_version, args.base_config, args.out)
        else:
            check(args.overlay, args.rpm)
    except Refused as error:
        print(f"evidence_package.py: {error}", file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"evidence_package.py: could not run: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
