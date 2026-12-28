#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""relock-almalinux.py --metadata DIR --output NEW --utc UTC [--fetch] [--add SECTION=NAME ...] — a new AlmaLinux 10 lock
after the pinned trees moved, or with new roots.

AlmaLinux publishes its updates into the minor tree it names (10.3), so the pinned repomd.xml stops being served after
the next push and the builder refuses to install (bootstrap.sh). This writes, into the new directory NEW, the successor
of this directory's input-lock.json and bootstrap.sh, of the description's pins (appliance/images/kiwi/almalinux-
repositories.json) and of the Anaconda builder's tool lock (appliance/images/anaconda/builder-lock.json), to be reviewed
and committed in their place. It never writes them in place.

DIR holds baseos/, appstream/ and epel/, and the source trees baseos-source/, appstream-source/ and epel-source/, each
with repomd.xml and the primary file it names (with --fetch, all are first read by GET from the pinned base URLs). For
each tree:
  * the primary's sha256 and its decompressed sha256 must be the repomd.xml's checksum and open-checksum;
  * the new pin is the repomd.xml's sha256, except for EPEL's trees: EPEL republishes its repomd.xml almost daily, so no
    pin names it, and the files below hold only its base URL. The builder's EPEL packages are pinned by NEVRA and sha256
    alone, which bootstrap.sh checks, so a moved EPEL tree that serves the same packages writes the same files.
For each locked RPM (the builder's and the image's), the candidate is the highest EVR (rpmvercmp) of its name among the
x86_64 and noarch packages of the trees, and it must move forward: a locked name that is gone, an older EVR, or the same
NEVRA with other bytes is refused. The Anaconda builder installs its tools from the two AlmaLinux image trees and refuses
any other set of NEVRAs than its lock's (builder.py), so each root and transaction NEVRA of that lock moves the same way,
to the highest EVR of its name and arch in those two trees; one that is gone or only older is refused. A dependency that
appears or goes is not a relock: builder.py names it, and the lock is recorded again (builder.py --record-lock) in a
reviewed change. Its repositories_sha256 is the sha256 of the new almalinux-repositories.json. An image root may come only from the two AlmaLinux trees; EPEL and CRB serve the builder
alone. The new entry takes its NEVRA, sha256, location and tree from the metadata, and names the URL of its own copy:
AlmaLinux and EPEL sign every package in the tree, so that copy is the signed one. Each entry also names its source RPM:
the NEVRA, sha256, location and URL of its SOURCERPM in the source tree of the same repository (AlmaLinux serves its
source trees from vault.almalinux.org). A source RPM that is in no source tree, or whose NEVRA the lock already pins with
other bytes, is refused. The key pins never change. The lock is written in the canonical form the preflight's collector
compares with. UTC is when the metadata was read: the time of the --fetch, or of the GET that read DIR's files.
--add SECTION=NAME (SECTION system_packages, the builder's, image_packages, or policy_builder_packages, the SELinux
policy package builder's transaction on the pinned almalinux:10 image: every package dnf installs or upgrades there for
the policy builds of system_packages, rpm-build, make and bzip2, which scripts/build-selinux-package.sh and
appliance/selinux/build-rpm.sh install from their files alone) pins a new root from the same metadata, its newest
candidate, like every other entry; a name no tree serves is refused, and a name that section pins already or an unknown
section is a usage error. A name another section pins (lsof and rsync are the builder's roots and the image's) is added.
exit 0 written; exit 1 refused (checksums, a loosened pin); exit 2 usage, an existing NEW, or unreadable inputs."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PINS = ROOT / "appliance/images/kiwi/almalinux-repositories.json"
BUILDER_LOCK = ROOT / "appliance/images/anaconda/builder-lock.json"
# The pin groups of almalinux-repositories.json, each alias with the directory of its metadata under --metadata. These trees
# are pinned by the sha256 of their repomd.xml.
TREES = {"almalinux-baseos": "baseos", "almalinux-appstream": "appstream", "almalinux-crb": "crb"}
# EPEL republishes its repomd.xml almost daily, so no pin names it: what decides the builder's EPEL packages is each one's
# NEVRA and sha256 in the lock, which bootstrap.sh checks. The relock still reads the tree, to find the newest build of a
# locked package, and records its base URL alone.
PACKAGE_TREES = {"epel-10": "epel"}
IMAGE_TREES = ("almalinux-baseos", "almalinux-appstream")
SOURCE_TREES = {"almalinux-baseos-source": "baseos-source", "almalinux-appstream-source": "appstream-source",
                "almalinux-crb-source": "crb-source"}
PACKAGE_SOURCE_TREES = {"epel-10-source": "epel-source"}
# AlmaLinux files a source RPM in either of its two source trees, whichever tree holds the binary (python-pip's binary is in
# AppStream and its source RPM in BaseOS); CRB's binaries have their source RPMs in CRB's source tree; EPEL's source tree
# serves EPEL alone.
SOURCE_OF = {"almalinux-baseos": ("almalinux-baseos-source", "almalinux-appstream-source"),
             "almalinux-appstream": ("almalinux-baseos-source", "almalinux-appstream-source"),
             "almalinux-crb": ("almalinux-crb-source",),
             "epel-10": ("epel-10-source",)}
REPO = "{http://linux.duke.edu/metadata/repo}"
COMMON = "{http://linux.duke.edu/metadata/common}"
RPM = "{http://linux.duke.edu/metadata/rpm}"


class Refused(Exception):
    pass


class Unable(Exception):
    pass


def substituted(pattern, replacement, text):
    """re.sub that must change exactly one place: a bootstrap.sh whose pin line was reworded is refused, not left stale."""
    text, count = re.subn(pattern, replacement, text)
    if count != 1:
        raise Refused("bootstrap.sh: %r matched %d times, not once" % (pattern, count))
    return text


def vercmp(a, b):
    """rpm's rpmvercmp: segments of digits or letters, digits newer than letters, ~ sorts first, ^ after the end."""
    if a == b:
        return 0
    while a or b:
        a, b = re.sub(r"^[^A-Za-z0-9~^]+", "", a), re.sub(r"^[^A-Za-z0-9~^]+", "", b)
        if a.startswith("~") or b.startswith("~"):
            if not a.startswith("~"):
                return 1
            if not b.startswith("~"):
                return -1
            a, b = a[1:], b[1:]
            continue
        if a.startswith("^") or b.startswith("^"):
            if not a:
                return -1
            if not b:
                return 1
            if not a.startswith("^"):
                return 1
            if not b.startswith("^"):
                return -1
            a, b = a[1:], b[1:]
            continue
        if not a or not b:
            break
        digit = a[0].isdigit()
        pattern = r"^\d+" if digit else r"^[A-Za-z]+"
        sa, sb = re.match(pattern, a), re.match(pattern, b)
        if not sb:
            return 1 if digit else -1
        sa, sb = sa.group(0), sb.group(0)
        a, b = a[len(sa):], b[len(sb):]
        if digit:
            sa, sb = sa.lstrip("0"), sb.lstrip("0")
            if len(sa) != len(sb):
                return 1 if len(sa) > len(sb) else -1
        if sa != sb:
            return 1 if sa > sb else -1
    if not a and not b:
        return 0
    return 1 if a else -1


def evr_cmp(x, y):
    for key in ("epoch", "version", "release"):
        c = vercmp(str(x[key] or "0"), str(y[key] or "0"))
        if c:
            return c
    return 0


def decompress(name, data):
    if name.endswith(".gz"):
        return gzip.decompress(data)
    if name.endswith(".zst"):
        try:
            from compression import zstd  # Python 3.14
            return zstd.decompress(data)
        except ImportError:
            return zstd_ctypes(name, data)
    raise Unable("%s: unknown compression" % name)


def zstd_ctypes(name, data):
    """zstd frames through the host's libzstd.so.1 (the streaming API of zstd.h), where Python has no zstd module."""
    import ctypes

    class Buffer(ctypes.Structure):
        _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]
    try:
        lib = ctypes.CDLL("libzstd.so.1")
    except OSError:
        raise Unable("%s is zstd, and neither a zstd module nor libzstd.so.1 is here" % name)
    lib.ZSTD_createDStream.restype = ctypes.c_void_p
    lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(Buffer), ctypes.POINTER(Buffer)]
    lib.ZSTD_decompressStream.restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    lib.ZSTD_DStreamOutSize.restype = ctypes.c_size_t
    stream = lib.ZSTD_createDStream()
    try:
        lib.ZSTD_initDStream(stream)
        source = ctypes.create_string_buffer(data, len(data))
        in_buf = Buffer(ctypes.cast(source, ctypes.c_void_p), len(data), 0)
        chunk = lib.ZSTD_DStreamOutSize()
        target = ctypes.create_string_buffer(chunk)
        out, last = [], 0
        while True:
            out_buf = Buffer(ctypes.cast(target, ctypes.c_void_p), chunk, 0)
            last = lib.ZSTD_decompressStream(stream, ctypes.byref(out_buf), ctypes.byref(in_buf))
            if lib.ZSTD_isError(last):
                raise Refused("%s does not decompress as zstd" % name)
            out.append(target.raw[:out_buf.pos])
            if in_buf.pos == in_buf.size and out_buf.pos < chunk:
                break
        if last != 0:
            raise Refused("%s is truncated" % name)
        return b"".join(out)
    finally:
        lib.ZSTD_freeDStream(stream)


def snapshot_kinds():
    """The kinds of metadata anaconda/snapshot.py makes a repository of, stated there alone."""
    spec = importlib.util.spec_from_file_location("snapshot", HERE.parents[1] / "anaconda/snapshot.py")
    snapshot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(snapshot)
    return snapshot.KINDS


def fetch(pins, directory, trees=dict(TREES, **PACKAGE_TREES), complete=IMAGE_TREES):
    """Each tree's repomd.xml and primary, in DIRECTORY/<short>. Of the trees the images install from (COMPLETE), also the
    other XML files a package manager reads, in DIRECTORY/complete/<short>: with them the image builds resolve from this one
    read (anaconda/snapshot.py), and no later step reads a tree that AlmaLinux updates in place. Each of those files is
    refused here, at the read, when it is not the one the repomd.xml names."""
    kinds = [kind for kind in snapshot_kinds() if kind != "primary"] if complete else []
    for alias, short in trees.items():
        base = pins[alias]["baseurl"].rstrip("/") + "/"
        (directory / short).mkdir(parents=True)
        with urllib.request.urlopen(base + "repodata/repomd.xml", timeout=60) as response:
            repomd = response.read()
        (directory / short / "repomd.xml").write_bytes(repomd)
        href = primary_href(repomd)
        with urllib.request.urlopen(base + href, timeout=600) as response:
            (directory / short / Path(href).name).write_bytes(response.read())
        if alias not in complete:
            continue
        (directory / "complete" / short).mkdir(parents=True)
        for data in ET.fromstring(repomd).iter(REPO + "data"):
            if data.get("type") not in kinds:
                continue
            href, checksum = data.find(REPO + "location").get("href"), data.find(REPO + "checksum")
            with urllib.request.urlopen(base + href, timeout=600) as response:
                raw = response.read()
            if checksum.get("type") != "sha256" or hashlib.sha256(raw).hexdigest() != checksum.text.strip():
                raise Refused("%s: the %s's sha256 is not the repomd.xml checksum" % (short, data.get("type")))
            (directory / "complete" / short / Path(href).name).write_bytes(raw)


def primary_href(repomd):
    data = [d for d in ET.fromstring(repomd).iter(REPO + "data") if d.get("type") == "primary"][0]
    return data.find(REPO + "location").get("href")


def read_tree(directory, short, arches=("x86_64", "noarch")):
    repomd = (directory / short / "repomd.xml").read_bytes()
    data = [d for d in ET.fromstring(repomd).iter(REPO + "data") if d.get("type") == "primary"][0]
    href = data.find(REPO + "location").get("href")
    raw = (directory / short / Path(href).name).read_bytes()
    if hashlib.sha256(raw).hexdigest() != data.find(REPO + "checksum").text.strip():
        raise Refused("%s: the primary's sha256 is not the repomd.xml checksum" % short)
    opened = decompress(href, raw)
    if hashlib.sha256(opened).hexdigest() != data.find(REPO + "open-checksum").text.strip():
        raise Refused("%s: the decompressed primary is not the repomd.xml open-checksum" % short)
    packages = {}
    for element in ET.fromstring(opened).iter(COMMON + "package"):
        version = element.find(COMMON + "version")
        arch = element.findtext(COMMON + "arch")
        if arch not in arches:
            continue
        packages.setdefault(element.findtext(COMMON + "name"), []).append({
            "name": element.findtext(COMMON + "name"),
            "epoch": version.get("epoch"), "version": version.get("ver"), "release": version.get("rel"), "arch": arch,
            "sha256": element.findtext(COMMON + "checksum"), "href": element.find(COMMON + "location").get("href"),
            "sourcerpm": element.findtext("%sformat/%ssourcerpm" % (COMMON, RPM))})
    return repomd, hashlib.sha256(raw).hexdigest(), packages


def parsed_nevra(nevra):
    """name, epoch, version, release and arch of a NEVRA as dnf prints a package: name-[epoch:]version-release.arch."""
    rest, dot, arch = nevra.rpartition(".")
    parts = rest.rsplit("-", 2)
    if not dot or len(parts) != 3 or not all(parts):
        raise Unable("%r is not a NEVRA" % nevra)
    name, version, release = parts
    epoch, _, version = version.rpartition(":")
    return {"name": name, "epoch": epoch or "0", "version": version, "release": release, "arch": arch}


def once_per_package(changes):
    """The report's lines for the locked packages, one per package: a package locked both for the builder's system and
    as an image root moves in both sections, and was named twice for one move."""
    moves = {}
    for line in changes:
        name, move = line.split(": ", 1)
        if move not in moves.setdefault(name, []):
            moves[name].append(move)
    return ["%s: %s" % (name, "; ".join(each)) for name, each in moves.items()]


def builder_successor(builder, candidates):
    """The Anaconda builder lock with each NEVRA moved to the newest build of its name and arch in the AlmaLinux image
    trees (candidates: name -> entries, each with its repo), and one report line per NEVRA that moved."""
    moved = {}

    def forward(nevra):
        old = parsed_nevra(nevra)
        found = [e for e in candidates.get(old["name"], []) if e["repo"] in IMAGE_TREES and e["arch"] == old["arch"]]
        if not found:
            raise Refused("%s is in the Anaconda builder lock and no AlmaLinux image tree serves %s.%s any more"
                          % (nevra, old["name"], old["arch"]))
        best = found[0]
        for entry in found[1:]:
            if evr_cmp(entry, best) > 0:
                best = entry
        if evr_cmp(best, old) < 0:
            raise Refused("%s: the trees' newest build is older than the Anaconda builder lock's" % nevra)
        epoch = "" if (best["epoch"] or "0") == "0" else best["epoch"] + ":"
        new = "%s-%s%s-%s.%s" % (old["name"], epoch, best["version"], best["release"], best["arch"])
        if new != nevra:
            moved[nevra] = new
        return new

    roots = [forward(nevra) for nevra in builder["roots"]]
    transaction = sorted(forward(nevra) for nevra in builder["transaction"])
    if len(set(transaction)) != len(transaction):
        raise Refused("two NEVRAs of the Anaconda builder lock moved to the same build")
    return {"roots": roots, "transaction": transaction}, ["anaconda builder: %s -> %s" % m for m in sorted(moved.items())]


def pinned_trees(pins):
    """Every binary tree of the pins file, the image's two and the builder's one, by alias."""
    return dict(pins["repositories"], **pins["builder_repositories"])


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--metadata", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--utc", required=True)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--add", action="append", default=[], metavar="SECTION=NAME")
    try:
        options = parser.parse_args(argv)
    except SystemExit:
        return 2
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", options.utc):
        print("relock-almalinux.py: --utc is a UTC time like 2026-09-28T00:00:00Z", file=sys.stderr)
        return 2
    output, metadata = Path(options.output), Path(options.metadata)
    if output.exists():
        print("relock-almalinux.py: %s exists; a relock never overwrites" % output, file=sys.stderr)
        return 2
    try:
        lock = json.loads((HERE / "input-lock.json").read_text())
        sections = {"system_packages": lock["distribution"]["system_packages"], "image_packages": lock["image_packages"],
                    "policy_builder_packages": lock["distribution"].setdefault("policy_builder_packages", {})}
        for request in options.add:
            section, _, name = request.partition("=")
            if section not in sections or not name or name in sections[section]:
                print("relock-almalinux.py: --add %s: a new name for system_packages, image_packages or "
                      "policy_builder_packages" % request,
                      file=sys.stderr)
                return 2
            sections[section][name] = None
        pins = json.loads(PINS.read_text())
        builder = json.loads(BUILDER_LOCK.read_text())
        bootstrap = (HERE / "bootstrap.sh").read_text()
        if options.fetch:
            fetch(pinned_trees(pins), metadata)
            fetch(pins["source_repositories"], metadata, dict(SOURCE_TREES, **PACKAGE_SOURCE_TREES))
        trees, candidates, changes, source_trees, sources = {}, {}, [], {}, {}
        for alias, short in dict(SOURCE_TREES, **PACKAGE_SOURCE_TREES).items():
            repomd, primary_sha256, packages = read_tree(metadata, short, ("src",))
            if alias in SOURCE_TREES:
                source_trees[alias] = {"baseurl": pins["source_repositories"][alias]["baseurl"],
                                       "repomd_sha256": hashlib.sha256(repomd).hexdigest(), "repomd_bytes": len(repomd),
                                       "primary_sha256": primary_sha256, "recorded_at": options.utc}
            for entries in packages.values():
                for entry in entries:
                    sources[(alias, Path(entry["href"]).name)] = dict(entry, repo=alias)
        for alias, short in dict(TREES, **PACKAGE_TREES).items():
            repomd, primary_sha256, packages = read_tree(metadata, short)
            if alias in TREES:
                trees[alias] = {"repomd_sha256": hashlib.sha256(repomd).hexdigest(), "repomd_bytes": len(repomd),
                                "primary_sha256": primary_sha256, "recorded_at": options.utc}
            for name, entries in packages.items():
                candidates.setdefault(name, []).extend(dict(e, repo=alias) for e in entries)
        for section_name, section in sections.items():
            for name, old in sorted(section.items()):
                found = candidates.get(name)
                if not found:
                    raise Refused("%s is %s and no longer in the metadata" % (name, "locked" if old else "to be added"))
                # EPEL never shadows a package AlmaLinux serves, and serves no image root at all.
                alma = [e for e in found if e["repo"] in IMAGE_TREES]
                if section_name == "image_packages" and not alma:
                    raise Refused("%s is an image root and only the builder's tree serves it" % name)
                found = alma or found
                best = found[0]
                for entry in found[1:]:
                    if evr_cmp(entry, best) > 0:
                        best = entry
                added = old is None
                old = old or {"nevra": "(added)"}
                order = 1 if added else evr_cmp(best, old)
                if order < 0:
                    raise Refused("%s: the metadata's newest is older than the locked %s" % (name, old["nevra"]))
                if order == 0 and best["sha256"] != old["sha256"]:
                    raise Refused("%s: the same NEVRA %s with other bytes" % (name, old["nevra"]))
                epoch = "" if (best["epoch"] or "0") == "0" else best["epoch"] + ":"
                base = pinned_trees(pins)[best["repo"]]["baseurl"].rstrip("/") + "/"
                entry = {"nevra": "%s-%s%s-%s.%s" % (name, epoch, best["version"], best["release"], best["arch"]),
                         "epoch": best["epoch"], "version": best["version"], "release": best["release"],
                         "arch": best["arch"], "sha256": best["sha256"], "href": best["href"], "repo": best["repo"],
                         "sourcerpm": best["sourcerpm"], "url": base + best["href"]}
                found_sources = [sources[(tree, best["sourcerpm"])] for tree in SOURCE_OF[best["repo"]]
                                 if (tree, best["sourcerpm"]) in sources]
                if not found_sources or len({s["sha256"] for s in found_sources}) != 1:
                    raise Refused("%s: its source RPM %s is in %d of %s, with %d different sha256"
                                  % (name, best["sourcerpm"], len(found_sources), ", ".join(SOURCE_OF[best["repo"]]),
                                     len({s["sha256"] for s in found_sources})))
                source_rpm = found_sources[0]
                source_epoch = "" if (source_rpm["epoch"] or "0") == "0" else source_rpm["epoch"] + ":"
                entry["srpm"] = {"nevra": "%s-%s%s-%s.src" % (source_rpm["name"], source_epoch, source_rpm["version"],
                                                               source_rpm["release"]),
                                 "sha256": source_rpm["sha256"], "href": source_rpm["href"], "repo": source_rpm["repo"],
                                 "url": pins["source_repositories"][source_rpm["repo"]]["baseurl"].rstrip("/") + "/"
                                 + source_rpm["href"]}
                pinned = old.get("srpm") or {}
                if pinned.get("nevra") == entry["srpm"]["nevra"] and pinned.get("sha256") != entry["srpm"]["sha256"]:
                    raise Refused("%s: the same source RPM %s with other bytes" % (name, best["sourcerpm"]))
                if entry["nevra"] != old["nevra"]:
                    changes.append("%s: %s -> %s" % (name, old["nevra"], entry["nevra"]))
                section[name] = entry
        builder, builder_changes = builder_successor(builder, candidates)
    except Refused as issue:
        print("relock-almalinux.py: refused: %s" % issue, file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, IndexError, AttributeError, Unable) as issue:
        print("relock-almalinux.py: cannot relock: %s" % issue, file=sys.stderr)
        return 2
    for alias, tree in trees.items():
        lock["distribution"]["repositories"][alias].update(tree)
        group = "repositories" if alias in IMAGE_TREES else "builder_repositories"
        pins[group][alias].update(tree)
    for alias in PACKAGE_TREES:
        lock["distribution"]["repositories"].pop(alias, None)
        pins["builder_repositories"][alias] = {"baseurl": pins["builder_repositories"][alias]["baseurl"]}
    lock["distribution"]["source_repositories"] = json.loads(json.dumps(source_trees))
    pins["source_repositories"] = dict(source_trees, **{alias: {"baseurl": pins["source_repositories"][alias]["baseurl"]}
                                                       for alias in PACKAGE_SOURCE_TREES})
    lock["recorded_at"] = options.utc
    text = json.dumps(lock, indent=2, sort_keys=True) + "\n"
    digest = hashlib.sha256(text.encode()).hexdigest()
    bootstrap = substituted(r"(printf '%s  %s\\n' ')[0-9a-f]{64}(' input-lock\.json)", r"\g<1>%s\g<2>" % digest, bootstrap)
    for alias, tree in trees.items():
        bootstrap = substituted(r"(?m)^%s [0-9a-f]{64}$" % re.escape(alias), "%s %s" % (alias, tree["repomd_sha256"]),
                                bootstrap)
    marker = "install --setopt=install_weak_deps=False \\\n"
    start = bootstrap.index(marker) + len(marker)
    end = bootstrap.index("\n# Retain only the installed inventory")
    system = lock["distribution"]["system_packages"]
    bootstrap = bootstrap[:start] + " \\\n".join("    " + system[n]["nevra"] for n in sorted(system)) + bootstrap[end:]
    pins_text = json.dumps(pins, indent=2) + "\n"
    builder = {"repositories_sha256": hashlib.sha256(pins_text.encode()).hexdigest(), **builder}
    output.mkdir(parents=True)
    (output / "input-lock.json").write_text(text)
    (output / "bootstrap.sh").write_text(bootstrap)
    (output / "almalinux-repositories.json").write_text(pins_text)
    (output / "builder-lock.json").write_text(json.dumps(builder, indent=2) + "\n")
    report = ["relocked at %s from %s" % (options.utc, metadata)]
    report += ["%s: repomd %s" % (alias, tree["repomd_sha256"]) for alias, tree in dict(trees, **source_trees).items()]
    report += (once_per_package(changes) + builder_changes) or ["no locked NEVRA changed"]
    report.append("input-lock.json sha256 %s" % digest)
    (output / "RELOCK.txt").write_text("\n".join(report) + "\n")
    print("\n".join(report))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
