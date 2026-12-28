#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""snapshot.py PINS OUT [METADATA]: retain the committed AlmaLinux metadata once, including comps, for installer
resolution. The image build makes its own repositories with retain() too (kiwi/almalinux-repo-pinned.sh).

METADATA is the copy the job read once (relock-almalinux.py's --metadata layout). AlmaLinux updates its trees in place,
so a second read can return another repomd.xml minutes later. Without METADATA each tree is read here, once. Either way
every file is checked against the committed pins: a kept copy is trusted no more than the network is.

DNF reads only these local metadata files. RPM locations retain the locked upstream
base URL; DNF checks their checksums against the retained primary and their signatures.
"""
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import urllib.request
import xml.etree.ElementTree as ET

REPO = "{http://linux.duke.edu/metadata/repo}"
COMMON = "{http://linux.duke.edu/metadata/common}"
RPM = "http://linux.duke.edu/metadata/rpm"
ET.register_namespace("rpm", RPM)
# The metadata of a tree that DNF reads here. SQLite copies would bypass the relocated primary: only XML is needed.
# relock-almalinux.py keeps these kinds of the trees the images install from.
KINDS = ("primary", "filelists", "other", "group", "group_gz")


def serialize(root, namespace):
    # libdnf rejects a root written as ns0:repomd, so the root namespace stays the default one.
    ET.register_namespace("", namespace)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as response:
        return response.read()


def kept(metadata, alias):
    """The read of retain() that takes a tree's files from METADATA: its repomd.xml and primary in <short>, the others in
    complete/<short>. A file that is not there is an error, never a reason to ask the network."""
    short = alias.removeprefix("almalinux-")

    def read(url):
        name = PurePosixPath(url).name
        for folder in (metadata / short, metadata / "complete" / short):
            if (folder / name).is_file():
                return (folder / name).read_bytes()
        raise FileNotFoundError(f"{alias}: {name} is not in the metadata the job kept ({metadata})")
    return read


def checked(data, digest, label):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"{label}: SHA256 differs from the committed snapshot")
    return data


def retain(pin, out, read=fetch):
    base = pin["baseurl"].rstrip("/") + "/"
    raw = checked(read(base + "repodata/repomd.xml"), pin["repomd_sha256"], base)
    root = ET.fromstring(raw)
    primary = False
    for entry in list(root.findall(REPO + "data")):
        kind = entry.get("type")
        if kind not in KINDS:
            root.remove(entry)
            continue
        location = entry.find(REPO + "location")
        href = location.get("href")
        path = PurePosixPath(href)
        if path.is_absolute() or ".." in path.parts or not href.startswith("repodata/"):
            raise ValueError("unsafe metadata location")
        checksum = entry.find(REPO + "checksum")
        if checksum.get("type") != "sha256":
            raise ValueError("metadata requires SHA256")
        data = checked(read(base + href), checksum.text, href)
        if kind == "primary":
            checked(data, pin["primary_sha256"], href)
            primary = True
            opened = gzip.decompress(data)
            check = entry.find(REPO + "open-checksum")
            if check is None or check.get("type") != "sha256":
                raise ValueError("primary requires an open SHA256")
            checked(opened, check.text, href)
            packages = ET.fromstring(opened)
            for package in packages.findall(COMMON + "package"):
                package.find(COMMON + "location").set("{http://www.w3.org/XML/1998/namespace}base", base)
            opened = serialize(packages, COMMON[1:-1])
            data = gzip.compress(opened, mtime=0)
            check.text = hashlib.sha256(opened).hexdigest()
            entry.find(REPO + "open-size").text = str(len(opened))
            checksum.text = hashlib.sha256(data).hexdigest()
            entry.find(REPO + "size").text = str(len(data))
        target = out / href
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if not primary:
        raise ValueError("snapshot has no primary metadata")
    (out / "repodata/repomd.xml").write_bytes(serialize(root, REPO[1:-1]))


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit("usage: snapshot.py PINS OUT [METADATA]")
    pins_file, destination = map(Path, sys.argv[1:3])
    metadata = Path(sys.argv[3]) if len(sys.argv) == 4 else None
    pins = json.loads(pins_file.read_text())
    checked(Path(pins["key"]["path"]).read_bytes(), pins["key"]["sha256"], "AlmaLinux key")
    destination.mkdir()
    for alias, pin in pins["repositories"].items():
        target = destination / alias
        retain(pin, target, kept(metadata, alias) if metadata else fetch)
        (destination / (alias + ".repo")).write_text(
            f"[{alias}]\nname={alias}\nbaseurl={target.as_uri()}\n"
            f"gpgcheck=1\ngpgkey=file://{pins['key']['path']}\n")


if __name__ == "__main__":
    main()
