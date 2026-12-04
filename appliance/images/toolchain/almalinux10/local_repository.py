#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""local_repository.py ALIAS PINNED_SHA256 LOCK SOURCE OUT: the dnf repository of one pinned AlmaLinux tree, made from
the metadata the image job read once (SOURCE: the tree's repomd.xml and the primary it names), never from a second read.
AlmaLinux updates its trees in place behind a CDN, so a second GET can return another repomd.xml minutes later.
The repomd.xml must be the pin and the primary the one it names (sha256 and open-checksum, as
relock-almalinux.py checks them); OUT then holds that primary with each package located at the lock's base URL
(xml:base), and a repomd.xml naming it alone. dnf fetches each package from there and checks it against the primary's
sha256 and the repository key."""
import gzip
import hashlib
import json
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

REPO = "{http://linux.duke.edu/metadata/repo}"
LOCATION = b'<location href="'
REPOMD = """<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo">
  <revision>%(revision)s</revision>
  <data type="primary">
    <checksum type="sha256">%(sha256)s</checksum>
    <open-checksum type="sha256">%(sha256)s</open-checksum>
    <location href="repodata/primary.xml"/>
    <size>%(size)d</size>
    <open-size>%(size)d</open-size>
  </data>
</repomd>
"""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def local_repository(alias, pinned, lock, source, out):
    repomd = (source / "repomd.xml").read_bytes()
    if sha256(repomd) != pinned:
        raise SystemExit("%s: repomd.xml sha256 %s is not the pinned %s" % (alias, sha256(repomd), pinned))
    data = [d for d in ET.fromstring(repomd).iter(REPO + "data") if d.get("type") == "primary"][0]
    href = data.find(REPO + "location").get("href")
    raw = (source / Path(href).name).read_bytes()
    if sha256(raw) != data.find(REPO + "checksum").text.strip():
        raise SystemExit("%s: the primary's sha256 is not the repomd.xml checksum" % alias)
    opened = gzip.decompress(raw)
    if sha256(opened) != data.find(REPO + "open-checksum").text.strip():
        raise SystemExit("%s: the decompressed primary is not the repomd.xml open-checksum" % alias)
    base = lock["distribution"]["repositories"][alias]["baseurl"]
    if not re.fullmatch(r"https://[A-Za-z0-9./_-]+/", base):
        raise SystemExit("%s: the lock's base URL is not a plain https URL: %r" % (alias, base))
    packages = int(re.search(rb'<metadata [^>]*packages="(\d+)"', opened[:4096])[1])
    primary = opened.replace(LOCATION, b'<location xml:base="' + base.encode() + b'" href="')
    if primary.count(b'<location xml:base="') != packages or opened.count(b"<location ") != packages:
        raise SystemExit("%s: the primary does not locate its %d packages by a plain href" % (alias, packages))
    (out / "repodata").mkdir(parents=True)
    (out / "repodata/primary.xml").write_bytes(primary)
    (out / "repodata/repomd.xml").write_text(REPOMD % {"revision": pinned, "sha256": sha256(primary), "size": len(primary)})


if __name__ == "__main__":
    alias, pinned, lock, source, out = sys.argv[1:]
    local_repository(alias, pinned, json.loads(Path(lock).read_text()), Path(source), Path(out))
