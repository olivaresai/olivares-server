#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""read_trees.py DIR: a build's one read of the pinned AlmaLinux trees, for a job that builds from the committed pins and
runs no relock. DIR, a new directory, then holds the metadata of the trees the builder, the image and the installers take
(relock-almalinux.py's --metadata layout); the job names it in APPLIANCE_TREE_METADATA. AlmaLinux updates its trees in place
behind a CDN, so a second read can return another repomd.xml minutes later. Each step checks what it takes from DIR against
the pins, and refuses a tree that moved since they were committed."""
import importlib.util
import json
from pathlib import Path
import sys


def main(argv):
    if len(argv) != 1:
        raise SystemExit("usage: read_trees.py DIR (a new directory)")
    spec = importlib.util.spec_from_file_location("appliance_relock", Path(__file__).resolve().parent / "relock-almalinux.py")
    relock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relock)
    pins, out = json.loads(relock.PINS.read_text()), Path(argv[0])
    out.mkdir()
    try:
        relock.fetch(relock.pinned_trees(pins), out, relock.TREES)
        relock.fetch(pins["source_repositories"], out, relock.SOURCE_TREES)
    except relock.Refused as issue:
        raise SystemExit("read_trees.py: refused: %s" % issue)


if __name__ == "__main__":
    main(sys.argv[1:])
