#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""context.py OUT: the build context of the AlmaLinux 10 builder, a copy of this directory with repodata/<alias>/ holding
each pinned tree's repomd.xml and primary as the job read them once. AlmaLinux updates its trees in place behind a CDN, so
a second read can return another repomd.xml minutes later: the copy is the relock's retained one,
APPLIANCE_TREE_METADATA (relock-almalinux.py's --metadata layout), or, when the job has none, one fetch here. bootstrap.sh
checks it against the pins (local_repository.py) and reads no repomd.xml itself. Every docker build of this Containerfile
builds from this context."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent


def build_context(out, metadata=None):
    spec = importlib.util.spec_from_file_location("appliance_relock", HERE / "relock-almalinux.py")
    relock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relock)
    out = Path(out)
    shutil.copytree(HERE, out, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    metadata = metadata or os.environ.get("APPLIANCE_TREE_METADATA")
    if not metadata:
        metadata = out.with_name(out.name + "-metadata")
        relock.fetch(relock.pinned_trees(json.loads(relock.PINS.read_text())), metadata, relock.TREES, complete=())
    for alias, short in relock.TREES.items():
        shutil.copytree(Path(metadata) / short, out / "repodata" / alias)
    # copytree keeps each source's mode, and a composed tree may be read-only: the context is this job's own to remove
    # (qualification-delivery.sh removes its private directory; a hosted job could not).
    for path in [out, *out.rglob("*")]:
        if not path.is_symlink():
            path.chmod(path.stat().st_mode | 0o200)
    return out


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: context.py OUT (a new directory)")
    build_context(sys.argv[1])
