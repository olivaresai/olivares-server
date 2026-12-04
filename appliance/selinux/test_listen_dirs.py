# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""PID 1 binds every Unix socket the appliance's socket units listen on. When the folder that holds the socket carries
one of the module's own labels, init_t must be allowed to add the socket's name to it, and to remove the name when the
unit sets RemoveOnStop=yes; otherwise the socket fails to listen with one AVC denial for pid 1 at boot. The booted
proof is the NoCloud phase's pid1_was_denied_nothing_during_first_boot; this is the same rule, read from the tree.

Run: python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
"""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import generate  # noqa: E402


def socket_units():
    """(unit file, line number of ListenStream, socket path, RemoveOnStop) for every .socket unit of the appliance's
    layers that listens on an absolute path."""
    found = []
    for root, dirs, files in os.walk(os.path.join(TREE, "appliance")):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        if os.path.basename(root) != "units":
            continue
        for name in sorted(files):
            if not name.endswith(".socket"):
                continue
            path = os.path.join(root, name)
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            remove = any(re.fullmatch(r"\s*RemoveOnStop\s*=\s*(yes|true|1|on)\s*", l) for l in lines)
            for number, line in enumerate(lines, 1):
                m = re.fullmatch(r"\s*ListenStream\s*=\s*(/\S+)\s*", line)
                if m:
                    found.append((os.path.relpath(path, TREE), number, m.group(1), remove))
    return found


class ListenDirs(unittest.TestCase):
    def test_pid1_may_add_and_remove_its_sockets_in_own_labelled_folders(self):
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
        units = socket_units()
        self.assertTrue(units, "the walk found no socket unit; the test would pass on an empty tree")
        folders = {r["path"]: r["type"] for r in contexts if r["file_type"] == "-d"}
        held = {}
        for r in access:
            if r["kind"] == "allow" and r["source"] == "init_t" and r["class"] == "dir" and not r["condition"]:
                held.setdefault(r["target"], set()).update(r["perms"].split())
        missing = []
        for unit, number, sock, remove in units:
            label = folders.get(os.path.dirname(sock))
            if label is None:
                continue
            need = {"add_name"} | ({"remove_name"} if remove else set())
            lacking = need - held.get(label, set())
            if lacking:
                missing.append(f"{unit}:{number} {sock}: init_t {label}:dir lacks {' '.join(sorted(lacking))}")
        self.assertEqual(missing, [], "socket units PID 1 cannot bind in their own labelled folder")

    def test_the_helper_sockets_are_among_those_checked(self):
        socks = {sock for _, _, sock, _ in socket_units()}
        for sock in ("/run/olivares-helpers/cockpit-sessions.sock", "/run/olivares-helpers/pam.sock"):
            self.assertIn(sock, socks)


if __name__ == "__main__":
    unittest.main()
