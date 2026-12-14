# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Policy inputs a removed layer leaves behind: a polkit rules row for a file no package ships, and a file type the
module declares that no access row reaches. When a layer goes, its rows and types go with it.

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

POLKIT_DIR = "/usr/share/polkit-1/rules.d/"
FILE_DECLARATIONS = ("files_type", "files_config_file", "files_security_file")


def carried_names(suffix):
    """The base names of the files under appliance/ and packaging/ that end in suffix."""
    found = set()
    for top in (os.path.join(TREE, "appliance"), os.path.join(TREE, "packaging")):
        for root, dirs, files in os.walk(top):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
            found.update(name for name in files if name.endswith(suffix))
    return found


class OrphanInputs(unittest.TestCase):
    def setUp(self):
        self.contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)

    def test_every_polkit_rules_row_names_a_file_the_tree_carries(self):
        names = carried_names(".rules")
        orphans = []
        for r in self.contexts:
            if not r["path"].replace("\\.", ".").startswith(POLKIT_DIR):
                continue
            base = re.compile(r["path"].rsplit("/", 1)[1])
            if not any(base.fullmatch(n) for n in names):
                orphans.append(f'{r["id"]} {r["path"]}')
        self.assertEqual(orphans, [], "polkit rules rows that label a file no package ships")

    def test_every_declared_file_type_is_reached_by_an_access_row(self):
        # A file type no domain reaches labels a file for nobody. A row may say so on purpose: its used_by starts with
        # "none" (C06, the initrd's binary, runs before the policy loads).
        reached = set()
        for name in ("access.tsv", "interface-rules.tsv"):
            with open(os.path.join(HERE, name), encoding="utf-8") as f:
                for line in f:
                    if not line.startswith("#"):
                        reached.update(re.findall(r"\b\w+_t\b", line))
        orphans = []
        for r in self.contexts:
            if r["entry"] not in ("module", "runtime") or r["declare"] not in FILE_DECLARATIONS or r["used_by"].startswith("none"):
                continue
            if r["type"] not in reached:
                orphans.append(f'{r["id"]} {r["type"]}')
        self.assertEqual(orphans, [], "file types the module declares that no access row reaches")


if __name__ == "__main__":
    unittest.main()
