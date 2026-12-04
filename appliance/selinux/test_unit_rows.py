# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""A contexts.tsv row that labels the appliance's own systemd units must name a unit the tree still carries. When a
layer is removed, its unit rows go with it; a row left behind labels a file no package installs.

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

UNIT_DIR = "/usr/lib/systemd/system/"
UNIT_SUFFIXES = (".service", ".socket", ".timer", ".path", ".target", ".mount")
# The first group of alternatives in a row's path: (a|b|c).
ALTERNATIVES = re.compile(r"\(([^()]*\|[^()]*)\)")


def carried_units():
    """The paths under /usr/lib/systemd/system the tree's units would take: every file with a unit suffix in a
    directory named units (appliance layers) or systemd (packaging), with its drop-in directory kept."""
    found = set()
    for top in (os.path.join(TREE, "appliance"), os.path.join(TREE, "packaging")):
        for root, dirs, files in os.walk(top):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
            base = os.path.basename(root)
            parent = os.path.basename(os.path.dirname(root))
            for name in files:
                if base in ("units", "systemd") and name.endswith(UNIT_SUFFIXES):
                    found.add(UNIT_DIR + name)
                elif parent in ("units", "systemd") and base.endswith(".d"):
                    found.add(UNIT_DIR + base + "/" + name)
    return sorted(found)


class UnitRows(unittest.TestCase):
    def test_every_own_unit_row_names_a_unit_the_tree_carries(self):
        rows = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        units = carried_units()
        self.assertTrue(units, "the walk found no unit file; the test would pass on an empty tree")
        orphans = []
        for r in rows:
            if not r["path"].startswith(UNIT_DIR + "olivares-"):
                continue
            pattern = re.compile(r["path"])
            if not any(pattern.fullmatch(u) for u in units):
                orphans.append(f'{r["id"]} {r["path"]}')
        self.assertEqual(orphans, [], "context rows that label units no layer ships")

    def test_every_alternative_of_a_unit_row_names_a_unit_the_tree_carries(self):
        # A row such as olivares-(a|b)\..* passes the test above while one alternative is left over from a removed
        # layer; each alternative must match a unit on its own.
        rows = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        units = carried_units()
        orphans = []
        for r in rows:
            if not r["path"].startswith(UNIT_DIR + "olivares-"):
                continue
            group = ALTERNATIVES.search(r["path"])
            if not group:
                continue
            for alternative in group.group(1).split("|"):
                pattern = re.compile(r["path"][:group.start()] + "(?:" + alternative + ")" + r["path"][group.end():])
                if not any(pattern.fullmatch(u) for u in units):
                    orphans.append(f'{r["id"]} {alternative}')
        self.assertEqual(orphans, [], "unit-row alternatives that match no unit the tree carries")


if __name__ == "__main__":
    unittest.main()
