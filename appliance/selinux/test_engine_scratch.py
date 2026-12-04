# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
"""The console restore verifies a bundle in a scratch SQLite store under /tmp/dr-restore-* (core/api/dr_handler.go,
core/api/dr_verify.go), which C91 labels olivares_engine_tmp_t. sqlstore opens that store as it opens every SQLite
file: it narrows the file to 0600 (a chmod: setattr) and switches the store to WAL, whose index (-shm) SQLite maps
(map). Without them, every console restore on an enforcing Server fails at verifying_bundle. The booted proof is the
lab walk of the console restore; this is the same need, read from the tree.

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

ENGINE = "olivares_t"
SCRATCH_STORE = "/tmp/dr-restore-1/scratch-verify.db"


def source(rel):
    with open(os.path.join(TREE, rel), encoding="utf-8") as f:
        return f.read()


class EngineScratchStore(unittest.TestCase):
    def test_the_engine_may_open_its_restore_scratch_store_as_sqlstore_opens_it(self):
        # What the tree does: the scratch folder, the store in it, and how sqlstore opens a SQLite file.
        self.assertIn('os.MkdirTemp("", "dr-restore-*")', source("core/api/dr_handler.go"))
        self.assertIn('"scratch-verify.db"', source("core/api/dr_verify.go"))
        store = source("core/internal/store/sqlstore/store.go")
        for fact in ("sqliteFilePerm = 0o600", "os.Chmod(p, sqliteFilePerm)", '"journal_mode(WAL)"'):
            self.assertIn(fact, store, "sqlstore changed how it opens a SQLite file; revisit what its scratch store needs")

        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        labels = sorted({r["type"] for r in contexts
                         if r["file_type"] in ("all", "--") and re.fullmatch(r["path"], SCRATCH_STORE)})
        self.assertEqual(labels, ["olivares_engine_tmp_t"], "the restore's scratch store is labelled by C91 alone")

        access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
        held = set()
        for r in access:
            if (r["kind"] == "allow" and r["source"] == ENGINE and r["target"] == labels[0] and r["class"] == "file"
                    and not r["condition"]):
                held.update(r["perms"].split())
        # SQLite creates, opens, reads, writes and locks the store and its -wal and -shm; the folder goes with the
        # restore (unlink); sqlstore narrows each file to 0600 (setattr); WAL maps the -shm index (map).
        need = {"create", "getattr", "lock", "open", "read", "unlink", "write", "setattr", "map"}
        self.assertFalse(need - held, "%s lacks %s on its restore scratch store (%s file): every console restore fails "
                         "at verifying_bundle" % (ENGINE, sorted(need - held), labels[0]))


if __name__ == "__main__":
    unittest.main()
