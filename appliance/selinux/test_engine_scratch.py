# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
"""The console restore unpacks a bundle and verifies it in a scratch SQLite store in a working folder
olivares-dr-restore-* (core/api/dr_handler.go, core/api/dr_scratch.go, core/api/dr_verify.go). The folder is made in the
backup directory, /var/lib/olivares/backups (C139) or the backup disk (C106), both olivares_backups_t, never in /tmp,
which is memory on many hosts; when the engine's service sets TMPDIR it is made there, and in /tmp the engine's type
transition (TOOL-13) makes it olivares_engine_tmp_t. C91 still names /tmp/dr-restore-*, the folder of an engine before
1.0.4.
sqlstore opens the store as it opens every SQLite file: it narrows the file to 0600 (a chmod: setattr) and switches the
store to WAL, whose index (-shm) SQLite maps (map). The restore's child, olivares_dr_t, reads the sealed member of the
accounts tree the engine extracted there through descriptor 3. Without these, every console restore on an enforcing
Server fails part way. The booted proof is the lab walk of the console restore; this is the same need, read from the
tree.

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
CHILD = "olivares_dr_t"
# Where the working folder is: the default backup directory, the backup disk, and /tmp when TMPDIR names it. The store has
# a folder of its own in it (openScratchSnapshot).
PLACES = {
    "/var/lib/olivares/backups/olivares-dr-restore-1/open-1/olivares.db": "olivares_backups_t",
    "/mnt/olivares-backups/0d5c2e1a-7b7e-4c1e-9f61-2a4f3b9d8e10/olivares-dr-restore-1/open-1/olivares.db":
        "olivares_backups_t",
    "/tmp/olivares-dr-restore-1/open-1/olivares.db": "olivares_engine_tmp_t",
    "/tmp/dr-restore-1/open-1/olivares.db": "olivares_engine_tmp_t",
}


def source(rel):
    with open(os.path.join(TREE, rel), encoding="utf-8") as f:
        return f.read()


def label_of(contexts, path):
    """The type the file contexts give path: of the rows whose expression matches it, the one with the longest
    literal stem, as matchpathcon picks the most specific."""
    best, stem = None, -1
    for r in contexts:
        if r["file_type"] in ("all", "--") and re.fullmatch(r["path"], path):
            n = len(re.split(r"[\\(\[.*?+]", r["path"], maxsplit=1)[0])
            if n > stem:
                best, stem = r["type"], n
    return best


def made_by_engine(access, path):
    """The type of a file in a folder the engine makes in /tmp: its type transition there (TOOL-13), which wins over
    the file contexts when the folder is created."""
    if not path.startswith("/tmp/"):
        return None
    for r in access:
        if r["kind"] == "type_transition" and r["source"] == ENGINE and r["target"] == "tmp_t" and r["class"] == "dir":
            return r["perms"]
    return None


def held(access, domain, target):
    perms = set()
    for r in access:
        if r["kind"] == "allow" and r["source"] == domain and r["target"] == target and r["class"] == "file" \
                and not r["condition"]:
            perms.update(r["perms"].split())
    return perms


class EngineScratchStore(unittest.TestCase):
    def test_the_engine_may_open_its_restore_scratch_store_as_sqlstore_opens_it(self):
        # What the tree does: the working folder in the backup directory (or TMPDIR), the store in it, and how
        # sqlstore opens a SQLite file.
        self.assertIn("dr.MakeEngineScratch(drRestoreScratchPrefix, need, scratchDir)", source("core/api/dr_handler.go"))
        self.assertRegex(source("core/api/dr_scratch.go"), r'drRestoreScratchPrefix\s+= "olivares-dr-restore-"')
        self.assertIn('place, env := backupDir, os.Getenv("TMPDIR")', source("core/dr/scratch.go"))
        verify = source("core/api/dr_verify.go")
        for fact in ('os.MkdirTemp(dir, "open-")', 'filepath.Join(own, "olivares.db")'):
            self.assertIn(fact, verify, "the restore opens its scratch store elsewhere; revisit PLACES")
        store = source("core/internal/store/sqlstore/store.go")
        for fact in ("sqliteFilePerm = 0o600", "os.Chmod(p, sqliteFilePerm)", '"journal_mode(WAL)"'):
            self.assertIn(fact, store, "sqlstore changed how it opens a SQLite file; revisit what its scratch store needs")

        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
        for path, want in PLACES.items():
            with self.subTest(path=path):
                label = label_of(contexts, path)
                if "/dr-restore-" not in path:
                    label = made_by_engine(access, path) or label
                self.assertEqual(label, want, "the restore's working folder there is not labelled as the code expects")
                # SQLite creates, opens, reads, writes and locks the store and its -wal and -shm; the folder goes with
                # the restore (unlink); sqlstore narrows each file to 0600 (setattr); WAL maps the -shm index (map).
                need = {"create", "getattr", "lock", "open", "read", "unlink", "write", "setattr", "map"}
                lacks = need - held(access, ENGINE, label)
                self.assertFalse(lacks, "%s lacks %s on its restore scratch store (%s file): every console restore "
                                 "fails at verifying_bundle" % (ENGINE, sorted(lacks), label))
                # The child reads the sealed member on the descriptor the engine opened, and opens nothing there.
                child = held(access, CHILD, label)
                self.assertLessEqual({"getattr", "read"}, child, "the restore's child cannot read the sealed member "
                                     "in %s: the restore of the persons' homes fails" % label)
                self.assertNotIn("open", child, "the restore's child may open files in %s by itself" % label)


if __name__ == "__main__":
    unittest.main()
