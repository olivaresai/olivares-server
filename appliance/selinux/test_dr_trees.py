# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""A backup's accounts tree on the enforcing Server appliance. The tree holds every person's terminal home,
which the engine never lists, reads or writes. A backup packs that tree, and a restore writes it back, in a child of the
engine in a domain of its own, olivares_dr_t: the engine enters it only by naming it for the exec of its own program, it
reads and makes the tree, and it writes the sealed tree only through the descriptor the engine hands it.

Run: python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
"""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import compare_rules  # noqa: E402
import generate  # noqa: E402
import test_manifest  # noqa: E402

DR, ENGINE, ENTRY = "olivares_dr_t", "olivares_t", "olivares_exec_t"
TOOL_HOME, PERSONS, HOME, LAUNCHERS = ("olivares_tool_home_t", "olivares_person_dir_t", "olivares_person_home_t",
                                       "olivares_person_launcher_t")
PROFILE_HOMES, GIT_TRUST = "olivares_person_tool_home_t", "olivares_person_git_trust_t"
# The types of the accounts tree: the accounts' homes, the persons and tenant folders, a person's home, the launchers,
# a launcher's own profile homes and git-trust.
TREE = (TOOL_HOME, PERSONS, HOME, LAUNCHERS, PROFILE_HOMES, GIT_TRUST)
# A backup lists and reads every entry of the tree; a restore makes each one again and gives it its mode, times and ACLs.
READS = {"dir": {"getattr", "open", "read", "search"}, "file": {"getattr", "open", "read"}, "lnk_file": {"getattr", "read"}}
MAKES = {"dir": {"add_name", "create", "getattr", "search", "setattr", "write"},
         "file": {"create", "getattr", "open", "setattr", "write"}, "lnk_file": {"create", "getattr"}}
# The sealed tree travels on a descriptor the engine opened: the file it made in the backup directory (the data
# directory's default one, or the backup disk), or the sealed member it extracted in its restore scratch, which a
# console restore makes in the backup directory (DRT-48) or, when the engine's TMPDIR names it, in /tmp.
SEALED = {"olivares_var_lib_t": {"getattr", "write"}, "olivares_backups_t": {"getattr", "read", "write"},
          "olivares_engine_tmp_t": {"getattr", "read"}}
# The child's own scratch in /tmp, where it copies, settles and masks a tool's SQLite store before it packs it.
SCRATCH = "olivares_dr_tmp_t"
SCRATCH_FILE = {"create", "getattr", "lock", "map", "open", "read", "rename", "unlink", "write"}
SOCKETS = {"tcp_socket", "udp_socket", "rawip_socket", "packet_socket", "unix_stream_socket", "unix_dgram_socket",
           "netlink_route_socket", "sctp_socket", "icmp_socket"}
ALLOW = re.compile(r"(?m)^allow (\S+) (\S+):(\S+) (?:\{ ([^}]*) \}|(\S+));$")
TRANSITION = re.compile(r'(?m)^type_transition (\S+) (\S+):(\S+) (\S+)(?: "([^"]+)")?;$')


def tables():
    access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
    contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
    expected = generate.read_table(os.path.join(HERE, "expected-denials.tsv"), generate.EXPECTED_COLUMNS)
    denied = compare_rules.read_denied(os.path.join(HERE, "denied.tsv"))
    manifest = generate.read_table(os.path.join(HERE, "manifest.tsv"), test_manifest.MANIFEST_COLUMNS)
    return access, contexts, expected, denied, manifest


def module():
    """The rules of the module the tables generate, as the generator writes them: allow atoms and named transitions."""
    access, contexts, expected, _, _ = tables()
    te = generate.Module(access, contexts, expected).te()
    allows = set()
    for source, target, cls, many, one in ALLOW.findall(te):
        target = source if target == "self" else target
        allows |= {(source, target, cls, p) for p in (many or one).split()}
    transitions = {(s, t, c, name): new for s, t, c, new, name in TRANSITION.findall(te)}
    return te, allows, transitions


def held(allows, source, target, cls):
    return {p for s, t, c, p in allows if (s, t, c) == (source, target, cls)}


class DRTrees(unittest.TestCase):
    def test_the_engine_enters_the_domain_only_by_naming_it_for_its_own_program(self):
        te, allows, transitions = module()
        self.assertIn(f"type {DR};\ndomain_type({DR})\n", te)
        self.assertIn(f"role system_r types {DR};", te)
        self.assertIn("transition", held(allows, ENGINE, DR, "process"))
        # olivares.service sets NoNewPrivileges, so the exec is an NNP transition.
        self.assertIn("nnp_transition", held(allows, ENGINE, DR, "process2"))
        self.assertIn("setexec", held(allows, ENGINE, ENGINE, "process"))
        self.assertIn(DR, generate.ENGINE_TARGETS)
        self.assertLessEqual({"entrypoint", "execute", "getattr", "map", "open", "read"}, held(allows, DR, ENTRY, "file"))
        # The engine's program is the domain's one entry point, and it executes nothing else.
        self.assertEqual({t for s, t, c, p in allows if s == DR and c == "file" and p == "entrypoint"}, {ENTRY})
        self.assertEqual({t for s, t, c, p in allows if s == DR and c == "file" and p in generate.EXECUTE}, {ENTRY})
        # No type transition reaches it: the engine names it, and nothing else enters it.
        self.assertEqual([k for k, new in transitions.items() if k[2] == "process" and new == DR], [])
        self.assertEqual({s for s, t, c, p in allows if t == DR and (c == "process2" or (
            c == "process" and p in ("transition", "dyntransition")))}, {ENGINE})
        # It enters no domain.
        self.assertEqual({(t, c, p) for s, t, c, p in allows if s == DR and (c == "process2" or (
            c == "process" and p in ("transition", "dyntransition", "setexec")))}, set())
        self.assertEqual([k for k in transitions if k[0] == DR and k[2] == "process"], [])

    def test_it_reads_the_accounts_tree_a_backup_packs_and_makes_the_one_a_restore_writes(self):
        _, allows, transitions = module()
        self.assertLessEqual({"getattr", "search"}, held(allows, DR, "olivares_var_lib_t", "dir"))
        for target in TREE:
            for cls in ("dir", "file", "lnk_file"):
                with self.subTest(target=target, cls=cls):
                    self.assertLessEqual(READS[cls] | MAKES[cls], held(allows, DR, target, cls))
        # Person-home retirement removes a removed person's directories, files and links inside olivares_dr_t so
        # olivares_t itself never lists, reads or unlinks inside any person's home.
        for target in (PERSONS, HOME, LAUNCHERS, PROFILE_HOMES, GIT_TRUST):
            with self.subTest(retire=target):
                self.assertLessEqual({"remove_name", "rmdir"}, held(allows, DR, target, "dir"))
                self.assertIn("unlink", held(allows, DR, target, "file"))
                self.assertIn("unlink", held(allows, DR, target, "lnk_file"))
        self.assertEqual(held(allows, DR, TOOL_HOME, "dir") & {"remove_name", "rmdir"}, set())
        self.assertNotIn("unlink", held(allows, DR, TOOL_HOME, "file"))
        # A restored folder gets its type at creation, by name, exactly as when the engine made it (TOOL-119, TOOL-191,
        # TERM-41, TERM-60, TERM-87, TERM-93), so a restored person's home is the one only the terminal domain writes.
        named = {(TOOL_HOME, ".persons"): PERSONS, (TOOL_HOME, ".git-trust"): PERSONS,
                 (PERSONS, "home"): HOME, (PERSONS, "own-logins"): LAUNCHERS,
                 (PERSONS, "profile-homes"): PROFILE_HOMES, (PERSONS, "git-trust"): GIT_TRUST}
        for (parent, name), new in named.items():
            with self.subTest(name=name):
                self.assertEqual(transitions.get((DR, parent, "dir", name)), new)
                self.assertEqual(transitions.get((ENGINE, parent, "dir", name)), new)

    def test_the_engine_still_never_lists_reads_or_writes_in_a_persons_home(self):
        # The engine makes a person's home and makes it private; backup, restore and person-home retirement all run
        # outside olivares_t in olivares_dr_t, so the engine itself never lists, reads, writes or unlinks in a home. It
        # binds the home onto itself in a child's mount namespace, where the rest is read-only (SCOPE-23).
        access, _, _, denied, manifest = tables()
        _, allows, _ = module()
        self.assertEqual(held(allows, ENGINE, HOME, "dir"), {"create", "getattr", "mounton", "setattr"})
        for cls in ("file", "lnk_file"):
            with self.subTest(cls=cls):
                self.assertEqual(held(allows, ENGINE, HOME, cls), set())
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        for cls, perm in (("dir", "open"), ("dir", "read"), ("dir", "add_name"), ("dir", "write"),
                          ("file", "read"), ("file", "write")):
            with self.subTest(refused=(cls, perm)):
                self.assertIn((ENGINE, HOME, cls, perm), refused)
        self.assertEqual(test_manifest.manifest_failures(manifest, access, denied), [])
        self.assertTrue(any((m["kind"], m["domain"], m["expected_label"], m["class"]) == ("deny", ENGINE, HOME, "dir") and
                            {"open", "read"} <= set(m["perms"].split()) for m in manifest))

    def test_it_writes_the_sealed_tree_only_through_the_descriptor_the_engine_hands_it(self):
        _, allows, _ = module()
        for target, perms in SEALED.items():
            with self.subTest(target=target):
                self.assertEqual(held(allows, DR, target, "file"), perms)
        # It opens nothing there by name: it adds no name in the data directory or the backup disk, and does not
        # reach the restore scratch.
        self.assertEqual(held(allows, DR, "olivares_var_lib_t", "dir"), {"getattr", "search"})
        self.assertEqual(held(allows, DR, "olivares_backups_t", "dir"), set())
        self.assertEqual(held(allows, DR, "olivares_engine_tmp_t", "dir"), set())
        # Its request, result and errors are the engine's pipes; it tells the engine when it ends.
        self.assertIn("use", held(allows, DR, ENGINE, "fd"))
        self.assertLessEqual({"getattr", "read", "write"}, held(allows, DR, ENGINE, "fifo_file"))
        self.assertIn("sigchld", held(allows, DR, ENGINE, "process"))
        # It has no network and no socket of its own: what it reads leaves only in the sealed tree.
        self.assertEqual({(t, c) for s, t, c, p in allows if s == DR and (c in SOCKETS or p == "name_connect")}, set())
        # What it may write is the accounts tree, the sealed tree's descriptor and its own scratch (its folder's name
        # in /tmp and what is inside), nothing else.
        writes = {"add_name", "create", "write", "append", "setattr", "rename", "unlink", "remove_name", "rmdir", "link"}
        self.assertEqual({t for s, t, c, p in allows if s == DR and p in writes and c != "fifo_file"},
                         set(TREE) | {"olivares_var_lib_t", "olivares_backups_t", "tmp_t", SCRATCH})

    def test_its_scratch_is_a_type_of_its_own_that_nothing_else_reaches(self):
        _, allows, transitions = module()
        access, contexts, _, denied, _ = tables()
        # The folder it makes in /tmp has the scratch type from its creation; the folder is the one the code makes.
        self.assertEqual(transitions.get((DR, "tmp_t", "dir", "")), SCRATCH)
        with open(os.path.join(HERE, "..", "..", "cmd", "olivares", "dr_tree_child.go"), encoding="utf-8") as f:
            self.assertIn('os.MkdirTemp("", "dr-tree-")', f.read())
        labels = {r["type"] for r in contexts if r["file_type"] in ("all", "--")
                  and re.fullmatch(r["path"], "/tmp/dr-tree-7Qx2/tool-db-9f/copy.db")}
        self.assertEqual(labels, {SCRATCH})
        # In /tmp it adds and removes that folder's name, and opens nothing else there.
        self.assertEqual(held(allows, DR, "tmp_t", "dir"), {"add_name", "getattr", "remove_name", "search", "write"})
        self.assertEqual({c for s, t, c, p in allows if (s, t) == (DR, "tmp_t") and c != "dir"}, set())
        # Inside it makes, settles, masks, packs and removes the copies, and executes none of them.
        self.assertEqual(held(allows, DR, SCRATCH, "file"), SCRATCH_FILE)
        self.assertNotIn("execute", {p for s, t, c, p in allows if s == DR and t == SCRATCH})
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in denied}
        self.assertIn((DR, SCRATCH, "file", "execute"), refused)
        # No other domain holds any rule on it: the copies reach the engine only sealed.
        self.assertEqual(sorted({s for s, t, c, p in allows if t == SCRATCH and s != DR}), [])

    def test_every_rule_of_the_domain_is_in_the_manifest_and_it_has_refusals(self):
        access, _, _, denied, manifest = tables()
        ids = [r["id"] for r in access if r["kind"] in ("allow", "role") and DR in (r["source"], r["target"])]
        self.assertTrue(ids)
        named = {rid for m in manifest if m["kind"] in ("grant", "role") for rid in m["rows"].split(";")}
        self.assertEqual(sorted(set(ids) - named), [])
        self.assertGreaterEqual(len([d for d in denied if d["source"] == DR]), 1)
        self.assertEqual(test_manifest.manifest_failures(manifest, access, denied), [])


if __name__ == "__main__":
    unittest.main()
