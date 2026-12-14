# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The engine's PostgreSQL client programs on the enforcing Server appliance. pg_dump and pg_restore reach the engine's
database and the dump in backups/, which no other generic program the engine runs may: the engine's command domain runs
its MCP stdio servers and a session's other programs, and N-ENGCMD-ENGINE-DB refuses it the database's port. They run in
a domain of their own, olivares_pgbackup_t, which the engine enters only by naming it for the exec of one of them, and
which reaches no session.

Run: python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_dr_trees  # noqa: E402
import test_manifest  # noqa: E402

PGBKP, ENGINE, ENGINE_CMD = "olivares_pgbackup_t", "olivares_t", "olivares_engine_cmd_t"
# What a client of the engine's PostgreSQL reaches: the server's port, or a local server's socket and its directory.
DATABASE = {("postgresql_port_t", "tcp_socket"): {"name_connect"},
            ("postgresql_var_run_t", "dir"): {"getattr", "search"},
            ("postgresql_var_run_t", "sock_file"): {"getattr", "write"},
            ("postgresql_t", "unix_stream_socket"): {"connectto"}}
# The dump travels on the descriptor the engine opened in backups/: written by pg_dump, read by pg_restore.
DUMP = {"append", "getattr", "read", "write"}
# A session's folders, its rewind history, the accounts' and persons' homes, and the HOMEs the engine delivers.
SESSION = ("olivares_workspace_t", "olivares_checkpoint_t", "olivares_tool_home_t", "olivares_person_dir_t",
           "olivares_person_home_t", "olivares_person_git_trust_t", "olivares_skill_home_t")
WRITES = {"append", "write", "create", "add_name", "remove_name", "unlink", "rename", "setattr", "link"}


class PgBackup(unittest.TestCase):
    def setUp(self):
        self.te, self.allows, self.transitions = test_dr_trees.module()
        _, _, _, self.denied, self.manifest = test_dr_trees.tables()

    def held(self, source, target, cls):
        return test_dr_trees.held(self.allows, source, target, cls)

    def test_the_engine_enters_the_domain_only_by_naming_it_for_a_postgresql_client(self):
        self.assertEqual(self.held(ENGINE, PGBKP, "process"), {"transition", "sigkill", "signal"})
        self.assertEqual(self.held(ENGINE, PGBKP, "process2"), {"nnp_transition"})
        self.assertIn("entrypoint", self.held(PGBKP, "bin_t", "file"))
        entering = {s for s, t, c, p in self.allows if t == PGBKP and c in ("process", "process2")
                    and p in ("transition", "dyntransition", "nnp_transition", "nosuid_transition")}
        self.assertEqual(entering, {ENGINE})
        # No type transition reaches it: a plain exec of bin_t by the engine still enters its command domain.
        self.assertEqual(sorted(k for k, new in self.transitions.items() if new == PGBKP), [])
        self.assertEqual(self.transitions.get((ENGINE, "bin_t", "process", "")), ENGINE_CMD)
        self.assertRegex(self.te, r"(?m)^role system_r types olivares_pgbackup_t;$")

    def test_only_the_postgresql_clients_reach_the_engines_database(self):
        for (target, cls), perms in DATABASE.items():
            with self.subTest(target=target, cls=cls):
                self.assertEqual(self.held(PGBKP, target, cls), perms)
                self.assertEqual(self.held(ENGINE_CMD, target, cls), set())
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in self.denied}
        self.assertIn((ENGINE_CMD, "postgresql_port_t", "tcp_socket", "name_connect"), refused)
        self.assertIn((ENGINE_CMD, "postgresql_t", "unix_stream_socket", "connectto"), refused)
        # Their network is PostgreSQL's: no other port.
        self.assertEqual({t for s, t, c, p in self.allows if s == PGBKP and p == "name_connect"}, {"postgresql_port_t"})

    def test_the_dump_travels_only_on_the_descriptor_the_engine_hands_them(self):
        self.assertEqual(self.held(PGBKP, "olivares_backups_t", "file"), DUMP)
        self.assertEqual(self.held(PGBKP, "olivares_backups_t", "dir"), set())
        # An engine command (an MCP stdio server, a session's Git) neither opens, reads nor writes a backup any more.
        self.assertEqual({(c, p) for s, t, c, p in self.allows if s == ENGINE_CMD and t == "olivares_backups_t"}, set())
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in self.denied}
        self.assertIn((PGBKP, "olivares_backups_t", "file", "open"), refused)
        self.assertIn((ENGINE_CMD, "olivares_backups_t", "file", "read write"), refused)

    def test_they_reach_no_session_and_write_only_the_dump(self):
        for target in SESSION:
            with self.subTest(target=target):
                self.assertEqual({(c, p) for s, t, c, p in self.allows if s == PGBKP and t == target}, set())
        writes = {(t, c) for s, t, c, p in self.allows if s == PGBKP and p in WRITES and t != PGBKP and c != "fifo_file"}
        self.assertEqual(writes, {("olivares_backups_t", "file"), ("postgresql_var_run_t", "sock_file")})
        # The service file with the connection's settings is read where the engine wrote it, never changed.
        self.assertEqual(self.held(PGBKP, "olivares_tmp_t", "file"), {"getattr", "open", "read"})
        self.assertEqual(self.held(PGBKP, "olivares_tmp_t", "dir"), {"getattr", "search"})

    def test_no_session_program_reaches_their_process(self):
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in self.denied}
        for source in (ENGINE_CMD, "olivares_cmd_t", "olivares_tool_t"):
            for perm in ("ptrace", "sigkill"):
                with self.subTest(source=source, perm=perm):
                    self.assertIn((source, PGBKP, "process", perm), refused)
        for source in ("olivares_cmd_t", "olivares_tool_t"):
            self.assertIn((source, PGBKP, "dir", "search"), refused)
            self.assertIn((source, PGBKP, "file", "read"), refused)

    def test_every_rule_of_the_domain_is_in_the_manifest_and_it_has_refusals(self):
        access, _, _, denied, manifest = test_dr_trees.tables()
        ids = [r["id"] for r in access if r["kind"] in ("allow", "role") and PGBKP in (r["source"], r["target"])]
        self.assertTrue(ids)
        named = {rid for m in manifest if m["kind"] in ("grant", "role") for rid in m["rows"].split(";")}
        self.assertEqual(sorted(set(ids) - named), [])
        self.assertGreaterEqual(len([d for d in denied if d["source"] == PGBKP]), 1)
        self.assertEqual(test_manifest.manifest_failures(manifest, access, denied), [])


if __name__ == "__main__":
    unittest.main()
