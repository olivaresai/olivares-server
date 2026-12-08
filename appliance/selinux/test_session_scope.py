# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""A native session's memory and task ceilings under the product's module. The engine user's user manager makes the
session's systemd scope (systemd-run --user --scope, modules/sessions/session_scope_linux.go), and it runs in unconfined_t
on the targeted policy, so whatever may talk to it may have it start a unit outside every confinement. The engine alone
does: it names its own domain for its exec of systemd-run, which asks the manager for the scope and runs the scope's
environment stage and the guard, both the engine's own program, so the chain never changes domain (a change would have
the kernel check again, and refuse, every descriptor the engine hands the session). A plain exec of a generic program, an
MCP stdio server's, still enters the engine's command domain, which reaches neither the manager nor its runtime
directory, and every confined child's mount layer covers that directory. Before these rows the engine could not see the
manager, and every session ran without its ceilings on SELinux hosts (D3 of the 1.0.0-rc.6 real use, AlmaLinux 10.2).

Run: python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import generate  # noqa: E402
import test_dr_trees  # noqa: E402
import test_manifest  # noqa: E402

ENGINE, ENGINE_CMD, MANAGER = "olivares_t", "olivares_engine_cmd_t", "unconfined_t"
# Where a session runs: an installed tool, the commands it runs, a person's terminal, the PEP hooks and the relay.
SESSION = ("olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t", "olivares_hook_t", "olivares_container_hook_t",
           "olivares_container_relay_t")
SCOPE_ROWS = ["SCOPE-%02d" % n for n in range(1, 15)]


class SessionScope(unittest.TestCase):
    def setUp(self):
        self.te, self.allows, self.transitions = test_dr_trees.module()
        self.access, _, self.expected, self.denied, self.manifest = test_dr_trees.tables()

    def held(self, source, target, cls):
        return test_dr_trees.held(self.allows, source, target, cls)

    def test_the_engine_finds_its_user_manager_and_covers_its_runtime_directory(self):
        # It stats the private socket the scope is asked through; its look at the D-Bus user bus stays refused and silent.
        self.assertEqual(self.held(ENGINE, "user_tmp_t", "sock_file"), {"getattr", "write"})
        self.assertEqual(self.held(ENGINE, "session_dbusd_tmp_t", "sock_file"), set())
        self.assertIn("dontaudit olivares_t session_dbusd_tmp_t:sock_file getattr;", self.te)
        self.assertNotIn("dontaudit olivares_t user_tmp_t:sock_file getattr;", self.te)
        self.assertEqual([e["deny"] for e in self.expected if e["source"] == ENGINE and "USER" in e["deny"]],
                         ["N-ENGINE-USERBUS"])
        # The cover of the runtime directory in a child's mount layer, and the probe that comes before it.
        self.assertIn("mounton", self.held(ENGINE, "user_tmp_t", "dir"))
        self.assertIn("mounton", self.held(ENGINE, "olivares_engine_tmp_t", "dir"))
        # The probe's bind remount on the file system of the engine's /tmp; it mounts no disk file system.
        self.assertEqual(self.held(ENGINE, "fs_t", "filesystem"), {"getattr", "remount"})
        # A /tmp on a tmpfs (tmp.mount): the same remount there, and the probe removes its directory there.
        self.assertEqual(self.held(ENGINE, "tmpfs_t", "filesystem"), {"getattr", "mount", "remount"})
        self.assertIn("rmdir", self.held(ENGINE, "tmpfs_t", "dir"))

    def test_the_engine_covers_ssh_client_config_with_a_readonly_tmpfs(self):
        # coverWithCopies("/etc/ssh/ssh_config.d") in core/runtime/confine/mounts_linux.go:
        # 1) mount tmpfs over /etc/ssh/ssh_config.d (etc_t:dir mounton, tmpfs_t:filesystem mount),
        # 2) open the new tmpfs root O_DIRECTORY (O_RDONLY checks open and read on tmpfs_t:dir),
        # 3) openat(O_WRONLY|O_CREAT|O_EXCL) + write each copied drop-in (tmpfs_t:dir add_name/search/write,
        #    tmpfs_t:file create/open/write),
        # 4) remount the tmpfs read-only (tmpfs_t:filesystem remount, tmpfs_t:dir mounton).
        self.assertEqual(self.held(ENGINE, "etc_t", "dir"), {"mounton"})
        self.assertEqual(self.held(ENGINE, "etc_t", "file"), set())
        self.assertLessEqual({"mount", "remount"}, self.held(ENGINE, "tmpfs_t", "filesystem"))
        self.assertLessEqual({"add_name", "mounton", "open", "read", "search", "write"},
                             self.held(ENGINE, "tmpfs_t", "dir"))
        self.assertLessEqual({"create", "open", "write"}, self.held(ENGINE, "tmpfs_t", "file"))
        # Session domains and engine commands never mount over etc_t or list tmpfs_t directories.
        for source in SESSION + (ENGINE_CMD,):
            with self.subTest(source=source):
                self.assertNotIn("mounton", self.held(source, "etc_t", "dir"))
                self.assertEqual(self.held(source, "tmpfs_t", "dir") & {"open", "read", "setattr", "write", "mounton"}, set())

    def test_the_engine_isolates_personal_folders_in_the_mount_layer(self):
        # isolateDir / hide on /var/lib/olivares/files (olivares_workspace_t, C148):
        # 1) mount a tmpfs over /var/lib/olivares/files (olivares_workspace_t:dir mounton, SCOPE-14),
        # 2) bind the person's own folder back and fchmod the tmpfs parent dirs to 0555 (tmpfs_t:dir setattr, SCOPE-13),
        # 3) remount the tmpfs cover read-only (tmpfs_t:filesystem remount, SCOPE-09).
        self.assertIn("setattr", self.held(ENGINE, "tmpfs_t", "dir"))
        self.assertIn("mounton", self.held(ENGINE, "olivares_workspace_t", "dir"))
        for source in SESSION + (ENGINE_CMD,):
            with self.subTest(source=source):
                self.assertNotIn("mounton", self.held(source, "olivares_workspace_t", "dir"))
                self.assertNotIn("setattr", self.held(source, "tmpfs_t", "dir"))

    def test_the_engine_runs_systemd_run_in_place_and_nothing_as_an_entry(self):
        self.assertEqual(self.held(ENGINE, "bin_t", "file"), {"execute", "execute_no_trans", "getattr", "map", "open", "read"})
        self.assertNotIn("entrypoint", self.held(ENGINE, "bin_t", "file"))
        self.assertNotIn("execute_no_trans", self.held(ENGINE, "shell_exec_t", "file"))
        # A plain exec of a generic program, an MCP stdio server's, still enters the engine's command domain.
        self.assertEqual(self.transitions.get((ENGINE, "bin_t", "process", "")), generate.ENGINE_COMMAND_DOMAIN)
        self.assertEqual(generate.SCOPE_RUNNER, ENGINE)

    def test_the_engine_alone_reaches_the_user_manager_by_its_private_socket(self):
        self.assertEqual(self.held(ENGINE, MANAGER, "unix_stream_socket"), {"connectto"})
        self.assertEqual(self.held(ENGINE, MANAGER, "system"), {"start", "status"})
        self.assertEqual(self.held(ENGINE, "pidfs_t", "filesystem"), {"getattr"})
        self.assertEqual({s for s, t, c, p in self.allows if t == MANAGER}, {ENGINE})
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in self.denied}
        self.assertIn((ENGINE, "session_dbusd_tmp_t", "sock_file", "write"), refused)
        # No other row of either module names an unconfined type.
        unconfined = sorted(r["id"] for r in self.access if any("unconfined" in r[c] for c in ("source", "target", "perms")))
        self.assertEqual(unconfined, ["SCOPE-06", "SCOPE-07"])

    def test_no_session_and_no_engine_command_reaches_the_manager_or_its_directory(self):
        for source in SESSION + (ENGINE_CMD,):
            with self.subTest(source=source):
                self.assertEqual({(c, p) for s, t, c, p in self.allows if s == source and t == MANAGER}, set())
                self.assertNotIn("write", self.held(source, "user_tmp_t", "sock_file"))
                self.assertNotIn("search", self.held(source, "user_tmp_t", "dir"))
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in self.denied}
        for source in ("olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t", "olivares_hook_t", ENGINE_CMD):
            self.assertIn((source, "user_tmp_t", "sock_file", "write"), refused)
        self.assertIn((ENGINE_CMD, "user_tmp_t", "dir", "search"), refused)

    def test_every_rule_is_in_the_manifest(self):
        ids = [r["id"] for r in self.access if r["id"].startswith("SCOPE-")]
        self.assertEqual(ids, SCOPE_ROWS)
        named = {rid for m in self.manifest if m["kind"] == "grant" for rid in m["rows"].split(";")}
        self.assertEqual(sorted(set(ids) - named), [])
        self.assertEqual(test_manifest.manifest_failures(self.manifest, self.access, self.denied), [])


if __name__ == "__main__":
    unittest.main()
