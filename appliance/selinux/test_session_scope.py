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
import re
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
SCOPE_ROWS = ["SCOPE-%02d" % n for n in range(1, 29)]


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
        # A /tmp on a tmpfs (tmp.mount): the same remount there, plus relabelfrom for rootcontext=olivares_tmp_t on each
        # launch's private bounded /tmp and /var/tmp tmpfs (PTMP-10), and the probe removes its directory there. The tmpfs over a child's
        # TMPDIR while its copies of programs are made comes off again (SCOPE-28).
        self.assertEqual(self.held(ENGINE, "tmpfs_t", "filesystem"), {"getattr", "mount", "relabelfrom", "remount", "unmount"})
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

    def test_a_child_finds_host_names_while_systemds_runtime_folder_stays_closed(self):
        # On a host with systemd-resolved /etc/resolv.conf leads into /run/systemd/resolve. The engine covers /run/systemd
        # in the child's mount layer with a tmpfs that holds that folder alone (modules/sessions/confine showResolver), so
        # the child walks a tmpfs, never systemd's folder, whose search stays refused to every session domain.
        with open(os.path.join(HERE, "..", "..", "modules", "sessions", "confine", "resolver_linux.go"), encoding="utf-8") as f:
            source = f.read()
        self.assertIn('systemdRunDir  = "/run/systemd"', source)
        self.assertIn('filepath.Join(systemdRunDir, "resolve")', source)
        self.assertIn("mounton", self.held(ENGINE, "init_var_run_t", "dir"))
        refused = {(d["source"], d["target"], d["class"], d["perm"], d["allowed_when"]) for d in self.denied}
        for domain in ("olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t"):
            with self.subTest(domain=domain):
                self.assertEqual(self.held(domain, "init_var_run_t", "dir"), set())
                self.assertIn((domain, "init_var_run_t", "dir", "search", ""), refused)
                self.assertEqual(self.held(domain, "tmpfs_t", "dir"), {"getattr", "search"})
                self.assertLessEqual({"getattr", "read"}, self.held(domain, "net_conf_t", "lnk_file"))
                self.assertLessEqual({"getattr", "open", "read"}, self.held(domain, "net_conf_t", "file"))
                # NetworkManager's own folder, where that link leads on the Server image: searched, and nothing in it read.
                self.assertEqual(self.held(domain, "NetworkManager_var_run_t", "dir"), {"search"})
                self.assertEqual(self.held(domain, "NetworkManager_var_run_t", "file"), set())

    def test_every_domain_that_looks_up_a_host_name_reaches_the_resolvers_file(self):
        # /etc/resolv.conf is a file, or a link into NetworkManager's folder or systemd-resolved's. The C library reads it,
        # asks DNS on a UDP socket and gives up when it may not set that socket's option. The hook and the backup child
        # follow the link too and look up no name.
        outside = ("olivares_engine_cmd_t", "olivares_gitpub_t", "olivares_pgbackup_t")  # the engine's Git and PostgreSQL clients
        for domain in (ENGINE, "olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t") + outside:
            with self.subTest(domain=domain):
                self.assertLessEqual({"getattr", "open", "read"}, self.held(domain, "net_conf_t", "file"))
                self.assertLessEqual({"getattr", "read"}, self.held(domain, "net_conf_t", "lnk_file"))
                self.assertIn("search", self.held(domain, "NetworkManager_var_run_t", "dir"))
                self.assertLessEqual({"connect", "create", "read", "setopt", "write"}, self.held(domain, domain, "udp_socket"))
        # The confinement helper resolves /etc's links before it grants what they lead to, and stats each folder on the way.
        self.assertEqual(self.held(ENGINE, "NetworkManager_var_run_t", "dir"), {"getattr", "search"})
        # Outside a session there is no cover over /run/systemd: they pass through it to the resolver's folder, and write
        # to no socket of the system manager's there.
        refused = {(d["source"], d["target"], d["class"], d["perm"], d["allowed_when"]) for d in self.denied}
        for domain in outside:
            with self.subTest(domain=domain):
                self.assertEqual(self.held(domain, "init_var_run_t", "dir"), {"search"})
                self.assertIn((domain, "init_var_run_t", "sock_file", "write", ""), refused)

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

    def test_the_engine_guards_a_repositorys_configuration_files_in_the_mount_layer(self):
        # A launch in a registered folder that is a Git repository binds .git/config, .git/commondir,
        # config.worktree and a linked worktree's gitdir, commondir and .git pointer read-only onto themselves
        # (Module.gitMounts, bindReadOnly): a bind onto a file checks mounton on the file (SCOPE-15). Without it
        # no session starts in a repository on an enforcing host. Only the engine holds it, on files of
        # registered folders, and on no other file type.
        self.assertIn("mounton", self.held(ENGINE, "olivares_workspace_t", "file"))
        for source in SESSION + (ENGINE_CMD,):
            with self.subTest(source=source):
                self.assertNotIn("mounton", self.held(source, "olivares_workspace_t", "file"))

    def test_a_launchers_own_profile_home_is_reached_through_the_engines_cover_alone(self):
        # A session on a shared provider profile runs in its launcher's own home under the persons folder
        # (accounthome .persons/<tenant>/<person>/profile-homes/<profile>), of its own type (C153, TERM-87): the
        # engine prepares it and the tool keeps its state there. The persons folder above it stays closed to every
        # session domain: the engine covers it with a tmpfs in the child's mount namespace and binds that one home back
        # (SCOPE-16), so no session domain looks it up, and another person's homes do not exist in the child's view.
        self.assertIn("mounton", self.held(ENGINE, "olivares_person_dir_t", "dir"))
        self.assertEqual(self.transitions.get((ENGINE, "olivares_person_dir_t", "dir", "profile-homes")), "olivares_person_tool_home_t")
        self.assertEqual(self.transitions.get(("olivares_dr_t", "olivares_person_dir_t", "dir", "profile-homes")), "olivares_person_tool_home_t")
        home = "olivares_person_tool_home_t"
        self.assertLessEqual({"create", "open", "write"}, self.held(ENGINE, home, "file"))
        self.assertLessEqual({"create", "open", "write"}, self.held("olivares_tool_t", home, "file"))
        # A command a tool runs only passes through it; the hook and the engine's commands have nothing on it.
        self.assertEqual(self.held("olivares_cmd_t", home, "dir"), {"getattr", "search"})
        self.assertEqual(self.held("olivares_cmd_t", home, "file"), set())
        for source in ("olivares_hook_t", "olivares_container_hook_t", ENGINE_CMD):
            for cls in ("dir", "file", "lnk_file"):
                self.assertEqual(self.held(source, home, cls), set())
        # The file context gives the homes a person's launch and an agent's launch (.launcher-<digest>) make the same
        # type, and nothing above them: restorecon at the upgrade relabels the homes 1.0.0 and 1.0.1 made.
        _, contexts, _, _, _ = test_dr_trees.tables()
        regex = re.compile("^" + next(c["path"] for c in contexts if c["id"] == "C153") + "$")
        persons = "/var/lib/olivares/accounts/.persons/t1"
        for path in (persons + "/u1/profile-homes/ppf_1/.config/opencode/package-lock.json",
                     persons + "/.launcher-" + "0" * 64 + "/profile-homes/ppf_1"):
            self.assertTrue(regex.match(path), path)
        for path in (persons, persons + "/u1", persons + "/u1/home", persons + "/u1/own-logins"):
            self.assertFalse(regex.match(path), path)
        # A person's terminal passes through the persons folder to their own terminal home (TERM-32); nothing else.
        for source in tuple(d for d in SESSION if d != "olivares_terminal_t") + (ENGINE_CMD,):
            with self.subTest(source=source):
                for cls in ("dir", "file", "lnk_file"):
                    self.assertEqual(self.held(source, "olivares_person_dir_t", cls), set())

    # The engine's rights that may differ between a tool home and a launcher's own profile home, each with its reason.
    # Empty: the engine does the same work in both (it prepares the home, masks the tool's own files at a session's end
    # by lock, copy and rename, and a retirement removes what it moved), so it holds the same rights in both.
    ENGINE_HOME_DIFFERENCES = {}

    def test_the_engine_holds_the_same_rights_in_a_launchers_own_profile_home_as_in_any_tool_home(self):
        classes = {c for s, t, c, _ in self.allows if s == ENGINE and t in ("olivares_tool_home_t", "olivares_person_tool_home_t")}
        self.assertTrue(classes)
        for cls in sorted(classes):
            with self.subTest(cls=cls):
                tool, person = self.held(ENGINE, "olivares_tool_home_t", cls), self.held(ENGINE, "olivares_person_tool_home_t", cls)
                differ = (tool ^ person) - set(self.ENGINE_HOME_DIFFERENCES.get(cls, {}))
                self.assertEqual(differ, set(), "the engine's %s rights on olivares_tool_home_t and olivares_person_tool_home_t "
                                 "differ in %s without a reason in ENGINE_HOME_DIFFERENCES" % (cls, sorted(differ)))
        # What the session's end needs on the tool's store there (tool_files_sqlite_copy.go): the lock, the rename of
        # the masked copy over it, the removal of its sidecars.
        home = "olivares_person_tool_home_t"
        self.assertLessEqual({"lock", "rename", "unlink", "create", "write"}, self.held(ENGINE, home, "file"))
        self.assertLessEqual({"add_name", "remove_name", "rmdir"}, self.held(ENGINE, home, "dir"))

    def test_the_engine_binds_the_git_guard_over_real_git_in_a_terminals_mount_layer(self):
        # withGitGuard binds real git onto the placeholder (olivares_tool_exec_t, SCOPE-18) and the guard
        # over real git and dashed Git executables (bin_t, SCOPE-19) inside the terminal's mount namespace.
        self.assertIn("mounton", self.held(ENGINE, "olivares_tool_exec_t", "file"))
        self.assertIn("mounton", self.held(ENGINE, "bin_t", "file"))
        for source in SESSION + (ENGINE_CMD,):
            with self.subTest(source=source):
                self.assertNotIn("mounton", self.held(source, "olivares_tool_exec_t", "file"))
                self.assertNotIn("mounton", self.held(source, "bin_t", "file"))

    def test_the_engine_runs_systemd_run_in_place_and_nothing_as_an_entry(self):
        self.assertEqual(self.held(ENGINE, "bin_t", "file"),
                         {"execute", "execute_no_trans", "getattr", "map", "mounton", "open", "read"})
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
        for source in ("olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t", "olivares_hook_t",
                       "olivares_container_hook_t", ENGINE_CMD):
            self.assertNotIn("connectto", self.held(source, "container_runtime_t", "unix_stream_socket"))
            self.assertIn((source, "container_runtime_t", "unix_stream_socket", "connectto"), refused)
        self.assertIn((ENGINE_CMD, "user_tmp_t", "dir", "search"), refused)

    def test_every_rule_is_in_the_manifest(self):
        ids = [r["id"] for r in self.access if r["id"].startswith("SCOPE-")]
        self.assertEqual(ids, SCOPE_ROWS)
        named = {rid for m in self.manifest if m["kind"] == "grant" for rid in m["rows"].split(";")}
        self.assertEqual(sorted(set(ids) - named), [])
        self.assertEqual(test_manifest.manifest_failures(self.manifest, self.access, self.denied), [])


if __name__ == "__main__":
    unittest.main()
