# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""A session under the product's module, measured on a clean AlmaLinux 10.2 host (SELinux enforcing) with the plain
rpm and its policy package: each access a session made that the module refused, resolved to its path, gets one narrow
rule or stays refused without an AVC. Nothing here is a broad allow or a
permissive domain."""
import os
import re
import unittest

import compare_rules
import generate

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.normpath(os.path.join(HERE, "..", ".."))
SKILL_HOME_SOURCE = os.path.join(TREE, "modules", "sessions", "session_skills.go")
PRODUCT = "olivares"
SESSION_DOMAINS = ("olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t", "olivares_hook_t")
CHECKPOINT_GIT = "olivares_checkpoint_git_t"


def tables():
    access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
    contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
    expected = generate.read_table(os.path.join(HERE, "expected-denials.tsv"), generate.EXPECTED_COLUMNS)
    return access, contexts, expected


def product_te():
    access, contexts, expected = tables()
    return generate.modules(access, contexts, expected)[PRODUCT].te()


def granted(te, source, target, cls):
    """The permissions the module's allow rules give source on target:cls."""
    perms = set()
    for m in re.finditer(r"^allow %s %s:%s \{?([^};]+)\}?;" % (source, target, cls), te, re.MULTILINE):
        perms |= set(m.group(1).split())
    return perms


def context(path):
    access, contexts, expected = tables()
    return next((r for r in contexts if r["path"] == path), None)


class Checkpoints(unittest.TestCase):
    """/var/lib/olivares/session-checkpoints holds the engine's own git repositories of a session's turns
    (modules/sessions/run_checkpoints.go): the session's git, an engine command, was refused writing them as the data
    directory's files. They get a type of their own that only the engine and its git reach."""

    def test_the_checkpoints_have_their_own_type_and_the_engine_creates_them_with_it(self):
        row = context("/var/lib/olivares/session-checkpoints(/.*)?")
        self.assertIsNotNone(row)
        self.assertEqual(row["type"], "olivares_checkpoint_t")
        self.assertIn('type_transition olivares_t olivares_var_lib_t:dir olivares_checkpoint_t "session-checkpoints";',
                      product_te())

    def test_the_checkpoint_git_initialises_and_writes_a_checkpoint_repository(self):
        te = product_te()
        # Measured with the session domains permissive: git init (its symbolic-link probe included) and a snapshot.
        self.assertLessEqual({"add_name", "create", "getattr", "open", "read", "remove_name", "search", "write"},
                             granted(te, CHECKPOINT_GIT, "olivares_checkpoint_t", "dir"))
        self.assertLessEqual({"create", "getattr", "link", "map", "open", "read", "rename", "setattr", "unlink", "write"},
                             granted(te, CHECKPOINT_GIT, "olivares_checkpoint_t", "file"))
        self.assertLessEqual({"create", "getattr", "unlink"},
                             granted(te, CHECKPOINT_GIT, "olivares_checkpoint_t", "lnk_file"))
        self.assertNotIn("execute", granted(te, CHECKPOINT_GIT, "olivares_checkpoint_t", "file"))

    def test_only_the_checkpoint_git_of_the_engines_programs_writes_the_repositories(self):
        # The engine's command domain is where every other generic program it runs goes, its MCP stdio servers among
        # them: it reaches no checkpoint repository, so none of them can rewrite a session's rewind history.
        te = product_te()
        self.assertNotRegex(te, r"(?m)^allow olivares_engine_cmd_t olivares_checkpoint_t:")
        denied = {(d["source"], d["target"], d["class"]) for d in compare_rules.read_denied(os.path.join(HERE, "denied.tsv"))}
        self.assertIn(("olivares_engine_cmd_t", "olivares_checkpoint_t", "dir"), denied)
        self.assertIn(("olivares_engine_cmd_t", CHECKPOINT_GIT, "process"), denied)
        # The engine enters it only by naming it for its exec of git (StartInDomain), never by a type transition: the
        # engine's plain exec of git still enters its command domain.
        self.assertIn(CHECKPOINT_GIT, generate.NAMED_DOMAINS)
        self.assertNotRegex(te, r"(?m)^type_transition \S+ \S+:process %s;" % CHECKPOINT_GIT)
        self.assertIn("type_transition olivares_t bin_t:process olivares_engine_cmd_t;", te)
        self.assertEqual({"transition"}, granted(te, "olivares_t", CHECKPOINT_GIT, "process") & {"transition"})
        # It has no network and never reaches a session's folder.
        for target in ("olivares_workspace_t", "http_port_t", "port_type"):
            self.assertNotRegex(te, r"(?m)^allow %s %s:" % (CHECKPOINT_GIT, target))

    def test_no_session_domain_reaches_the_checkpoints(self):
        te = product_te()
        for domain in SESSION_DOMAINS:
            with self.subTest(domain=domain):
                self.assertNotRegex(te, r"^allow %s olivares_checkpoint_t:" % domain)


class SkillHome(unittest.TestCase):
    """/var/lib/olivares/session-skill-homes holds a session's private HOME with the agents, commands and skills the
    engine delivered (modules/sessions/session_skills.go, session_skills_opencode.go): OpenCode was refused listing
    them as the data directory's files. The tool reads them and never changes them: its agents' permissions come from
    there."""

    def test_the_skill_homes_have_their_own_type_and_the_engine_creates_them_with_it(self):
        row = context("/var/lib/olivares/session-skill-homes(/.*)?")
        self.assertIsNotNone(row)
        self.assertEqual(row["type"], "olivares_skill_home_t")
        # The folder itself has a type of its own that no session domain searches (C163, TOOL-124), and each HOME the
        # engine makes in it takes the delivered files' type (PHOME-04): test_homes_folders.py holds the folder.
        self.assertEqual(context("/var/lib/olivares/session-skill-homes")["type"], "olivares_skill_homes_t")
        self.assertIn('type_transition olivares_t olivares_var_lib_t:dir olivares_skill_homes_t "session-skill-homes";',
                      product_te())
        self.assertIn("type_transition olivares_t olivares_skill_homes_t:dir olivares_skill_home_t;", product_te())

    def test_the_tool_reads_what_the_engine_delivered_and_writes_nothing_there(self):
        te = product_te()
        # OpenCode watches the delivered folders to notice a change (TOOL-188): watch on what it may list, and no
        # wider watch (no watch_mount, watch_sb or watch_with_perm) and no write.
        self.assertEqual(granted(te, "olivares_tool_t", "olivares_skill_home_t", "dir"), {"getattr", "open", "read", "search", "watch"})
        self.assertNotIn("dontaudit olivares_tool_t olivares_skill_home_t:dir watch;", te)
        self.assertEqual(granted(te, "olivares_tool_t", "olivares_skill_home_t", "file"), {"getattr", "open", "read"})

    def test_opencodes_write_in_its_home_stays_refused_without_an_avc(self):
        self.assertIn("dontaudit olivares_tool_t olivares_skill_home_t:dir write;", product_te())

    def test_the_homes_writable_folders_have_the_type_of_an_accounts_home(self):
        # session_skills.go makes these siblings writable for the tool (Landlock) inside the read-only HOME. Under the
        # HOME's own type the tool's writes there were refused without an AVC (the dontaudit above), so each is made by
        # name with the type the same folder has in an account's home, and a relabel keeps it.
        if not os.path.exists(SKILL_HOME_SOURCE):
            self.skipTest("the product's sessions module is not in this tree (the Server recipe's export)")
        with open(SKILL_HOME_SOURCE, encoding="utf-8") as f:
            listed = re.search(r'for _, cache := range \[\]string\{([^}]*)\}', f.read())
        self.assertIsNotNone(listed, "session_skills.go no longer lists the HOME's writable folders")
        folders = re.findall(r'"([^"]+)"', listed.group(1))
        self.assertEqual(folders, [".cache", ".local"])
        te = product_te()
        for folder in folders:
            with self.subTest(folder=folder):
                self.assertIn('type_transition olivares_t olivares_skill_home_t:dir olivares_tool_home_t "%s";' % folder, te)
                row = context("/var/lib/olivares/session-skill-homes/[^/]+/home/%s(/.*)?" % re.escape(folder))
                self.assertIsNotNone(row)
                self.assertEqual((row["type"], row["base_type"]), ("olivares_tool_home_t", "olivares_skill_home_t"))
        self.assertTrue({"add_name", "create", "write"} <= granted(te, "olivares_tool_t", "olivares_tool_home_t", "dir"))
        self.assertTrue({"create", "write"} <= granted(te, "olivares_tool_t", "olivares_tool_home_t", "file"))

    def test_the_engine_alone_makes_the_homes_links_and_the_tool_follows_them(self):
        # The Gemini CLI's configuration home and the account's own skills are links in the HOME (session_skills.go):
        # without lnk_file create the engine's os.Symlink fails and the session does not start, and without read its
        # check of the Gemini CLI's settings.json through the link fails (both measured on an enforcing host).
        te = product_te()
        if os.path.exists(SKILL_HOME_SOURCE):
            with open(SKILL_HOME_SOURCE, encoding="utf-8") as f:
                self.assertIn("os.Symlink(", f.read())
        self.assertEqual(granted(te, "olivares_t", "olivares_skill_home_t", "lnk_file"), {"create", "getattr", "read", "unlink"})
        self.assertEqual(granted(te, "olivares_tool_t", "olivares_skill_home_t", "lnk_file"), {"getattr", "read"})
        for domain in ("olivares_cmd_t", "olivares_terminal_t", "olivares_hook_t", "olivares_engine_cmd_t"):
            with self.subTest(domain=domain):
                self.assertEqual(granted(te, domain, "olivares_skill_home_t", "lnk_file"), set())


class Engine(unittest.TestCase):

    def test_the_engine_maps_the_sqlite_index_of_the_tool_files_copy_in_its_tmp(self):
        # modules/sessions/tool_files_sqlite_copy.go: SQLite maps the -shm file of the copy it opens.
        self.assertIn("map", granted(product_te(), "olivares_t", "olivares_engine_tmp_t", "file"))

    def test_the_engine_reads_the_filesystem_type_of_a_tools_release_directory(self):
        # cmd/olivares/internal/toolinstall/verified_identity_linux.go: fstatfs, so a kept verdict is only on a filesystem
        # whose change times user space cannot set. The mount probe also remounts its read-only bind there (SCOPE-04);
        # the engine mounts no disk file system.
        self.assertEqual(granted(product_te(), "olivares_t", "fs_t", "filesystem"), {"getattr", "remount"})


class OpenCodeWalk(unittest.TestCase):
    """OpenCode opens each directory above its program at start. Those above the tools folder stay refused, as
    denied.tsv says, and leave no AVC; the tools folder and the folders of the programs in it a tool may list
    (TOOL-185: Qwen Code lists its own bundled folders), so no refusal there is hidden."""

    def test_each_directory_above_the_program_is_refused_without_an_avc(self):
        te = product_te()
        for target in ("var_t", "var_lib_t", "olivares_var_lib_t"):
            with self.subTest(target=target):
                self.assertIn("dontaudit olivares_tool_t %s:dir read;" % target, te)
                self.assertNotIn("read", granted(te, "olivares_tool_t", target, "dir"))
        self.assertEqual(granted(te, "olivares_tool_t", "olivares_tool_exec_t", "dir") & {"open", "read"}, {"open", "read"})
        self.assertNotIn("dontaudit olivares_tool_t olivares_tool_exec_t:dir", te)


class ToolHomeHelper(unittest.TestCase):
    """OpenCode runs its downloaded pty helper from its profile home (TOOL-186, TOOL-187). It runs there in place, in
    the tool's own domain: no domain enters through a home type, and no type transition leaves olivares_tool_t
    through one, so the helper holds no right the tool does not."""

    HOMES = ("olivares_tool_home_t", "olivares_person_tool_home_t")

    def test_the_tool_runs_a_helper_in_its_home_in_place_and_nothing_hides_a_refusal_there(self):
        te = product_te()
        for home in self.HOMES:
            with self.subTest(home=home):
                self.assertTrue({"execute", "execute_no_trans"} <= granted(te, "olivares_tool_t", home, "file"))
                self.assertNotIn("dontaudit olivares_tool_t %s:file" % home, te)

    def test_no_domain_enters_through_a_home_type_and_no_transition_leaves_the_tool_through_one(self):
        te = product_te()
        for home in self.HOMES:
            with self.subTest(home=home):
                self.assertIsNone(re.search(r"^allow \S+ %s:file \{?[^};]*\bentrypoint\b" % home, te, re.MULTILINE))
                self.assertIsNone(re.search(r"^type_transition \S+ %s:process " % home, te, re.MULTILINE))
        # The domains a tool may enter are the command domain and the in-container hook, each through its own
        # entry types only; denied.tsv holds the same for the installed policy (N-CMD-HOME-ENTRY, N-CHOOK-HOME-ENTRY).
        entered = {m.group(1) for m in re.finditer(r"^allow olivares_tool_t (\S+):process \{?[^};]*\btransition\b", te, re.MULTILINE)}
        self.assertEqual(entered, {"olivares_cmd_t", "olivares_container_hook_t"})
        held = {(r["source"], r["target"], r["class"], r["perm"])
                for r in compare_rules.read_denied(os.path.join(HERE, "denied.tsv"))}
        for domain in sorted(entered | {"olivares_tool_t"}):
            for home in self.HOMES:
                with self.subTest(domain=domain, home=home):
                    self.assertIn((domain, home, "file", "entrypoint"), held)




class InstalledServer(unittest.TestCase):
    """Accesses boot-check found refused on a Server installed from its ISO (no-selinux-denial, person-terminal-no-avc):
    each gets one narrow rule, or stays refused without an AVC."""

    def test_my_files_is_a_registered_folder_by_type(self):
        # A person's own folder (<data>/files, personal_folder.go) had the data directory's type, which the terminal
        # cannot list: its find was refused reading its own folder.
        row = context("/var/lib/olivares/files(/.*)?")
        self.assertIsNotNone(row)
        self.assertEqual(row["type"], context("/var/lib/olivares/workspaces(/.*)?")["type"])
        self.assertIn('type_transition olivares_t olivares_var_lib_t:dir olivares_workspace_t "files";', product_te())

    def test_the_terminal_runs_its_login_profile(self):
        te = product_te()
        self.assertEqual(granted(te, "olivares_terminal_t", "devpts_t", "dir"), {"getattr", "search"})
        self.assertEqual(granted(te, "olivares_terminal_t", "fs_t", "filesystem"), {"getattr"})
        self.assertEqual(granted(te, "olivares_terminal_t", "hostname_exec_t", "file"),
                         {"execute", "execute_no_trans", "getattr", "map", "open", "read"})
        # hostnamectl's look for systemd stays refused, without an AVC: the profile then asks hostname.
        self.assertNotIn("olivares_terminal_t init_var_run_t", " ".join(l for l in te.splitlines() if l.startswith("allow")))
        self.assertIn("dontaudit olivares_terminal_t init_var_run_t:dir search;", te)

    def test_the_engine_stats_the_programs_its_path_links_lead_to_and_nothing_more(self):
        te = product_te()
        self.assertEqual(granted(te, "olivares_t", "exec_type", "file"), {"getattr"})

    def test_first_boot_bounds_its_route_read_with_a_receive_timeout(self):
        access, contexts, expected = tables()
        te = generate.modules(access, contexts, expected)["olivares_appliance"].te()
        self.assertIn("setopt", granted(te, "olivares_firstboot_t", "self", "netlink_route_socket") |
                      granted(te, "olivares_firstboot_t", "olivares_firstboot_t", "netlink_route_socket"))

    def test_a_confined_tool_stats_and_reads_passwd_without_writing_or_reading_shadow(self):
        te = product_te()
        self.assertEqual(granted(te, "olivares_tool_t", "passwd_file_t", "file"), {"getattr", "open", "read"})
        self.assertEqual(granted(te, "olivares_tool_t", "shadow_t", "file"), set())

    def test_the_engine_passes_through_var_t_ancestors_without_listing_them(self):
        # Skills pack workspace snapshot imports traverse /var and /srv (var_t) with O_PATH + fstat
        # (PROD-86), while N-ENGINE-VAR-LIST keeps var_t:dir read strictly refused.
        te = product_te()
        self.assertEqual(granted(te, "olivares_t", "var_t", "dir"), {"getattr", "search"})
        self.assertNotIn("read", granted(te, "olivares_t", "var_t", "dir"))
        self.assertNotIn("open", granted(te, "olivares_t", "var_t", "dir"))

    def test_network_folder_filesystem_statfs_is_narrowly_allowed(self):
        # NFS/SMB registered folders mounted with context=olivares_workspace_t (olivares netfolder)
        # or on an nfs_t superblock permit statfs (filesystem:getattr) only, with no mount or nfs_t file access.
        te = product_te()
        for domain in ("olivares_t", "olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t"):
            with self.subTest(target="olivares_workspace_t", domain=domain):
                self.assertEqual(granted(te, domain, "olivares_workspace_t", "filesystem"), {"getattr"})
        for domain in ("olivares_t", "olivares_tool_t", "olivares_cmd_t"):
            with self.subTest(target="nfs_t", domain=domain):
                self.assertEqual(granted(te, domain, "nfs_t", "filesystem"), {"getattr"})
                self.assertEqual(granted(te, domain, "nfs_t", "file"), set())
                self.assertEqual(granted(te, domain, "nfs_t", "dir"), set())


if __name__ == "__main__":
    unittest.main()
