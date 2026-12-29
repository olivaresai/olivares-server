# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The folders of people's homes in the data directory. <data>/profile-homes keeps one HOME per provider profile on a
person's own key (or on the server's own login), beside each other; <data>/tool-logins one folder per tenant's own logins
of the tools; <data>/session-skill-homes one private HOME per session. Until it had a type of its own, every home and the folder above them had the type
where a tool keeps its state, so the tool domain could look up, stat and read every person's home there: only a session's
Landlock grants stood between two people (measured on AlmaLinux 10.2, enforcing: runcon into olivares_tool_t read another
person's .credentials.json). The folder now has its own type, which no tool, command, terminal, hook or Git domain may
search: a confined child reaches its own home only through the engine's cover of the folder in its mount namespace (a
tmpfs holding that one home, modules/sessions/persons_cover.go), as with the persons folder. The homes keep their type, so
nothing a tool does in its own home changes, and the package's own relabel at the upgrade gives a folder 1.0.0 and 1.0.1
made its new type. The same holds for the two other folders.

Run: python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
"""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_dr_trees  # noqa: E402

ENGINE = "olivares_t"
TOOL_HOMES, TOOL_HOME = "olivares_tool_homes_t", "olivares_tool_home_t"
SKILL_HOMES, SKILL_HOME = "olivares_skill_homes_t", "olivares_skill_home_t"
# Each folder of people's homes in the data directory, its type, and the type of the homes in it.
FOLDERS = {"profile-homes": (TOOL_HOMES, TOOL_HOME), "tool-logins": (TOOL_HOMES, TOOL_HOME),
           "session-skill-homes": (SKILL_HOMES, SKILL_HOME)}
# Every domain a person's program runs in, the engine's own commands and its Git, and the backup's child of the
# accounts tree: none may look into those folders.
CLOSED = ("olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t", "olivares_hook_t", "olivares_container_hook_t",
          "olivares_container_relay_t", "olivares_engine_cmd_t", "olivares_gitpub_t", "olivares_checkpoint_git_t",
          "olivares_pgbackup_t", "olivares_model_server_t", "olivares_dr_t")


class HomesFolders(unittest.TestCase):
    def setUp(self):
        self.te, self.allows, self.transitions = test_dr_trees.module()
        self.access, self.contexts, _, self.denied, self.manifest = test_dr_trees.tables()

    def held(self, source, target, cls):
        return test_dr_trees.held(self.allows, source, target, cls)

    def test_each_folder_has_its_own_type_and_the_homes_keep_theirs(self):
        for name, (folder, home) in FOLDERS.items():
            with self.subTest(folder=name):
                self.assertEqual(self.transitions.get((ENGINE, "olivares_var_lib_t", "dir", name)), folder)
                self.assertEqual(self.transitions.get((ENGINE, folder, "dir", "")), home)
                # The engine makes it, makes and retires the homes in it, lists and backs them up, and mounts the
                # cover of it.
                self.assertLessEqual({"add_name", "create", "getattr", "open", "read", "remove_name", "search", "write",
                                      "mounton"}, self.held(ENGINE, folder, "dir"))

    def test_the_engine_holds_on_each_folder_what_it_holds_on_the_homes_in_it(self):
        # The engine does in the folder the work it does in the homes: it makes and retires a home (a rename into
        # .retired), masks a session's values in the tool's files when the session ends (a lock, a rename of a masked
        # copy, the removal of its sidecars), backs the homes up, and a restore in place first renames the whole folder
        # aside (core/dr/trees.go PreserveDataTrees). A right it lacked on the folder's type would fail that work
        # under enforcement, so it holds there, for every class, at least what it holds on the homes' type.
        for name, (folder, home) in FOLDERS.items():
            for cls in ("dir", "file", "lnk_file"):
                with self.subTest(folder=name, cls=cls):
                    # The files bound read-only for a session (SCOPE-25) are its HOME's, none of the folder's own.
                    alone = {"mounton"} if cls == "file" else set()
                    self.assertLessEqual(self.held(ENGINE, home, cls) - alone, self.held(ENGINE, folder, cls))

    def test_no_persons_program_looks_into_the_folders(self):
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in self.denied}
        for folder in (TOOL_HOMES, SKILL_HOMES):
            for source in CLOSED:
                with self.subTest(folder=folder, source=source):
                    for cls in ("dir", "file", "lnk_file", "sock_file", "fifo_file"):
                        self.assertEqual(self.held(source, folder, cls), set())
            for source in ("olivares_tool_t", "olivares_cmd_t", "olivares_engine_cmd_t", "olivares_terminal_t",
                           "olivares_hook_t", "olivares_gitpub_t"):
                with self.subTest(refused=source, folder=folder):
                    self.assertIn((source, folder, "dir", "search"), refused)
            # Only the engine mounts over it.
            self.assertEqual({s for s, t, c, p in self.allows if t == folder and p == "mounton"}, {ENGINE})

    def test_the_file_contexts_name_the_folders_alone(self):
        for name, (folder, home) in FOLDERS.items():
            with self.subTest(folder=name):
                path = "/var/lib/olivares/" + name
                self.assertIn((path, "-d"), [(c["path"], c["file_type"]) for c in self.contexts if c["type"] == folder])
                # The homes and everything in them keep their type: an exact path is more specific than the
                # expression of the folder's tree, so the folder alone takes the new type.
                tree = next(c for c in self.contexts if c["path"] == path + "(/.*)?")
                self.assertEqual(tree["type"], home)
                regex = re.compile("^" + tree["path"] + "$")
                for inside in (path + "/one", path + "/one/.claude/.credentials.json", path + "/.retired/two"):
                    self.assertTrue(regex.match(inside), inside)

    def test_the_upgrade_relabels_the_folders_an_earlier_release_made(self):
        # The policy package's own post-transaction step relabels the data directory once the new module is in the
        # store: the folders 1.0.0 and 1.0.1 made with the homes' type take their own. No data moves, no path changes.
        for spec in (os.path.join(HERE, "olivares-selinux.spec"),
                     os.path.join(HERE, "..", "..", "packaging", "selinux", "olivares-selinux.spec")):
            with self.subTest(spec=spec):
                with open(spec, encoding="utf-8") as f:
                    text = f.read()
                start = text.index("\n%posttrans\n")
                posttrans = text[start:text.index("\n%posttrans -n", start)]
                self.assertRegex(posttrans, r"restorecon -R /var/lib/olivares\b")

    def test_every_grant_on_the_folders_has_its_manifest_entry(self):
        named = {m["rows"] for m in self.manifest}
        for row in ("PHOME-02", "PHOME-03", "PHOME-05", "PHOME-06", "PHOME-07", "PHOME-08", "PHOME-09"):
            self.assertIn(row, {r["id"] for r in self.access})
            self.assertIn(row, named)


if __name__ == "__main__":
    unittest.main()
