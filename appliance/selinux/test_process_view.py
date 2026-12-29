# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""A session's private view of processes on the enforcing Server appliance: on a server of two or more people the
engine's process that starts a session mounts a /proc, a tmpfs and a devpts of the session's own, in namespaces of
its own. A session on the host's network gets a /tmp and a root of the children's TMPDIRs of its own too: an empty
tmpfs over each, with what its launch hands it bound back at its own path. The policy allows the engine those mounts
and nothing wider, and no domain a session runs in mounts."""
import os
import unittest

import generate

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = "olivares_t"
# The filesystems of the view: /proc, /dev/shm and /dev/pts.
VIEW = ("proc_t", "tmpfs_t", "devpts_t")
# The directories a session on the host's network gets an empty one of its own over: /tmp and the root of the
# confined children's TMPDIRs (/var/lib/olivares/tool-tmp).
TEMP = ("tmp_t", "olivares_tmp_t")
# What changes a mounted filesystem or relabels one. The view asks for none of them.
BEYOND = {"remount", "unmount", "relabelfrom", "relabelto", "quotamod", "quotaget", "associate"}
SESSION_DOMAINS = ("olivares_tool_t", "olivares_cmd_t", "olivares_engine_cmd_t", "olivares_terminal_t", "olivares_hook_t")


def tables():
    access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
    denied = generate.read_table(os.path.join(HERE, "denied.tsv"), ("id", "source", "target", "class", "perm"))
    return access, denied


def allows(access, source):
    return [(r["target"], r["class"], set(r["perms"].split())) for r in access
            if r["kind"] == "allow" and r["source"] == source]


class ProcessView(unittest.TestCase):
    def test_the_engine_mounts_the_three_filesystems_of_a_sessions_view(self):
        access, _ = tables()
        held = allows(access, ENGINE)
        for target in VIEW:
            with self.subTest(filesystem=target):
                self.assertTrue(any(t == target and c == "filesystem" and "mount" in p for t, c, p in held),
                                f"the engine may not mount {target}: no session starts on a server of two people")
                self.assertTrue(any(t == target and c == "dir" and "mounton" in p for t, c, p in held),
                                f"the engine may not mount over a {target} directory")

    def test_the_engine_mounts_nothing_wider(self):
        access, _ = tables()
        held = allows(access, ENGINE)
        self.assertEqual(sorted(t for t, c, p in held if c == "filesystem" and "mount" in p), sorted(VIEW))
        # Four exceptions: (1) the mount probe makes its bind read-only with a bind remount, the engine unit's system call
        # filter refusing mount_setattr, and SELinux checks remount on the file system of the engine's /tmp (SCOPE-04).
        # The engine holds CAP_SYS_ADMIN only in a user namespace of its own, so it changes no mount of the host. A /tmp
        # on a tmpfs is tmpfs_t (SCOPE-09). (2) mountOwnTemp mounts each launch's private bounded /tmp and /var/tmp tmpfs
        # with rootcontext=olivares_tmp_t, which checks relabelfrom on tmpfs_t:filesystem only (PTMP-10). (3) A confined child's mounts are remounted read-only
        # but for what it may write, whatever file system the host has there (SCOPE-20, filesystem_type; SCOPE-26, file_type, for one mounted with context=).
        # (4) The tmpfs that covers a child's TMPDIR while its copies of programs are made is unmounted before the child starts (SCOPE-28).
        self.assertEqual(sorted((t, sorted(p & BEYOND)) for t, c, p in held if c == "filesystem" and p & BEYOND),
                         [("file_type", ["remount"]), ("filesystem_type", ["remount"]), ("fs_t", ["remount"]), ("tmpfs_t", ["relabelfrom"]), ("tmpfs_t", ["remount"]), ("tmpfs_t", ["unmount"])])
        # The rule on an attribute holds for every file system in it: each one the engine is refused is left out of it.
        left_out = [(d["id"], r["target"]) for d in tables()[1] for r in access
                    if (r["kind"], r["source"], r["class"]) == ("allow", d["source"], d["class"]) and
                    d["class"] == "filesystem" and r["target"] in generate.EXTERNAL_ATTRIBUTES and
                    set(d["perm"].split()) & set(r["perms"].split()) and
                    f" -{d['target']} " in generate.target_expression(r["target"], r["source"])]
        self.assertEqual(left_out, [("N-PVIEW-REMOUNT", "filesystem_type"), ("N-PVIEW-REMOUNT", "file_type")])
        # Over the root for the propagation change, over the three directories, over /dev/ptmx and over a
        # pty's own name in the session's devpts instance; over /tmp and the root of the children's TMPDIRs, and over
        # a file it made in the session's own tmpfs to bind a kept file back on; over the engine user's runtime
        # directory, which every confined child's mount layer covers (SCOPE-02), over the mount probe's own
        # directory in the engine's scratch (SCOPE-03), over /etc/ssh/ssh_config.d to cover root-owned SSH
        # client drop-ins with child-owned copies (SCOPE-11), over /var/lib/olivares/files to isolate
        # personal folders (SCOPE-14), over a repository's configuration files to keep them read-only (SCOPE-15),
        # over the persons folder to give a session its launcher's own profile home alone (SCOPE-16), and over the
        # folders of tool homes and of the sessions' HOMEs to give a child its own home alone (PHOME-03, PHOME-06), and
        # over a shared profile's HOME an administrator named, of the data directory's type (SCOPE-17), and over each home the child writes, which stays
        # writable where the rest is read-only, and the files of a session's private HOME (SCOPE-21 to SCOPE-25), over the
        # folder of a model server, which stays writable for that server in the same way (MSRV-11), and over
        # systemd's runtime folder, to give a child the resolver's folder alone (SCOPE-27).
        self.assertEqual(sorted((t, c) for t, c, p in held if "mounton" in p),
                         sorted([("root_t", "dir"), ("ptmx_t", "chr_file"), ("devpts_t", "chr_file")] +
                                [(t, "dir") for t in VIEW] + [(t, "dir") for t in TEMP] + [("tmpfs_t", "file")] +
                                [("user_tmp_t", "dir"), ("olivares_engine_tmp_t", "dir"), ("etc_t", "dir"),
                                 ("olivares_workspace_t", "dir"), ("olivares_workspace_t", "file"),
                                 ("olivares_person_dir_t", "dir"), ("olivares_tool_homes_t", "dir"),
                                 ("olivares_skill_homes_t", "dir"), ("olivares_var_lib_t", "dir"),
                                 ("olivares_tool_home_t", "dir"), ("olivares_person_tool_home_t", "dir"),
                                 ("olivares_person_home_t", "dir"),
                                 ("olivares_skill_home_t", "dir"), ("olivares_skill_home_t", "file"),
                                 ("olivares_model_server_var_lib_t", "dir"),
                                 ("olivares_tool_exec_t", "file"), ("bin_t", "file"), ("init_var_run_t", "dir")]))

    def test_the_engine_gives_a_session_its_own_temporary_directories(self):
        access, _ = tables()
        held = allows(access, ENGINE)
        for target in TEMP:
            with self.subTest(directory=target):
                self.assertTrue(any(t == target and c == "dir" and "mounton" in p for t, c, p in held),
                                f"the engine may not cover {target}: a session on the host's network does not start "
                                "on a server of two people")
        # The mount points of what it binds back are made in the session's own tmpfs, never in the host's.
        self.assertTrue(any(t == "tmpfs_t" and c == "dir" and {"add_name", "create", "search", "write"} <= p
                            for t, c, p in held), "the engine may not make a directory in the session's own tmpfs")
        self.assertTrue(any(t == "tmpfs_t" and c == "file" and {"create", "mounton"} <= p for t, c, p in held),
                        "the engine may not make a kept file's mount point in the session's own tmpfs")
        for target in TEMP:
            with self.subTest(directory=target, wider=True):
                self.assertFalse(any(t == target and c == "filesystem" for t, c, p in held if "mount" in p),
                                 f"the engine mounts a filesystem of {target}: only a tmpfs goes over it")

    def test_a_session_walks_through_its_own_tmpfs_to_its_tmpdir(self):
        # The root of the children's TMPDIRs is covered by a tmpfs of the session's own (tmpfs_t), and a session's
        # TMPDIR and a HOME-less child's HOME keep their real path below it: every domain a session runs in looks
        # its way through that tmpfs's root (search) and reads what it is (getattr), but neither lists it nor
        # writes it, so the cover stays closed.
        access, _ = tables()
        for domain in SESSION_DOMAINS:
            held = [p for t, c, p in allows(access, domain) if t == "tmpfs_t" and c == "dir"]
            with self.subTest(domain=domain):
                self.assertTrue(any({"getattr", "search"} <= p for p in held),
                                f"{domain} may not search the tmpfs over /var/lib/olivares/tool-tmp: its own TMPDIR "
                                "is unreachable on a server of two people")
                self.assertEqual(set().union(*held) - {"getattr", "search"}, set(),
                                 f"{domain} may read or write a tmpfs directory: the cover's listing would be open")
            fs_held = [p for t, c, p in allows(access, domain) if t == "tmpfs_t" and c == "filesystem"]
            with self.subTest(domain=domain, filesystem="tmpfs_t"):
                self.assertEqual(set().union(*fs_held) if fs_held else set(), {"getattr"},
                                 f"{domain} must hold getattr only on tmpfs_t:filesystem for df/statfs on its own /tmp")

    def test_no_domain_of_a_session_mounts(self):
        access, _ = tables()
        for domain in SESSION_DOMAINS:
            for target, cls, perms in allows(access, domain):
                with self.subTest(domain=domain, target=target, cls=cls):
                    self.assertFalse(perms & {"mounton"}, f"{domain} mounts over {target}:{cls}")
                    if cls == "filesystem":
                        self.assertFalse(perms & ({"mount"} | BEYOND), f"{domain} mounts or changes {target}")

    def test_the_refusals_are_measured_on_the_installed_policy(self):
        _, denied = tables()
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in denied}
        for row in [("olivares_tool_t", "proc_t", "filesystem", "mount"), ("olivares_cmd_t", "proc_t", "filesystem", "mount"),
                    ("olivares_terminal_t", "proc_t", "filesystem", "mount"), (ENGINE, "proc_t", "filesystem", "remount"),
                    (ENGINE, "fs_t", "filesystem", "mount")]:
            with self.subTest(row=row):
                self.assertIn(row, refused)


if __name__ == "__main__":
    unittest.main()
