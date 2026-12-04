# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""A container session's folder check on the enforcing Server appliance: the container's first process is the engine's
own program, started in the relay domain; it stats each mounted folder and its own directory, and enters the tool's
domain by its exec of the tool only when every one is what the engine checked. runc never starts the tool directly."""
import os
import unittest

import generate

HERE = os.path.dirname(os.path.abspath(__file__))
RELAY, TOOL, RUNTIME = "olivares_container_relay_t", "olivares_tool_t", "container_runtime_t"


def tables():
    access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
    contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
    denied = generate.read_table(os.path.join(HERE, "denied.tsv"), ("id", "source", "target", "class", "perm",
                                                                    "allowed_when", "reason"))
    manifest = generate.read_table(os.path.join(HERE, "manifest.tsv"), ("id", "source", "domain", "path", "class",
                                                                        "perms", "expected_label", "label_basis",
                                                                        "rows", "kind", "reason"))
    return access, contexts, denied, manifest


def allowed(access, source, target, cls):
    return {p for r in access if (r["kind"], r["source"], r["target"], r["class"], r["condition"]) ==
            ("allow", source, target, cls, "") for p in r["perms"].split()}


class ContainerFolderCheck(unittest.TestCase):
    def test_the_check_stats_every_folder_it_compares_and_its_own_directory(self):
        access, _, _, _ = tables()
        # The folder, its read-only folders and guarded Git folders keep the workspace's label (NoRelabel); a folder
        # without an Olivares label is mounted with the container's (z). The walk reaches nested mounts.
        self.assertLessEqual({"getattr", "search"}, allowed(access, RELAY, "olivares_workspace_t", "dir"))
        self.assertIn("getattr", allowed(access, RELAY, "olivares_workspace_t", "file"))
        self.assertLessEqual({"getattr", "search"}, allowed(access, RELAY, "container_file_t", "dir"))
        self.assertIn("getattr", allowed(access, RELAY, "container_file_t", "file"))
        # The control: the check's own directory, the engine's scratch, where it also reaches the engine's socket.
        self.assertLessEqual({"getattr", "search"}, allowed(access, RELAY, "olivares_engine_tmp_t", "dir"))
        self.assertIn("connectto", allowed(access, RELAY, "olivares_t", "unix_stream_socket"))

    def test_the_check_reads_no_folder(self):
        access, _, _, _ = tables()
        for cls in ("dir", "file", "lnk_file"):
            with self.subTest(cls=cls):
                self.assertLessEqual(allowed(access, RELAY, "olivares_workspace_t", cls), {"getattr", "search"})

    def test_runc_never_starts_a_container_in_the_tools_domain(self):
        access, _, denied, manifest = tables()
        for cls in ("process", "process2"):
            with self.subTest(cls=cls):
                self.assertEqual(allowed(access, RUNTIME, TOOL, cls) & {"transition", "dyntransition", "nnp_transition",
                                                                         "nosuid_transition"}, set())
        self.assertEqual([r["id"] for r in access if r["kind"] == "type_transition" and r["source"] == RUNTIME and
                          r["perms"].split(" ", 1)[0] == TOOL], [])
        refusal = [d["id"] for d in denied if (d["source"], d["target"], d["class"], d["perm"]) ==
                   (RUNTIME, TOOL, "process", "transition")]
        self.assertEqual(len(refusal), 1)
        self.assertTrue(any(m["kind"] == "deny" and m["rows"] == refusal[0] for m in manifest))
        # The tool's domain is entered from a container only by the relay's exec of the tool.
        self.assertEqual(allowed(access, RELAY, TOOL, "process"), {"transition"})

    def test_every_grant_of_the_check_is_in_the_manifest(self):
        access, _, _, manifest = tables()
        granted = {rid for m in manifest if m["kind"] == "grant" for rid in m["rows"].split(";")}
        for target, cls in (("olivares_workspace_t", "dir"), ("olivares_workspace_t", "file"),
                            ("container_file_t", "dir"), ("olivares_engine_tmp_t", "dir")):
            rows = [r["id"] for r in access if (r["kind"], r["source"], r["target"], r["class"]) ==
                    ("allow", RELAY, target, cls) and "getattr" in r["perms"].split()]
            with self.subTest(target=target, cls=cls):
                self.assertTrue(rows)
                self.assertTrue(set(rows) & granted, rows)

    def test_the_checks_directory_keeps_the_engines_scratch_label(self):
        _, contexts, _, _ = tables()
        scratch = [c for c in contexts if c["type"] == "olivares_engine_tmp_t" and c["path"].startswith("/tmp/")]
        self.assertEqual(len(scratch), 1)
        self.assertIn("olivares-folders", scratch[0]["path"])


if __name__ == "__main__":
    unittest.main()
