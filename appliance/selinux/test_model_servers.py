# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The llama.cpp or vLLM an administrator installed and the engine runs (olivares tool start). The server runs in a domain
of its own, olivares_model_server_t, which the engine's confine helper names for its exec of the program. It alone of the
engine's programs listens, and it alone reaches its folder, olivares_model_server_var_lib_t: its models, the libraries
vLLM compiles and loads, and the sockets between vLLM's processes, which ask for no key. The engine's command domain, where
the MCP stdio servers and a session's Git run, does neither, and nor does any domain of a session.

Run: python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
"""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_dr_trees  # noqa: E402
import test_manifest  # noqa: E402

ENGINE, ENGINE_CMD = "olivares_t", "olivares_engine_cmd_t"
SERVER, FOLDER = "olivares_model_server_t", "olivares_model_server_var_lib_t"
# The domains a session's programs, a person's terminal and the engine's own commands run in.
OTHERS = ("olivares_tool_t", "olivares_cmd_t", "olivares_terminal_t", ENGINE_CMD)
LISTEN = {"accept", "bind", "listen"}


class ModelServers(unittest.TestCase):
    def setUp(self):
        self.te, self.allows, self.transitions = test_dr_trees.module()
        self.access, self.contexts, _, denied, self.manifest = test_dr_trees.tables()
        self.denied = denied
        self.refused = {(d["source"], d["target"], d["class"], p) for d in denied if not d["allowed_when"]
                        for p in d["perm"].split()}

    def held(self, source, target, cls):
        return test_dr_trees.held(self.allows, source, target, cls)

    def test_the_engine_enters_the_domain_only_by_naming_it(self):
        self.assertEqual(self.held(ENGINE, SERVER, "process"),
                         {"transition", "noatsecure", "rlimitinh", "siginh", "sigkill", "signal"})
        self.assertEqual(self.held(ENGINE, SERVER, "process2"), {"nnp_transition"})
        entering = {s for s, t, c, p in self.allows if t == SERVER and c in ("process", "process2")
                    and p in ("transition", "dyntransition", "nnp_transition", "nosuid_transition")}
        self.assertEqual(entering, {ENGINE})
        # No type transition reaches it: a generic program the engine runs without naming it enters its command domain.
        self.assertEqual(sorted(k for k, new in self.transitions.items() if new == SERVER), [])
        self.assertEqual(self.transitions.get((ENGINE, "bin_t", "process", "")), ENGINE_CMD)
        self.assertRegex(self.te, rf"(?m)^role system_r types {SERVER};$")

    def test_each_server_has_its_folder_and_not_the_engines_record(self):
        """The kinds are the code's own (cmd/olivares/internal/agenttoolsapi/modelserver.go): each has a home and a TMPDIR
        in a folder of its own, and the engine keeps its record of who started it beside that folder."""
        path = os.path.join(test_manifest.TREE, "cmd", "olivares", "internal", "agenttoolsapi", "modelserver.go")
        with open(path, encoding="utf-8") as f:
            kinds = re.findall(r'kind: "([^"]+)", name: "[^"]+", program: "[^"]+", addr: "127\.0\.0\.1:0"', f.read())
        self.assertEqual(kinds, ["llama-cpp", "vllm"])
        for kind in kinds:
            self.assertEqual(self.transitions.get((ENGINE, "olivares_var_lib_t", "dir", kind)), FOLDER)
            for name, own in ((kind, True), (f"{kind}/home/.cache/model.gguf", True), (f"{kind}/tmp", True),
                              ("", False), (f"{kind}.json", False)):
                with self.subTest(name=name):
                    at = os.path.join("/var/lib/olivares/model-servers", name).rstrip("/")
                    label = test_manifest.label_of(self.contexts, at)
                    self.assertEqual(label, FOLDER if own else "olivares_var_lib_t")
                    self.assertEqual("write" in self.held(SERVER, label, "file"), own)
        # The engine makes the folders and binds each writable; it opens nothing a server wrote there.
        self.assertLessEqual({"add_name", "create", "getattr", "mounton", "search", "write"}, self.held(ENGINE, FOLDER, "dir"))
        self.assertEqual({(c, p) for s, t, c, p in self.allows if (s, t) == (ENGINE, FOLDER) and c != "dir"},
                         {("file", "getattr")})
        # The server loads what it compiles there and starts no program from there.
        self.assertIn("execute", self.held(SERVER, FOLDER, "file"))
        self.assertIn((SERVER, FOLDER, "file", "execute_no_trans"), self.refused)

    def test_no_other_domain_reaches_a_servers_folder_or_its_sockets(self):
        self.assertEqual({s for s, t, _, _ in self.allows if t == FOLDER}, {ENGINE, SERVER})
        self.assertEqual({s for s, t, c, _ in self.allows if t == SERVER}, {ENGINE, SERVER})
        self.assertEqual({(s, t) for s, t, c, p in self.allows if s == SERVER and p == "connectto"}, {(SERVER, SERVER)})
        for source in OTHERS:
            for access in ((FOLDER, "dir", "search"), (FOLDER, "file", "read"), (FOLDER, "file", "write"),
                           (FOLDER, "sock_file", "write"), (SERVER, "unix_stream_socket", "connectto"),
                           (SERVER, "process", "ptrace"), (SERVER, "process", "sigkill"), (SERVER, "file", "read")):
                with self.subTest(source=source, access=access):
                    self.assertIn((source, *access), self.refused)

    def test_an_engine_command_neither_listens_nor_makes_a_socket(self):
        """What a model server needs widened the engine's command domain once: every MCP stdio server and session Git could
        then listen on any address and connect to vLLM's sockets."""
        self.assertEqual(self.held(ENGINE_CMD, ENGINE_CMD, "tcp_socket") & LISTEN, set())
        self.assertEqual(self.held(ENGINE_CMD, "node_t", "tcp_socket"), set())
        self.assertEqual(self.held(ENGINE_CMD, "olivares_tmp_t", "sock_file"), set())
        self.assertEqual(self.held(ENGINE_CMD, ENGINE_CMD, "unix_stream_socket"), set())
        self.assertIn((ENGINE_CMD, ENGINE_CMD, "tcp_socket", "listen"), self.refused)
        self.assertIn((ENGINE_CMD, "node_t", "tcp_socket", "node_bind"), self.refused)

    def test_a_server_listens_on_no_port_that_has_a_type(self):
        self.assertLessEqual(LISTEN, self.held(SERVER, SERVER, "tcp_socket"))
        self.assertEqual(self.held(SERVER, "node_t", "tcp_socket"), {"node_bind"})
        self.assertEqual({t for s, t, _, p in self.allows if s == SERVER and p == "name_bind"}, set())
        for port in ("olivares_console_port_t", "olivares_grpc_port_t", "olivares_node_port_t", "http_port_t",
                     "olivares_model_runtime_port_t", "unreserved_port_t"):
            with self.subTest(port=port):
                self.assertIn((SERVER, port, "tcp_socket", "name_bind"), self.refused)

    def test_a_server_reaches_no_session_and_nothing_of_the_engines(self):
        self.assertEqual({t for s, t, _, p in self.allows if s == SERVER and p == "name_connect"},
                         {"http_port_t", "ephemeral_port_t"})
        self.assertEqual({t for s, t, _, _ in self.allows if s == SERVER and t.startswith("olivares_")},
                         {SERVER, FOLDER, ENGINE, "olivares_var_lib_t"})
        self.assertEqual({(c, p) for s, t, c, p in self.allows if (s, t) == (SERVER, "olivares_var_lib_t")},
                         {("dir", "getattr"), ("dir", "search")})
        self.assertEqual({c for s, t, c, _ in self.allows if (s, t) == (SERVER, ENGINE)}, {"fifo_file"})
        for access in (("olivares_var_lib_t", "file", "read"), ("olivares_var_lib_t", "file", "write"),
                       ("olivares_workspace_t", "dir", "search"), ("olivares_tmp_t", "dir", "search"),
                       ("olivares_tool_home_t", "dir", "search"), ("olivares_backups_t", "dir", "search"),
                       ("postgresql_port_t", "tcp_socket", "name_connect"), (ENGINE, "process", "ptrace")):
            with self.subTest(access=access):
                self.assertIn((SERVER, *access), self.refused)

    def test_every_rule_of_the_domain_is_in_the_manifest(self):
        ids = [r["id"] for r in self.access if r["kind"] in ("allow", "role") and
               ({SERVER, FOLDER} & {r["source"], r["target"]})]
        self.assertTrue(ids)
        named = {rid for m in self.manifest if m["kind"] in ("grant", "role") for rid in m["rows"].split(";")}
        self.assertEqual(sorted(set(ids) - named), [])
        self.assertEqual(test_manifest.manifest_failures(self.manifest, self.access, self.denied), [])


if __name__ == "__main__":
    unittest.main()
