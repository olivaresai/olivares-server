# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""A person's terminal on the enforcing Server appliance: the engine's confine helper runs the shell in its own
domain, entered only by naming it for that exec, and the person's home has a type only that domain writes."""
import os
import unittest

import generate
import test_manifest

HERE = os.path.dirname(os.path.abspath(__file__))
TERMINAL, ENGINE = "olivares_terminal_t", "olivares_t"
# A backup packs the accounts tree, and a restore writes it back, in the backup trees' domain (test_dr_trees).
DR = "olivares_dr_t"
PERSONS, HOME, LAUNCHERS, GIT_TRUST = (
    "olivares_person_dir_t", "olivares_person_home_t", "olivares_person_launcher_t", "olivares_person_git_trust_t",
)
# Nginx Proxy Manager's admin listener, 127.0.0.1:81, protected by loopback alone. Nothing in the tree publishes it
# since the apps helper was removed; an upgraded host may still run the container that helper installed.
ADMIN_PORT = "olivares_app_admin_port_t"
# Permissions that add, change or remove what a directory or file holds.
WRITES = {"dir": {"add_name", "remove_name", "rename", "reparent", "rmdir", "write"},
          "file": {"append", "create", "link", "rename", "setattr", "unlink", "write"},
          "lnk_file": {"create", "link", "rename", "setattr", "unlink", "write"}}


def tables():
    access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
    contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
    denied = generate.read_table(os.path.join(HERE, "denied.tsv"), ("id", "source", "target", "class", "perm"))
    return access, contexts, denied


def allowed(access, source, target, cls):
    return {p for r in access if (r["kind"], r["source"], r["target"], r["class"]) == ("allow", source, target, cls)
            for p in r["perms"].split()}


class Terminal(unittest.TestCase):
    def test_the_helper_enters_the_terminal_domain_only_by_naming_it(self):
        access, _, _ = tables()
        self.assertIn("execute", allowed(access, ENGINE, "shell_exec_t", "file"))
        # Without the name the exec stays in the engine's domain, which may not run a shell in place.
        self.assertNotIn("execute_no_trans", allowed(access, ENGINE, "shell_exec_t", "file"))
        self.assertEqual([r["id"] for r in access if (r["kind"], r["source"], r["target"], r["class"]) ==
                          ("type_transition", ENGINE, "shell_exec_t", "process")], [])
        self.assertIn("setexec", allowed(access, ENGINE, ENGINE, "process"))
        self.assertEqual(allowed(access, ENGINE, TERMINAL, "process") & {"transition", "dyntransition"}, {"transition"})
        self.assertIn("nnp_transition", allowed(access, ENGINE, TERMINAL, "process2"))
        self.assertIn("entrypoint", allowed(access, TERMINAL, "shell_exec_t", "file"))
        self.assertTrue(any((r["kind"], r["source"], r["target"]) == ("role", "system_r", TERMINAL) for r in access))
        self.assertIn(TERMINAL, generate.GENERIC_DOMAINS)
        self.assertIn(TERMINAL, generate.ENGINE_TARGETS)
        # No other domain enters it, and it enters none.
        for r in access:
            perms = set(r["perms"].split())
            entering = r["class"] == "process2" or (r["class"] == "process" and {"transition", "dyntransition"} & perms)
            with self.subTest(row=r["id"]):
                if r["kind"] == "allow" and r["target"] == TERMINAL and entering:
                    self.assertEqual(r["source"], ENGINE)
                if r["kind"] == "allow" and r["source"] == TERMINAL and entering:
                    self.fail(f"{r['id']}: the terminal domain enters {r['target']}")
                if r["kind"] == "type_transition" and r["class"] == "process":
                    self.assertNotEqual(r["perms"].split(" ", 1)[0], TERMINAL)
                    self.assertNotEqual(r["source"], TERMINAL)

    def test_the_shell_has_its_pty_job_control_folder_and_tmpdir(self):
        access, _, _ = tables()
        self.assertLessEqual({"getattr", "ioctl", "open", "read", "write"}, allowed(access, ENGINE, "ptmx_t", "chr_file"))
        self.assertLessEqual({"getattr", "ioctl", "open", "read", "write"}, allowed(access, ENGINE, "devpts_t", "chr_file"))
        self.assertIn("search", allowed(access, ENGINE, "devpts_t", "dir"))
        # The shell uses the pty it inherits, and less, man and the git pager open it again as /dev/tty. Whenever
        # SELinux confines the engine, every terminal unconditionally requires a private devpts instance
        # (MountPrivatePts in modules/sessions/procrunner_confine.go) and fails closed without it, so no other
        # terminal's pty exists in its mount view.
        self.assertEqual({"append", "getattr", "ioctl", "open", "read", "write"},
                         allowed(access, TERMINAL, "devpts_t", "chr_file"))
        self.assertEqual(allowed(access, TERMINAL, "devpts_t", "dir"), {"getattr", "search"})
        self.assertIn("setpgid", allowed(access, TERMINAL, TERMINAL, "process"))
        self.assertLessEqual({"execute", "execute_no_trans"}, allowed(access, TERMINAL, "bin_t", "file"))
        self.assertLessEqual({"add_name", "create", "write"}, allowed(access, TERMINAL, "olivares_workspace_t", "dir"))
        self.assertLessEqual({"add_name", "create", "write"}, allowed(access, TERMINAL, "olivares_tmp_t", "dir"))
        self.assertLessEqual({"sigkill", "signal"}, allowed(access, ENGINE, TERMINAL, "process"))

    def test_the_persons_home_is_labelled_by_its_path_and_at_creation(self):
        access, contexts, _ = tables()
        labels = {c["path"]: c["type"] for c in contexts}
        self.assertEqual(labels.get(r"/var/lib/olivares/accounts/\.persons(/.*)?"), PERSONS)
        self.assertEqual(labels.get(r"/var/lib/olivares/accounts/\.persons/[^/]+/[^/]+/home(/.*)?"), HOME)
        named = {(r["target"], r["perms"]) for r in access
                 if (r["kind"], r["source"], r["class"]) == ("type_transition", ENGINE, "dir")}
        self.assertIn(("olivares_tool_home_t", f'{PERSONS} ".persons"'), named)
        self.assertIn((PERSONS, f'{HOME} "home"'), named)
        fc = generate.Module(access, contexts).fc()
        # The home's line comes after the persons' tree, so restorecon gives the home its own type.
        self.assertLess(fc.index(r"/var/lib/olivares/accounts/\.persons(/.*)?"),
                        fc.index(r"/var/lib/olivares/accounts/\.persons/[^/]+/[^/]+/home(/.*)?"))
        self.assertLess(fc.index("/var/lib/olivares/accounts(/.*)?"), fc.index(r"/var/lib/olivares/accounts/\.persons(/.*)?"))

    def test_only_the_terminal_writes_in_a_persons_home(self):
        access, _, _ = tables()
        for r in access:
            if r["kind"] != "allow" or r["target"] != HOME or r["class"] not in WRITES:
                continue
            with self.subTest(row=r["id"]):
                # Backup, restore and person-home retirement run in olivares_dr_t; olivares_t itself never lists,
                # reads, writes or unlinks inside any person's home.
                if r["source"] not in (TERMINAL, DR):
                    self.assertEqual(set(r["perms"].split()) & WRITES[r["class"]], set(),
                                     f"{r['source']} writes in a person's home")
        self.assertEqual(allowed(access, ENGINE, HOME, "dir"), {"create", "getattr", "mounton", "setattr"})
        self.assertEqual(allowed(access, ENGINE, HOME, "file"), set())
        self.assertEqual(allowed(access, ENGINE, HOME, "lnk_file"), set())
        self.assertLessEqual({"add_name", "create", "remove_name", "write"}, allowed(access, TERMINAL, HOME, "dir"))
        self.assertLessEqual({"append", "create", "open", "read", "write"}, allowed(access, TERMINAL, HOME, "file"))

    def test_the_engine_writes_the_launchers_beside_the_home_and_the_terminal_only_runs_them(self):
        # A private image run: the engine's open of a person's home for their own-login launchers was refused
        # (olivares_t read on olivares_person_home_t). The launchers are the engine's, in a folder of their own type
        # beside the home; the engine still writes nothing in the home, and the shell reads and runs them only.
        access, contexts, denied = tables()
        labels = {c["path"]: c["type"] for c in contexts}
        launchers = r"/var/lib/olivares/accounts/\.persons/[^/]+/[^/]+/own-logins(/.*)?"
        self.assertEqual(labels.get(launchers), LAUNCHERS)
        fc = generate.Module(access, contexts).fc()
        self.assertLess(fc.index(r"/var/lib/olivares/accounts/\.persons(/.*)?"), fc.index(launchers))
        named = {(r["target"], r["perms"]) for r in access
                 if (r["kind"], r["source"], r["class"]) == ("type_transition", ENGINE, "dir")}
        self.assertIn((PERSONS, f'{LAUNCHERS} "own-logins"'), named)
        self.assertEqual(allowed(access, ENGINE, HOME, "dir"), {"create", "getattr", "mounton", "setattr"})
        self.assertEqual(allowed(access, ENGINE, HOME, "file"), set())
        self.assertLessEqual({"add_name", "create", "remove_name", "write"}, allowed(access, ENGINE, LAUNCHERS, "dir"))
        self.assertLessEqual({"create", "setattr", "unlink", "write"}, allowed(access, ENGINE, LAUNCHERS, "file"))
        self.assertNotIn("execute", allowed(access, ENGINE, LAUNCHERS, "file"))
        self.assertEqual(allowed(access, TERMINAL, LAUNCHERS, "dir") & WRITES["dir"], set())
        self.assertEqual(allowed(access, TERMINAL, LAUNCHERS, "file") & WRITES["file"], set())
        self.assertLessEqual({"execute", "execute_no_trans", "open", "read"}, allowed(access, TERMINAL, LAUNCHERS, "file"))
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        self.assertLessEqual({(TERMINAL, LAUNCHERS, "file", "write"), (TERMINAL, LAUNCHERS, "dir", "add_name")}, refused)
        for r in access:
            with self.subTest(row=r["id"]):
                if r["kind"] == "allow" and r["target"] == LAUNCHERS:
                    self.assertIn(r["source"], (ENGINE, TERMINAL, DR))

    def test_the_engine_writes_git_trust_beside_the_home_and_the_terminal_only_reads_it(self):
        access, contexts, denied = tables()
        labels = {c["path"]: c["type"] for c in contexts}
        git_trust_root = r"/var/lib/olivares/accounts/\.git-trust(/.*)?"
        git_trust = r"/var/lib/olivares/accounts/\.git-trust/[^/]+/[^/]+/git-trust(/.*)?"
        self.assertEqual(labels.get(git_trust_root), PERSONS)
        self.assertEqual(labels.get(git_trust), GIT_TRUST)
        fc = generate.Module(access, contexts).fc()
        self.assertLess(fc.index(git_trust_root), fc.index(git_trust))
        named = {(r["target"], r["perms"]) for r in access
                 if (r["kind"], r["source"], r["class"]) == ("type_transition", ENGINE, "dir")}
        self.assertIn(("olivares_tool_home_t", f'{PERSONS} ".git-trust"'), named)
        self.assertIn((PERSONS, f'{GIT_TRUST} "git-trust"'), named)
        self.assertLessEqual({"add_name", "create", "remove_name", "write"}, allowed(access, ENGINE, GIT_TRUST, "dir"))
        self.assertLessEqual({"create", "open", "read", "rename", "setattr", "unlink", "write"},
                             allowed(access, ENGINE, GIT_TRUST, "file"))
        self.assertNotIn("execute", allowed(access, ENGINE, GIT_TRUST, "file"))
        self.assertEqual(allowed(access, TERMINAL, GIT_TRUST, "dir") & WRITES["dir"], set())
        self.assertEqual(allowed(access, TERMINAL, GIT_TRUST, "file") & WRITES["file"], set())
        self.assertEqual(allowed(access, TERMINAL, GIT_TRUST, "file"), {"getattr", "open", "read"})
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        self.assertLessEqual({(TERMINAL, GIT_TRUST, "file", "write"), (TERMINAL, GIT_TRUST, "dir", "add_name")}, refused)
        for r in access:
            with self.subTest(row=r["id"]):
                if r["kind"] == "allow" and r["target"] == GIT_TRUST:
                    self.assertIn(r["source"], (ENGINE, TERMINAL, DR))

    def test_readlines_tty_audit_stays_refused_without_an_avc(self):
        # A private image run, strace of the person's shell: socket(AF_NETLINK, SOCK_RAW, NETLINK_AUDIT) from readline's
        # _rl_audit_tty for each line it reads. The record needs CAP_AUDIT_WRITE, which the shell never holds; the socket
        # stays refused, and one dontaudit keeps the refusal out of the audit log.
        access, contexts, denied = tables()
        self.assertEqual(allowed(access, TERMINAL, TERMINAL, "netlink_audit_socket"), set())
        self.assertNotIn("audit_write", allowed(access, TERMINAL, TERMINAL, "capability"))
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        self.assertIn((TERMINAL, TERMINAL, "netlink_audit_socket", "create"), refused)
        expected = generate.read_table(os.path.join(HERE, "expected-denials.tsv"), generate.EXPECTED_COLUMNS)
        module = generate.Module(access, contexts, expected)
        self.assertIn("dontaudit %s self:netlink_audit_socket create;" % TERMINAL, module.te())

    def test_everyday_commands_run_in_the_terminal_and_the_tools_bash_and_refuse_by_design(self):
        # Measured on AlmaLinux 10.2 enforcing with the 1.0.0 policy: in a person's terminal and in a tool's Bash, ps
        # ended «fatal library error, reap», ssh-keygen and ip answered «command not found», less could not read keys,
        # and in the Bash hostname answered «command not found» (no getattr: bash stats it on the PATH first).
        access, contexts, denied = tables()
        runs = {"execute", "execute_no_trans", "getattr", "map", "open", "read"}
        for domain in (TERMINAL, "olivares_cmd_t"):
            with self.subTest(domain=domain):
                self.assertIn("read", allowed(access, domain, "proc_t", "dir"))
                self.assertLessEqual({"getattr", "open", "read"}, allowed(access, domain, "proc_t", "file"))
                self.assertIn("read", allowed(access, domain, "sysfs_t", "dir"))
                self.assertLessEqual({"getattr", "open", "read"}, allowed(access, domain, "sysfs_t", "file"))
                for program in ("ssh_keygen_exec_t", "ifconfig_exec_t", "hostname_exec_t"):
                    self.assertLessEqual(runs, allowed(access, domain, program, "file"), program)
                    self.assertNotIn("entrypoint", allowed(access, domain, program, "file"))
                # In place: never ssh_keygen_t, which reaches the host's keys, nor ifconfig_t, which changes the network.
                self.assertEqual([r["id"] for r in access if r["source"] == domain and r["class"] == "process" and
                                  r["kind"] in ("type_transition", "allow") and
                                  r["target"] in ("ssh_keygen_t", "ifconfig_t")], [])
                self.assertIn("setcap", allowed(access, domain, domain, "process"))
                # Copied SSH client drop-ins carry dedicated olivares_ssh_cover_t; generic tmpfs_t:file stays refused.
                self.assertEqual(allowed(access, domain, "olivares_ssh_cover_t", "file"), {"getattr", "open", "read"})
                self.assertEqual(allowed(access, domain, "olivares_ssh_cover_t", "file") & WRITES["file"], set())
                self.assertEqual(allowed(access, domain, "tmpfs_t", "file"), set())
                # ip gives its own answer: the shell holds no network capability and changes no route or address.
                self.assertEqual(allowed(access, domain, domain, "capability") & {"net_admin", "net_raw"}, set())
                self.assertNotIn("nlmsg_write", allowed(access, domain, domain, "netlink_route_socket"))
                # The engine's processes stay out of reach: their environment holds what the session must not see.
                for cls, perm in (("dir", "getattr"), ("file", "read")):
                    self.assertNotIn(perm, allowed(access, domain, ENGINE, cls))
        self.assertIn("associate", allowed(access, "olivares_ssh_cover_t", "tmpfs_t", "filesystem"))
        self.assertIn("setfscreate", allowed(access, ENGINE, ENGINE, "process"))
        self.assertEqual(allowed(access, ENGINE, "olivares_ssh_cover_t", "file"),
                         {"create", "getattr", "open", "write"})
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        self.assertLessEqual({(TERMINAL, ENGINE, "file", "read"), ("olivares_cmd_t", ENGINE, "file", "read"),
                              ("olivares_cmd_t", "olivares_tool_t", "file", "read"),
                              (TERMINAL, "initrc_var_run_t", "file", "read"),
                              ("olivares_cmd_t", "initrc_var_run_t", "file", "read"),
                              (TERMINAL, "tmpfs_t", "file", "read"),
                              ("olivares_cmd_t", "tmpfs_t", "file", "read"),
                              (TERMINAL, "olivares_ssh_cover_t", "file", "write"),
                              ("olivares_cmd_t", "olivares_ssh_cover_t", "file", "write"),
                              (TERMINAL, "hostname_etc_t", "file", "ioctl"),
                              ("olivares_cmd_t", "olivares_tool_t", "process", "signal")}, refused)
        self.assertNotIn("read", allowed(access, "olivares_cmd_t", "olivares_tool_t", "file"))
        self.assertEqual(allowed(access, "olivares_cmd_t", "olivares_tool_t", "process"), set())
        expected = generate.read_table(os.path.join(HERE, "expected-denials.tsv"), generate.EXPECTED_COLUMNS)
        te = generate.Module(access, contexts, expected).te()
        for rule in ("dontaudit olivares_terminal_t olivares_t:dir getattr;",
                     "dontaudit olivares_cmd_t olivares_tool_t:dir getattr;",
                     "dontaudit olivares_terminal_t initrc_var_run_t:file read;",
                     "dontaudit olivares_cmd_t init_var_run_t:dir search;",
                     "dontaudit olivares_terminal_t hostname_etc_t:file ioctl;"):
            self.assertIn(rule, te)
        # Measured on the 1.0.1 candidate: timeout in a tool's Bash was refused its process group, and less in the
        # terminal could not read /etc/hostname. The group holds the command domain's own processes; /etc/hostname is
        # read-only with ioctl refused (dontaudited for less's TCGETS probe).
        self.assertIn("setpgid", allowed(access, "olivares_cmd_t", "olivares_cmd_t", "process"))
        # rm -r, find and df in a tool's Bash read their file system's statistics, as in the terminal.
        self.assertIn("getattr", allowed(access, "olivares_cmd_t", "fs_t", "filesystem"))
        self.assertEqual(allowed(access, TERMINAL, "hostname_etc_t", "file"), {"getattr", "open", "read"})
        # git in a tool's Bash stats parent directories above its profile home without listing or reading credentials.
        self.assertEqual(allowed(access, "olivares_cmd_t", "olivares_tool_home_t", "dir"), {"getattr", "search"})
        self.assertEqual(allowed(access, "olivares_cmd_t", "olivares_tool_home_t", "file"), set())
        # Claude Code stats /, writes .claude.json by link and rename, and signals its Bash children.
        self.assertIn("getattr", allowed(access, "olivares_tool_t", "fs_t", "filesystem"))
        self.assertIn("link", allowed(access, "olivares_tool_t", "olivares_tool_home_t", "file"))
        self.assertLessEqual({"sigkill", "signal", "signull"},
                             allowed(access, "olivares_tool_t", "olivares_cmd_t", "process"))
        # gitpublish fetchHeld stages its objects symlink to /proc/self/fd/3 and git follows it.
        self.assertEqual(allowed(access, ENGINE, "olivares_gitpublish_t", "lnk_file"),
                         {"create", "getattr", "unlink"})
        self.assertEqual(allowed(access, "olivares_gitpub_t", "olivares_gitpublish_t", "lnk_file"),
                         {"create", "getattr", "read", "unlink"})
        self.assertIn("use", allowed(access, "olivares_gitpub_t", ENGINE, "fd"))

    def test_the_tables_keep_the_terminal_and_the_other_domains_apart(self):
        access, _, denied = tables()
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        wanted = {(TERMINAL, "olivares_tool_home_t", "file", "read"),
                  (TERMINAL, "olivares_tool_home_t", "dir", "add_name"),
                  (TERMINAL, "olivares_tool_t", "process", "transition"),
                  (TERMINAL, "olivares_tool_exec_t", "file", "write"),
                  (TERMINAL, "olivares_tool_exec_t", "dir", "add_name"),
                  (TERMINAL, "olivares_tool_claude_exec_t", "file", "write"),
                  (TERMINAL, "olivares_tool_rg_exec_t", "file", "execute"),
                  (TERMINAL, "olivares_exec_t", "file", "execute"),
                  (TERMINAL, "olivares_var_lib_t", "file", "read"),
                  (TERMINAL, "olivares_etc_t", "file", "read"),
                  (TERMINAL, ENGINE, "unix_stream_socket", "connectto"),
                  (TERMINAL, TERMINAL, "tcp_socket", "listen"),
                  (TERMINAL, "olivares_console_port_t", "tcp_socket", "name_connect"),
                  (TERMINAL, ENGINE, "process", "signal"),
                  (TERMINAL, ENGINE, "process", "sigkill"),
                  (TERMINAL, ENGINE, "process", "ptrace"),
                  (TERMINAL, "olivares_var_lib_t", "file", "write"),
                  (TERMINAL, "olivares_var_lib_t", "file", "unlink"),
                  (TERMINAL, "olivares_var_lib_t", "dir", "read"),
                  (TERMINAL, "olivares_var_lib_t", "dir", "add_name"),
                  (ENGINE, HOME, "dir", "open"),
                  (ENGINE, HOME, "dir", "read"),
                  (ENGINE, HOME, "dir", "add_name"),
                  (ENGINE, HOME, "dir", "write"),
                  (ENGINE, HOME, "file", "write"),
                  (TERMINAL, "tmpfs_t", "file", "read"),
                  ("olivares_cmd_t", "tmpfs_t", "file", "read")}
        for domain in ("olivares_tool_t", "olivares_cmd_t", "olivares_engine_cmd_t", "olivares_hook_t", "olivares_gitpub_t"):
            wanted.add((domain, PERSONS, "dir", "search"))
        self.assertEqual(wanted - refused, set())
        for source, target, cls, perm in wanted:
            self.assertNotIn(perm, allowed(access, source, target, cls), f"{source} {target}:{cls} {perm}")

    def test_the_terminal_runs_the_managed_tools_in_place_and_changes_none(self):
        # Each managed tool a person may use is on their terminal's PATH, and the confine helper grants read and execute
        # on its release's bin and lib/<program> through Landlock. The terminal domain runs it in place: it never
        # enters the tool domain, whose rights reach the tools' logins, and it writes nothing in the tools tree.
        access, _, _ = tables()
        runs = {"execute", "execute_no_trans", "getattr", "map", "open", "read"}
        for program in ("olivares_tool_exec_t", "olivares_tool_claude_exec_t"):
            with self.subTest(program=program):
                self.assertLessEqual(runs, allowed(access, TERMINAL, program, "file"))
                self.assertEqual(allowed(access, TERMINAL, program, "file") & WRITES["file"], set())
                self.assertNotIn("entrypoint", allowed(access, TERMINAL, program, "file"))
                self.assertEqual([r["id"] for r in access if r["kind"] == "type_transition" and
                                  (r["source"], r["target"], r["class"]) == (TERMINAL, program, "process")], [])
        self.assertLessEqual({"getattr", "search"}, allowed(access, TERMINAL, "olivares_tool_exec_t", "dir"))
        self.assertEqual(allowed(access, TERMINAL, "olivares_tool_exec_t", "dir") & WRITES["dir"], set())
        self.assertEqual(allowed(access, TERMINAL, "olivares_tool_t", "process"), set())
        # The tools are JIT runtimes (Bun, V8), as in the tool domain.
        self.assertIn("execmem", allowed(access, TERMINAL, TERMINAL, "process"))
        self.assertIn("execmem", allowed(access, "olivares_tool_t", "olivares_tool_t", "process"))
        # The tools' logins, a probe's scratch and the ripgrep OpenCode's sessions run stay closed to the terminal.
        self.assertEqual(allowed(access, TERMINAL, "olivares_tool_home_t", "dir"), {"getattr", "search"})
        self.assertEqual(allowed(access, TERMINAL, "olivares_tool_home_t", "file"), set())
        self.assertEqual(allowed(access, TERMINAL, "olivares_tool_rg_exec_t", "file"), set())

    def test_the_terminal_reaches_out_for_the_persons_tools_and_resolves_names(self):
        # The person's AI tools sign in and call their vendor from the terminal (journey J7.5): an outbound HTTPS
        # client and a resolver, in the terminal domain only, each named in the manifest.
        access, _, denied = tables()
        self.assertLessEqual({"connect", "create", "getattr", "getopt", "read", "setopt", "shutdown", "write"},
                             allowed(access, TERMINAL, TERMINAL, "tcp_socket"))
        self.assertEqual(allowed(access, TERMINAL, "http_port_t", "tcp_socket"), {"name_connect"})
        self.assertLessEqual({"connect", "create", "getattr", "read", "setopt", "write"},
                             allowed(access, TERMINAL, TERMINAL, "udp_socket"))
        self.assertEqual(allowed(access, TERMINAL, "dns_port_t", "tcp_socket"), {"name_connect"})
        self.assertLessEqual({"bind", "create", "getattr", "nlmsg_read", "read", "write"},
                             allowed(access, TERMINAL, TERMINAL, "netlink_route_socket"))
        self.assertLessEqual({"getattr", "open", "read"}, allowed(access, TERMINAL, "net_conf_t", "file"))
        self.assertIn("read", allowed(access, TERMINAL, "net_conf_t", "lnk_file"))
        self.assertIn("search", allowed(access, TERMINAL, "var_run_t", "dir"))
        self.assertIn("search", allowed(access, TERMINAL, "NetworkManager_var_run_t", "dir"))
        self.assertLessEqual({"getattr", "open", "read", "search"}, allowed(access, TERMINAL, "cert_t", "dir"))
        self.assertLessEqual({"getattr", "open", "read"}, allowed(access, TERMINAL, "cert_t", "file"))
        self.assertIn("read", allowed(access, TERMINAL, "cert_t", "lnk_file"))
        manifest, rows, refused = test_manifest.repository()
        net = [r["id"] for r in rows if r["source"] == TERMINAL and (r["class"].endswith("socket") or r["target"] in
               ("cert_t", "net_conf_t", "var_run_t", "NetworkManager_var_run_t"))]
        held = {rid for m in manifest if m["kind"] == "grant" for rid in m["rows"].split(";")}
        self.assertEqual(sorted(set(net) - held), [])
        self.assertEqual(test_manifest.manifest_failures([m for m in manifest if m["domain"] == TERMINAL], rows,
                                                         refused), [])

    def test_the_terminals_network_is_outbound_only_and_reaches_no_server_service(self):
        access, _, denied = tables()
        # The network is the organisation's. Ports: any (port_type, SSH and an arbitrary high port included),
        # which the module writes less the Server's own services' labels: not the console, the gRPC API, Nginx Proxy
        # Manager's admin UI or a local model runtime, which a folder's terminal on the host's network would find on
        # the host's loopback.
        connects = {r["target"] for r in access if (r["kind"], r["source"], r["class"]) == ("allow", TERMINAL, "tcp_socket")
                    and "name_connect" in r["perms"].split()}
        self.assertEqual(connects, {"http_port_t", "dns_port_t", "port_type"})
        self.assertEqual(generate.target_expression("port_type"),
                         "{ port_type " + " ".join("-" + p for p in sorted(generate.SERVER_PORTS)) + " }")
        # The engine's database too: a local PostgreSQL listens on a postgresql_port_t port.
        self.assertEqual(set(generate.SERVER_PORTS), {"olivares_console_port_t", "olivares_grpc_port_t",
                                                      "olivares_model_runtime_port_t", "olivares_node_port_t",
                                                      ADMIN_PORT, "postgresql_port_t"})
        # No inbound: no bind of a port or an address, no listen or accept, on any socket.
        for r in access:
            if r["kind"] == "allow" and r["source"] == TERMINAL and r["class"].endswith("socket"):
                with self.subTest(row=r["id"]):
                    self.assertEqual(set(r["perms"].split()) & {"name_bind", "node_bind", "listen", "accept"}, set())
                    self.assertIn(r["class"], {"tcp_socket", "udp_socket", "netlink_route_socket"})
                    if r["class"] in ("tcp_socket", "udp_socket"):
                        self.assertNotIn("bind", r["perms"].split())
        self.assertNotIn("nlmsg_write", allowed(access, TERMINAL, TERMINAL, "netlink_route_socket"))
        self.assertEqual(allowed(access, TERMINAL, "cert_t", "file") & WRITES["file"], set())
        self.assertEqual(allowed(access, TERMINAL, "net_conf_t", "file") & WRITES["file"], set())
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        wanted = {(TERMINAL, TERMINAL, "tcp_socket", p) for p in ("bind", "listen", "accept")}
        wanted |= {(TERMINAL, "node_t", "tcp_socket", "node_bind"), (TERMINAL, "unreserved_port_t", "tcp_socket", "name_bind"),
                   (TERMINAL, TERMINAL, "udp_socket", "bind"), (TERMINAL, TERMINAL, "rawip_socket", "create"),
                   (TERMINAL, TERMINAL, "packet_socket", "create"),
                   (TERMINAL, TERMINAL, "netlink_route_socket", "nlmsg_write"),
                   (TERMINAL, "cert_t", "file", "write"), (TERMINAL, "net_conf_t", "file", "write")}
        wanted |= {(TERMINAL, port, "tcp_socket", "name_connect") for port in (
            "olivares_console_port_t", "olivares_grpc_port_t", "olivares_model_runtime_port_t", "olivares_node_port_t",
            ADMIN_PORT, "postgresql_port_t")}
        self.assertEqual(sorted(wanted - refused), [])
        for source, target, cls, perm in wanted:
            self.assertNotIn(perm, allowed(access, source, target, cls), f"{source} {target}:{cls} {perm}")

    def test_the_proxy_apps_loopback_admin_port_is_out_of_the_terminals_https(self):
        # The terminal shares the host's network, and its HTTPS is http_port_t, which the base policy gives 81 too: the
        # optional Nginx Proxy Manager keeps its admin UI on 127.0.0.1:81 with loopback as its only protection. 81 gets
        # its own type (semanage port -m, as 8443); what bound or reached 81 as http_port_t keeps it on the new type,
        # and the terminal is refused.
        access, contexts, denied = tables()
        rows = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS + ("base_rule",))
        port = [(c["type"], c["declare"], c["base_type"], c["base_rule"]) for c in rows
                if (c["path"], c["file_type"]) == ("tcp 81", "port")]
        self.assertEqual(port, [(ADMIN_PORT, "corenet_port", "http_port_t", "exact")])
        binders = {r["source"] for r in access if (r["kind"], r["target"], r["class"]) == ("allow", ADMIN_PORT, "tcp_socket")
                   and "name_bind" in r["perms"].split()}
        # Docker's proxy for the published port and NPM's own listener in its container; the apps helper's bind probe
        # went with the helper.
        self.assertEqual(binders, {"container_runtime_t", "container_t"})
        connectors = {r["source"] for r in access if (r["kind"], r["target"], r["class"]) == ("allow", ADMIN_PORT, "tcp_socket")
                      and "name_connect" in r["perms"].split()}
        # The operator's authenticated SSH forwarding and the app's own health check (in its container) reach it, as
        # they did on http_port_t; no person-driven domain does.
        self.assertEqual(connectors, {"sshd_session_t", "container_t"})
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        self.assertIn((TERMINAL, ADMIN_PORT, "tcp_socket", "name_connect"), refused)

    def test_git_over_ssh_in_a_tools_bash_resolves_the_host_and_sets_its_socket_options(self):
        # Git over SSH in a tool's Bash: ssh resolves the host from /etc/hosts or DNS, sets IP_TOS and reads its
        # connection's options, as in the terminal (ROUTE-16, ROUTE-17, ROUTE-31 to ROUTE-33). On the 1.0.1 candidate
        # it ended «Could not resolve hostname», then «connect to host … Permission denied». The resolver's
        # configuration stays read only for the commands, as for the terminal.
        access, _, denied = tables()
        cmd = "olivares_cmd_t"
        for target, cls in (("net_conf_t", "file"), ("net_conf_t", "lnk_file"), ("NetworkManager_var_run_t", "dir")):
            with self.subTest(target=target, cls=cls):
                self.assertEqual(allowed(access, cmd, target, cls), allowed(access, TERMINAL, target, cls))
        self.assertEqual(allowed(access, cmd, "net_conf_t", "file"), {"getattr", "open", "read"})
        self.assertLessEqual({"getopt", "setopt"}, allowed(access, cmd, cmd, "tcp_socket"))
        self.assertIn("setopt", allowed(access, cmd, cmd, "udp_socket"))
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        for perm in ("write", "append", "unlink"):
            with self.subTest(perm=perm):
                self.assertIn((cmd, "net_conf_t", "file", perm), refused)
                self.assertIn((TERMINAL, "net_conf_t", "file", perm), refused)

    def test_no_other_domain_gains_network_with_the_terminal(self):
        # The terminal's network is its own: the engine that starts it, the tools and every other domain keep exactly
        # the outbound network they had, but a session's commands, which reach the organisation's network over the
        # session's route (ROUTE-16, ROUTE-17).
        access, _, denied = tables()

        def holders(target, cls, perm):
            return {r["source"] for r in access if (r["kind"], r["target"], r["class"]) == ("allow", target, cls)
                    and perm in r["perms"].split()}

        # A llama.cpp or vLLM the engine runs downloads its model over https (MSRV-22).
        self.assertEqual(holders("http_port_t", "tcp_socket", "name_connect"),
                         {ENGINE, "olivares_gitpub_t", "olivares_tool_t", "olivares_model_server_t", TERMINAL})
        self.assertEqual(holders("dns_port_t", "tcp_socket", "name_connect"), {ENGINE, "olivares_gitpub_t", TERMINAL})
        self.assertEqual({r["source"] for r in access if r["kind"] == "allow" and r["class"] == "udp_socket"
                          and r["source"] == r["target"] and "create" in r["perms"].split()},
                         {ENGINE, "olivares_gitpub_t", "olivares_tool_t", TERMINAL, "olivares_cmd_t",
                          "olivares_engine_cmd_t", "olivares_pgbackup_t", "olivares_model_server_t"})
        # The engine command domain's UDP socket is the resolver's (ECMD-121), and so are the PostgreSQL client programs'
        # (PGBKP-17), for the engine's own backup, and a model server's (MSRV-23); the first two hold no port of the
        # terminal's.
        self.assertEqual(holders("http_port_t", "tcp_socket", "name_connect") & {"olivares_engine_cmd_t", "olivares_pgbackup_t"},
                         set())
        # The engine's outbound TCP is not the terminal's: it reaches every port type (PROD-78), because which hosts
        # and ports a server reaches is the organisation's network's to decide, and it binds only its own ports.
        engine = {(r["target"], r["condition"]) for r in access
                  if (r["kind"], r["source"], r["class"]) == ("allow", ENGINE, "tcp_socket") and "name_connect" in r["perms"].split()}
        self.assertIn(("port_type", ""), engine)
        self.assertEqual({p for r in access if (r["kind"], r["source"], r["target"]) == ("allow", ENGINE, "port_type")
                          for p in r["perms"].split()}, {"name_connect"})
        # The terminal reaches the organization's network on any port less the Server's own (ROUTE-19), as the engine
        # reaches every port type (PROD-78): neither is refused a high port or SSH, and the engine binds only its own.
        terminal = {(r["target"], r["condition"]) for r in access
                    if (r["kind"], r["source"], r["class"]) == ("allow", TERMINAL, "tcp_socket") and "name_connect" in r["perms"].split()}
        self.assertIn(("port_type", ""), terminal)
        refused = {(d["source"], d["target"], d["class"], p) for d in denied for p in d["perm"].split()}
        for port in ("unreserved_port_t", "ssh_port_t"):
            with self.subTest(port=port):
                self.assertNotIn((TERMINAL, port, "tcp_socket", "name_connect"), refused)
                self.assertNotIn((ENGINE, port, "tcp_socket", "name_connect"), refused)
        self.assertIn((ENGINE, "unreserved_port_t", "tcp_socket", "name_bind"), refused)

    def test_the_generator_refuses_another_way_into_the_terminal(self):
        access, contexts, _ = tables()
        for row, reason in (
                (["X-1", "type_transition", ENGINE, "shell_exec_t", "process", TERMINAL, "", "", "no"],
                 f"X-1: {TERMINAL} is entered only by olivares_t naming it for its next exec"),
                (["X-1", "allow", "olivares_tool_t", TERMINAL, "process", "transition", "", "", "no"],
                 f"X-1: {TERMINAL} is entered only by olivares_t naming it for its next exec"),
                (["X-1", "allow", TERMINAL, "olivares_cmd_t", "process", "transition", "", "", "no"],
                 f"X-1: {TERMINAL} enters no other domain"),
                (["X-1", "type_transition", ENGINE, "shell_exec_t", "process", "olivares_engine_cmd_t", "", "", "no"],
                 "X-1: olivares_t's exec of shell_exec_t enters only " + TERMINAL + ", by naming it"),
                (["X-1", "allow", ENGINE, "shell_exec_t", "file", "execute execute_no_trans", "", "", "no"],
                 "X-1: olivares_t may not execute shell_exec_t, a generic command type")):
            with self.subTest(reason=reason):
                extra = dict(zip(generate.ACCESS_COLUMNS, row))
                with self.assertRaises(generate.Refused) as refused:
                    generate.Module(access + [extra], contexts)
                self.assertIn(reason, refused.exception.reasons)


if __name__ == "__main__":
    unittest.main()
