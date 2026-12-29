# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The policy is two modules from one pair of tables. `olivares`, which the product's rpm pulls on any host with the
targeted policy, confines the engine, its sessions, the person's terminal, the tools and the product's data, and takes
over nothing the host owns: no other service's files, no port record of another type. `olivares_appliance`, which only
the Server installs beside it, holds what the appliance alone runs (first boot, return points, the host administrator,
the Cockpit and PAM helpers) and the appliance's own port and file records."""
import os
import re
import unittest

import generate

HERE = os.path.dirname(os.path.abspath(__file__))
PRODUCT, APPLIANCE = "olivares", "olivares_appliance"
# What the product's rpm installs, writes or lets a session write: the only paths `olivares` may label.
# /run/olivares is the product unit's own RuntimeDirectory= (the engine's runtime state, C126).
PRODUCT_PATHS = re.compile(
    r"^(/usr/bin/olivares|/usr/libexec/olivares-container-hook|/usr/lib/olivares/markitdown|/usr/lib/systemd/system/olivares\\\.service(\\\.d)?"
    r"|/usr/share/olivares-selinux|/etc/olivares|/run/olivares|/run/olivares-node|/var/lib/olivares|/var/lib/olivares-package|/var/lib/olivares-node|/tmp/|/mnt/olivares-backups)(\(|/|$|\\)")
# Objects of the host and its other services: never named by the product's module. The ssh client and its port
# (ssh_exec_t, ssh_port_t) are what a publication's git push over ssh uses, not the host's.
HOST_OBJECTS = re.compile(r"\b(sshd_\w+|ssh_home_t|ssh_keygen_(?!exec_t\b)\w+|cloud_init_t|cloud_\w+_t|cockpit_\w+"
                          r"|olivares_ssh_host_pub_t)\b")


def tables():
    access = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
    contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
    expected = generate.read_table(os.path.join(HERE, "expected-denials.tsv"), generate.EXPECTED_COLUMNS)
    return access, contexts, expected


def rules(te):
    """The policy statements of a module text: comments, require blocks and blank lines left out."""
    te = re.sub(r"(?ms)^gen_require\(`.*?^'\)", "", te)
    te = re.sub(r"(?ms)^\s*require\s*\{.*?\}\s*;?", "", te)
    return {line.strip() for line in te.splitlines()
            if line.strip() and not line.lstrip().startswith(("#", "policy_module", "gen_require", "')", "`"))}


def spec():
    with open(os.path.join(HERE, "olivares-selinux.spec"), encoding="utf-8") as f:
        return f.read()


def section(text, name):
    """The body of a spec section such as `%post` or `%postun -n olivares-appliance-selinux`."""
    m = re.search(r"(?m)^%s\s*$\n(.*?)(?=^%%[a-z]+\b|\Z)" % re.escape(name), text, re.S)
    return m.group(1) if m else ""


class Split(unittest.TestCase):
    def test_one_pair_of_tables_makes_both_modules_and_loses_nothing(self):
        access, contexts, expected = tables()
        modules = generate.modules(access, contexts, expected)
        self.assertEqual(set(modules), {PRODUCT, APPLIANCE})
        whole = generate.Module(access, contexts, expected)
        self.assertEqual(rules(modules[PRODUCT].te()) | rules(modules[APPLIANCE].te()), rules(whole.te()))
        self.assertEqual(set(modules[PRODUCT].fc().splitlines()) | set(modules[APPLIANCE].fc().splitlines()),
                         set(whole.fc().splitlines()))
        for row in access + contexts:
            with self.subTest(row=row["id"]):
                self.assertIn(row.get("module"), (PRODUCT, APPLIANCE))

    def test_the_products_module_labels_only_the_products_paths(self):
        access, contexts, expected = tables()
        fc = generate.modules(access, contexts, expected)[PRODUCT].fc()
        for line in fc.splitlines():
            if line.strip() and not line.startswith("#"):
                with self.subTest(line=line):
                    self.assertRegex(line.split()[0], PRODUCT_PATHS)

    def test_the_products_module_names_no_object_of_the_host_or_the_appliance(self):
        access, contexts, expected = tables()
        modules = generate.modules(access, contexts, expected)
        product = rules(modules[PRODUCT].te())
        appliance_types = {r["type"] for r in contexts if r["module"] == APPLIANCE and r["entry"] in ("module", "runtime")}
        for line in product:
            with self.subTest(rule=line):
                self.assertIsNone(HOST_OBJECTS.search(line))
                self.assertEqual({t for t in appliance_types if re.search(r"\b%s\b" % t, line)}, set())

    def test_the_products_module_lets_the_engine_read_the_account_files_on_every_host(self):
        # The engine names accounts and groups from the native account files wherever it runs: the local operator
        # token's owner (os/user reads /etc/passwd) and the owner and group of a workspace's files (/etc/group).
        # Measured on a plain rpm host (AlmaLinux 10.2, enforcing): with the grant only in the appliance's module, the
        # first administrator's setup left a refused read of /etc/passwd and a session's launch 24 of /etc/group.
        access, contexts, expected = tables()
        modules = generate.modules(access, contexts, expected)
        self.assertIn("allow olivares_t passwd_file_t:file { getattr open read };", rules(modules[PRODUCT].te()))

    def test_the_products_module_lets_the_engine_ask_whether_the_host_goes_down_on_every_host(self):
        # At a reboot systemd may end the sessions before it stops the engine, which then asks the system manager
        # (systemctl is-system-running, hostStopping in modules/sessions/session_scope_linux.go) and records them as
        # stopped by the restart. Measured on a plain rpm host (AlmaLinux 10.2, enforcing): with these rows only in the
        # appliance's module, Go's look for systemctl was refused, the engine never asked, and Codex sessions stayed ended.
        access, contexts, expected = tables()
        modules = generate.modules(access, contexts, expected)
        product, appliance = rules(modules[PRODUCT].te()), rules(modules[APPLIANCE].te())
        for rule in ("allow olivares_t systemd_systemctl_exec_t:file { execute execute_no_trans getattr map open read };",
                     "allow olivares_t init_t:dir search;",
                     "allow olivares_t init_t:lnk_file { getattr read };",
                     "allow olivares_t system_dbusd_var_run_t:dir search;",
                     "allow olivares_t system_dbusd_var_run_t:sock_file { getattr write };",
                     "allow olivares_t system_dbusd_t:unix_stream_socket connectto;",
                     "allow olivares_t system_dbusd_t:dbus send_msg;",
                     "allow system_dbusd_t olivares_t:dbus send_msg;",
                     "allow olivares_t init_t:dbus send_msg;",
                     "allow init_t olivares_t:dbus send_msg;",
                     "allow olivares_t init_t:system status;"):
            with self.subTest(rule=rule):
                self.assertIn(rule, product)
                self.assertNotIn(rule, appliance)

    def test_the_engine_reads_the_system_managers_state_and_controls_nothing(self):
        access, _, _ = tables()
        allowed = [r for r in access if r["kind"] == "allow"]
        self.assertEqual({p for r in allowed if (r["source"], r["target"], r["class"]) == ("olivares_t", "init_t", "system")
                          for p in r["perms"].split()}, {"status"})
        self.assertEqual({p for r in allowed if (r["source"], r["class"]) == ("olivares_t", "service")
                          for p in r["perms"].split()}, {"status"})
        # Of the product's domains the engine alone reaches the system bus.
        self.assertEqual({r["source"] for r in allowed if r["target"] == "system_dbusd_t" and r["module"] == PRODUCT},
                         {"olivares_t"})

    def test_the_products_package_adds_ports_and_never_takes_one(self):
        text = spec()
        post = section(text, "%post")
        self.assertNotRegex(post, r"port\s+-m\b")
        self.assertRegex(post, r"port\s+-a\b")
        # a port another type already holds is left to it, and the reason is said
        self.assertRegex(post, r"semanage port -l")
        self.assertRegex(post, r"already belongs to|is already recorded as")

    def test_the_local_model_boolean_lets_the_base_port_types_do_what_the_runtime_type_does(self):
        # A session on a local model runtime at 1234, 8000 or 8080 works on a host where those ports keep the base
        # policy's types (monopd_port_t, soundd_port_t, http_cache_port_t): every access the product's module grants
        # on olivares_model_runtime_port_t (the engine's and a tool's connection, the session network helper's listener
        # inside the session's namespace, the container relay's listener, a managed runtime's own listener) is granted
        # on each of those types under olivares_engine_connect_local_models, and the boolean grants nothing else.
        access, _, _ = tables()
        boolean = "olivares_engine_connect_local_models"
        bases = ("monopd_port_t", "soundd_port_t", "http_cache_port_t")
        runtime = {(r["source"], r["class"], p) for r in access
                   if r["kind"] == "allow" and r["module"] == PRODUCT and r["target"] == "olivares_model_runtime_port_t"
                   and not r["condition"] for p in r["perms"].split()}
        self.assertIn(("olivares_container_relay_t", "tcp_socket", "name_bind"), runtime)
        self.assertIn(("olivares_t", "tcp_socket", "name_bind"), runtime)
        granted = {(r["source"], r["target"], r["class"], p) for r in access
                   if r["kind"] == "allow" and r["condition"] == boolean for p in r["perms"].split()}
        self.assertEqual(granted, {(source, base, cls, perm) for source, cls, perm in runtime for base in bases})
        self.assertEqual({r["module"] for r in access if r["condition"] == boolean}, {PRODUCT})

    def test_erasing_the_products_package_leaves_the_host_as_it_was(self):
        postun = section(spec(), "%postun")
        self.assertRegex(postun, r'"\$1" -eq 0')
        self.assertRegex(postun, r"selinux_modules_uninstall|semodule\b.*-r\b")
        # Every local record of the module's types leaves, ports among them (test_spec.Erase runs the scriptlet).
        self.assertRegex(postun, r"semanage export\b")
        self.assertIn('{ print $1 " -d" key " " $NF }', postun)

    def test_the_appliance_package_comes_with_the_products(self):
        text = spec()
        self.assertRegex(text, r"(?m)^%package -n olivares-appliance-selinux\s*$")
        self.assertRegex(text, r"(?m)^Requires:\s+olivares-selinux\b")
        self.assertIn("port -m", section(text, "%post -n olivares-appliance-selinux"))

    def test_the_appliances_module_takes_the_products_types_from_it(self):
        access, contexts, expected = tables()
        modules = generate.modules(access, contexts, expected)
        te = modules[APPLIANCE].te()
        required = set(re.findall(r"(?m)^\ttype (\w+);$", te.split("gen_require(`", 1)[1].split("')", 1)[0]))
        self.assertLessEqual({"olivares_t", "olivares_var_lib_t", "olivares_console_port_t"}, required)
        self.assertEqual(required & modules[APPLIANCE].declared(), set())
        self.assertEqual(modules[PRODUCT].declared() & modules[APPLIANCE].declared(), set())
        self.assertIn("policy_module(olivares_appliance, %s)" % generate.MODULE_VERSION, te)

    def test_no_type_is_declared_by_both_modules(self):
        """semodule refuses the second module that declares a type the first already declares: each domain, the backup
        trees' one included, is declared by the module of the row that declares it."""
        access, contexts, expected = tables()
        modules = generate.modules(access, contexts, expected)
        declared = {name: set(re.findall(r"(?m)^type (\w+);$", module.te())) for name, module in modules.items()}
        self.assertIn("olivares_dr_t", declared[PRODUCT])
        self.assertEqual(declared[PRODUCT] & declared[APPLIANCE], set())

    def test_a_product_row_naming_an_appliance_type_is_refused(self):
        access, contexts, expected = tables()
        row = dict(next(r for r in access if r["id"] == "PROD-10"), id="X-01", target="olivares_firstboot_t",
                   **{"class": "process", "perms": "signal"})
        with self.assertRaises(generate.Refused) as refused:
            generate.modules(access + [row], contexts, expected)
        self.assertIn("X-01: olivares_firstboot_t is a type of olivares_appliance; a row of olivares cannot name it",
                      refused.exception.reasons)

    def test_a_row_of_no_known_module_is_refused(self):
        access, contexts, expected = tables()
        row = dict(next(r for r in access if r["id"] == "PROD-10"), id="X-02", module="olivares_other")
        with self.assertRaises(generate.Refused) as refused:
            generate.modules(access + [row], contexts, expected)
        self.assertIn("X-02: module 'olivares_other' is not olivares or olivares_appliance", refused.exception.reasons)

    def test_a_table_without_the_column_is_all_olivares(self):
        rows = generate.read_table(os.path.join(HERE, "interface-rules.tsv"), ("interface", "module"))
        self.assertTrue(rows)
        self.assertEqual({r["module"] for r in rows}, {PRODUCT})


if __name__ == "__main__":
    unittest.main()
