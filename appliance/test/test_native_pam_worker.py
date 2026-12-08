#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The product's OS-account binding (`olivares auth os-account`, core/auth/os_account.go) checks the password through
the fixed native PAM worker that core/nativepam reaches. The Appliance Console's package shipped that worker; with the
console removed (#4876) the worker moves into olivares-appliance-base (owner decision, #4876 issuecomment-6901923968),
so the binding keeps working on the appliance. It is no part of a console any more, so it is named olivares-native-pam. This test reads the paths core/nativepam fixes and checks that the base
package ships each of them, that both base builds build the worker with PAM, and that the SELinux module labels them.

Run: cd appliance/test && python3 -B -m unittest test_native_pam_worker
"""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
BASE_YAML = ROOT / "packaging/nfpm/olivares-appliance-base.yaml"
UNITS = ROOT / "appliance/layer/base/units"
SOURCE = "appliance/cmd/olivares-native-pam"


def nativepam_constant(name):
    text = (ROOT / "core/nativepam/nativepam.go").read_text(encoding="utf-8")
    found = re.search(r'\b%s\s*=\s*"([^"]+)"' % name, text)
    assert found, name
    return found.group(1)


def base_contents():
    text = BASE_YAML.read_text(encoding="utf-8")
    return json.loads(text[text.index("{"):])["contents"]


def unit_lines(name):
    return [line.strip() for line in (UNITS / name).read_text(encoding="utf-8").splitlines()]


class BasePackageShipsTheWorker(unittest.TestCase):
    def shipped(self, dst):
        entries = [e for e in base_contents() if e.get("dst") == dst]
        self.assertEqual(len(entries), 1, f"olivares-appliance-base ships {dst} once")
        return entries[0]

    def test_the_worker_binary_is_root_owned_at_the_path_core_dials(self):
        entry = self.shipped(nativepam_constant("WorkerPath"))
        self.assertEqual(entry["src"], "bin/olivares-native-pam")
        self.assertEqual(entry["file_info"], {"mode": 0o755, "owner": "root", "group": "root"})
        self.assertTrue((ROOT / SOURCE / "main.go").is_file())

    def test_the_socket_and_its_template_are_the_base_units(self):
        for unit in ("olivares-native-pam.socket", "olivares-native-pam@.service"):
            self.assertEqual(self.shipped("/usr/lib/systemd/system/" + unit)["src"],
                             "appliance/layer/base/units/" + unit)
        socket = unit_lines("olivares-native-pam.socket")
        self.assertIn("ListenStream=" + nativepam_constant("SocketPath"), socket)
        for line in ("Accept=yes", "SocketUser=root", "SocketMode=0660", "PassCredentials=yes"):
            self.assertIn(line, socket)
        service = unit_lines("olivares-native-pam@.service")
        self.assertIn("ExecStart=" + nativepam_constant("WorkerPath"), service)
        self.assertIn("PrivateNetwork=yes", service)

    def test_core_attests_the_worker_in_the_shipped_template(self):
        transport = (ROOT / "core/nativepam/transport_linux.go").read_text(encoding="utf-8")
        units = set(re.findall(r'nativeUnit\(ctx, worker, "([^"]+)", WorkerPath, true\)', transport))
        self.assertEqual(units, {"olivares-native-pam"})
        self.assertTrue((UNITS / "olivares-native-pam@.service").is_file())

    def test_the_socket_group_is_the_one_core_trusts(self):
        socket = unit_lines("olivares-native-pam.socket")
        group = [line.split("=", 1)[1] for line in socket if line.startswith("SocketGroup=")]
        transport = (ROOT / "core/nativepam/transport_linux.go").read_text(encoding="utf-8")
        trusted = re.findall(r'user\.LookupGroup\("([^"]+)"\)', transport)
        self.assertEqual(group, trusted, "core/nativepam refuses a pam.sock whose group is not the one it looks up")
        self.assertEqual(group, ["olivares"], "the engine's own group: the base package creates no other")

    def test_the_product_unit_pulls_the_socket_in(self):
        self.assertEqual(self.shipped("/usr/lib/systemd/system/olivares.service.d/30-native-pam.conf")["src"],
                         "appliance/layer/base/units/olivares.service.d/30-native-pam.conf")
        dropin = unit_lines("olivares.service.d/30-native-pam.conf")
        self.assertIn("Wants=olivares-native-pam.socket", dropin)

    def test_the_base_package_depends_on_pam(self):
        overrides = json.loads(BASE_YAML.read_text(encoding="utf-8")[BASE_YAML.read_text(encoding="utf-8").index("{"):])["overrides"]
        self.assertIn("pam", overrides["rpm"]["depends"])
        self.assertIn("libpam0g", overrides["deb"]["depends"])


class BaseBuildsBuildTheWorker(unittest.TestCase):
    BUILD = re.compile(r"CGO_ENABLED=1 [^\n]*go build -tags olivares_pam -trimpath -buildvcs=false -o bin/olivares-native-pam \./"
                       + re.escape(SOURCE))

    def test_the_taskfile_packaging_builds_it_with_pam(self):
        text = (ROOT / "appliance/Taskfile.yml").read_text(encoding="utf-8")
        task = text[text.index("appliance:package:base:"):text.index("appliance:test:base:")]
        self.assertRegex(task, self.BUILD)

    def test_the_qualification_delivery_builds_it_with_pam(self):
        self.assertRegex((ROOT / "appliance/images/kiwi/qualification-delivery.sh").read_text(encoding="utf-8"),
                         self.BUILD)


class SELinuxLabelsTheWorker(unittest.TestCase):
    def test_the_worker_paths_have_their_own_types(self):
        contexts = (ROOT / "appliance/selinux/contexts.tsv").read_text(encoding="utf-8")
        for path, label in ((re.escape(nativepam_constant("WorkerPath")).replace("\\/", "/").replace("\\-", "-"),
                             "olivares_native_pam_exec_t"),
                            (r"/run/olivares-helpers/pam\.sock", "olivares_native_pam_sock_t"),
                            (r"/usr/lib/systemd/system/olivares-native-pam(@.*)?\.(service|socket)",
                             "olivares_native_pam_unit_file_t")):
            self.assertRegex(contexts, rf"(?m)^C[0-9]+\t{re.escape(path)}\t[^\t]+\t{label}\t")
        # The worker is the Server's: its domain is in the appliance's module.
        te = (ROOT / "appliance/selinux/olivares_appliance.te").read_text(encoding="utf-8")
        self.assertIn("init_daemon_domain(olivares_native_pam_t, olivares_native_pam_exec_t)", te)
        self.assertIn("auth_reader_shadow(olivares_native_pam_t)", te)


if __name__ == "__main__":
    unittest.main()
