# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The installed Server journey's checks: the offline install, the tty1 banner, the SELinux denials, the first setup
page verified with the server's own CA, every check in the report, a serial console that never backs up, a
person's terminal on the enforcing system and the console login; then the host's own administration:
Cockpit's sign-in and pages, the first administrator on both paths, one CA and a published container port across a
firewall reload; and the serial logs the run leaves for upload."""
import base64
import hashlib
import http.server
import importlib.util
import inspect
import io
import itertools
import json
import ssl
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location(
    "boot_check", Path(__file__).resolve().parents[1] / "images/anaconda/boot-check.py")
boot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)
BUILD_SERVER = Path(__file__).resolve().parents[1] / "images/ci/build-server.sh"
# The checks the boot proof is asked to report, each by name.
NAMED = {"installs-offline", "no-failed-unit", "no-selinux-denial", "tty1-shows-address", "setup-answers-on-8443"}


# TTY1 as agetty renders /etc/issue.d/olivares-appliance.issue (appliance/layer/base/units/tty1-banner.txt).
BANNER = ("Olivares AI Server olivares\nThis is a headless server: it has no desktop. Finish its first setup from a browser on the "
          "same network.\nProduct console and first setup: https://10.0.2.15:8443/setup\n\nolivares login:\n")
CLEAN = "Enforcing\n[sudo] password for bootcheck:\n<no matches>\n"
EXPECTED = ('type=AVC msg=audit(1.2:3): avc:  denied  { write } for  pid=7 comm="bash" name="shell-snapshots" '
            'scontext=system_u:system_r:olivares_cmd_t:s0 tcontext=system_u:object_r:olivares_tool_home_t:s0 tclass=dir '
            'permissive=0')
OTHER = ('type=AVC msg=audit(1.2:4): avc:  denied  { execute } for  pid=8 comm="olivares-portal" name="unix_chkpwd" '
         'scontext=system_u:system_r:olivares_portal_t:s0 tcontext=system_u:object_r:chkpwd_exec_t:s0 tclass=file '
         'permissive=0')
COMPLETE = "Installation complete"
# What setup_page records for a server that still waits for its first administrator and serves the setup page.
SETUP = {"ca_sha256": "ab" * 32, "setup_required": True, "answer": "HTTP 200", "content_type": "text/html; charset=utf-8",
         "bytes": 512, "error": ""}


def run_check(setup=SETUP, reads=(BANNER, CLEAN), offline=True, end=COMPLETE, person_terminal=None, commands=None,
              log="Booting `installer", hub="Installation\n[!] Installation Destination\n'b' to begin installation",
              disk_written=0, choose_destination=None, units=None, installer=None, console=None,
              summary="Installation\n 5) [x] Erase confirmation\n'b' to begin installation"):
    vm = Mock(port=8443)
    vm.log.return_value = log
    vm.disk_written.return_value = disk_written
    vm.installer_shell.side_effect = installer or installer_shell()
    checks, evidence = {}, {"outbound_network_blocked": offline}
    with patch.object(boot.time, "sleep"), \
         patch.object(boot, "wait_for", side_effect=[hub, end]), \
         patch.object(boot, "choose_destination", choose_destination or Mock()), \
         patch.object(boot, "create_administrator", return_value=summary), \
         patch.object(boot, "installed_failed_units", return_value=units if units is not None else answer("running")), \
         patch.object(boot, "installed_reads", return_value=(*reads, ["whole"])), \
         patch.object(boot, "console_run", console or Mock(return_value=None)), \
         patch.object(boot, "setup_page", return_value=setup), \
         patch.object(boot, "person_terminal", person_terminal or Mock()), \
         patch.object(boot, "boot_from_grub", return_value=[]), \
         patch.object(boot, "host_checks") as host, \
         patch.object(boot, "power_off", return_value=True):
        boot.check(vm, checks, evidence, commands)
    host.assert_called_once()
    return checks, evidence


def run_with_systemctl(command, state, failed):
    """COMMAND run by bash with a systemctl stub that answers STATE and lists FAILED."""
    with tempfile.TemporaryDirectory() as stub:
        Path(stub, "systemctl").write_text(
            '#!/bin/sh\ncase "$1" in is-system-running) echo "$STATE";; --failed) [ -z "$FAILED" ] || echo "$FAILED";; esac\n')
        Path(stub, "systemctl").chmod(0o755)
        env = {"PATH": stub + ":/usr/bin:/bin", "STATE": state, "FAILED": failed}
        return subprocess.run(["bash", "-c", command], capture_output=True, text=True, env=env, timeout=30).stdout


def installer_shell(failed="", console=""):
    """VM.installer_shell for the installer's root shell: a systemctl line is run by bash (systemctl listing FAILED),
    and CONSOLE (a line systemd writes on the serial console meanwhile) comes before its answer."""
    def run(command):
        if "systemctl" not in command:
            return ""
        return "\n" + (console + "\n" if console else "") + run_with_systemctl(command, "running", failed)
    return run


def answer(state, failed="", console=""):
    """What the installed system's serial shell prints between the markers for installed_failed_units' command line,
    with systemctl answering STATE and listing FAILED: the line is run by a real shell, and CONSOLE (a line PID 1 or
    the kernel writes on the same serial console meanwhile) arrives right after the first marker."""
    vm = FakeShell(state, failed, console)
    with patch.object(boot.time, "sleep"):
        return boot.installed_failed_units(vm, LINUX_PASSWORD, 0)

def run_main(*extra, report=None, lock=False):
    """boot-check's command line with the VM and the journey replaced; REPORT fills the checks, and LOCK is what the
    comparison of the installed system with the ISO's own package lock answers."""
    with tempfile.TemporaryDirectory() as tmp, \
         patch.object(boot, "iso_file", return_value=Path(tmp) / "server.iso"), \
         patch.object(boot, "VM") as vm, \
         patch.object(boot, "check", side_effect=report or (lambda *_: None)), \
         patch.object(boot, "locked_base_packages", return_value=lock), \
         patch.object(boot.signal, "signal"), \
         patch("sys.stdout", new_callable=io.StringIO) as out:
        code = boot.main(["--iso", "server.iso", "--sha256", "0" * 64, "--work", str(Path(tmp) / "run")] + list(extra))
    return code, vm, out.getvalue()
# Recorded answers of the guest's serial console, one per command the checks type there, and of its HTTPS ports.
CONSOLE = {"id -nG": "bootcheck wheel\n", "change-interface": "bound eth0\n", "docker run": "4f1c2a\npublished\n",
           "firewall-cmd --reload": "success\nreloaded\n"}
CA = "-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n"
COCKPIT_LOGIN = (200, {"Set-Cookie": "cockpit=djI7az0x; Path=/; SameSite=Strict; Secure; HttpOnly"},
                 json.dumps({"csrf-token": "c5rf"}).encode())
SERVICES = {"FirewallD1": b's "RUNNING"\n', "NetworkManager": b"u 70\n", "UDisks2": b's "2.10.1"\n',
            "PackageKit": b's "dnf"\n'}


class Guest:
    """The guest as the checks reach it: its console (by the command typed) and its forwarded ports (8443 at 18443,
    Cockpit at 19090, the published container port at 28080), with the answers a test changes."""

    def __init__(self, console=None, cockpit_login=COCKPIT_LOGIN, services=None, pages=200, published=(200, 200),
                 leaves=None):
        self.console = dict(CONSOLE, **(console or {}))
        self.cockpit_login, self.services, self.pages = cockpit_login, dict(SERVICES, **(services or {})), pages
        self.published, self.leaves, self.typed, self.asked = list(published), leaves, [], []
        self.vm = Mock(port=18443, cockpit=19090, published=28080)

    def console_run(self, vm, password, command, seconds=300):
        self.typed.append(command)
        if "firewall-cmd --reload" in command and "change-interface" not in command:
            self.reloaded = True
        return next((answer for key, answer in self.console.items() if key in command), "")

    def request(self, port, guest, method, path, context=None, headers=None, body=None):
        self.asked.append((port, method, path, headers or {}, body))
        if port == 18443 and path == "/v1/server/ca.crt":
            return 200, {}, CA.encode()
        if port == 19090 and path == "/cockpit/login":
            return self.cockpit_login
        if port == 19090 and path.startswith("/cockpit/@localhost/"):
            return self.pages, {}, b"<html></html>"
        if port == 19090 and path.startswith("/cockpit/channel/c5rf?"):
            spawn = json.loads(base64.b64decode(path.split("?", 1)[1]))["spawn"]
            return 200, {}, next(answer for key, answer in self.services.items() if key in spawn[3])
        if port == 28080:  # each probe takes the next answer; the last one stays
            answer = self.published.pop(0) if len(self.published) > 1 else self.published[0]
            if isinstance(answer, Exception):
                raise answer
            return answer, {}, b""
        raise OSError("connection refused")

    def tls_leaf(self, port, context):
        leaves = self.leaves or {18443: "a" * 64, 19090: "b" * 64}
        if isinstance(leaves[port], Exception):
            raise leaves[port]
        return leaves[port]

    def run(self):
        checks, evidence = {}, {}
        with patch.object(boot.time, "sleep"), patch.object(boot.time, "time", side_effect=itertools.count(0, 30)), \
             patch.object(boot, "console_run", self.console_run), \
             patch.object(boot, "request", self.request), patch.object(boot, "tls_leaf", self.tls_leaf), \
             patch.object(boot.ssl, "create_default_context", side_effect=lambda **kw: Mock(cadata=kw.get("cadata"))):
            boot.host_checks(self.vm, "pw", checks, evidence)
        return checks, evidence


class BootCheck(unittest.TestCase):
    def test_setup_page_errors_fail_the_journey(self):
        # HTTP 500 and 503 once counted as an answer; a missing setup page (404) is no answer either. The server answers
        # every unknown path with the console's page and 200, so the status alone said nothing: a redirect, an empty or
        # non-HTML page, and a server whose setup is already done (or that did not say) fail too.
        for change, expected in (({}, True), ({"answer": "HTTP 302"}, False), ({"answer": "HTTP 404"}, False),
                                 ({"answer": "HTTP 500"}, False), ({"answer": "HTTP 503"}, False), ({"answer": ""}, False),
                                 ({"bytes": 0}, False), ({"content_type": "application/json"}, False),
                                 ({"setup_required": False}, False), ({"setup_required": None}, False)):
            with self.subTest(change=change):
                checks, _ = run_check(dict(SETUP, **change))
                self.assertIs(checks["setup-answers-on-8443"], expected)

    def test_a_key_is_released_before_the_next_is_pressed(self):
        # The Server installer's console received "fi in" for a typed "for i in": keys held 100 ms (QMP's default) and
        # sent 80 ms apart overlapped. Every send-key names a hold time below the interval it is followed by.
        vm = boot.VM.__new__(boot.VM)
        sent = []
        vm.qmp = lambda name, **arguments: sent.append((name, arguments))
        with patch.object(boot.time, "sleep") as sleep:
            vm.type("for i in x")
        self.assertEqual(len(sent), len("for i in x"))
        for name, arguments in sent:
            self.assertEqual(name, "send-key")
            self.assertLess(arguments["hold-time"], 1000 * boot.KEY_INTERVAL)
        self.assertEqual({c.args for c in sleep.call_args_list}, {(boot.KEY_INTERVAL,)})
        self.assertEqual("".join(a["keys"][-1]["data"] for _, a in sent).replace("spc", " "), "for i in x")

    def test_the_persons_terminal_runs_only_after_the_setup_page_answers(self):
        for setup, called in ((SETUP, True), (dict(SETUP, answer=""), False)):
            with self.subTest(answer=setup["answer"]):
                journey = Mock()
                checks, _ = run_check(setup, person_terminal=journey)
                self.assertEqual(journey.called, called)
                for name in boot.PERSON_CHECKS:
                    self.assertIn(name, boot.CHECKS)
                    if not called:
                        self.assertIs(checks[name], False)

    def test_tty1_must_show_a_reachable_address(self):
        # A first boot without a seed once showed only 127.0.0.1, a dead end, so the banner must name a reachable address.
        # The address the banner prints must be the one the setup page's TLS is verified for (GUEST): another LAN
        # address on the banner would send people to a name the 8443 leaf may not carry: the banner's address and the
        # leaf's names are compared so they never drift apart.
        for banner, expected in ((BANNER, True), (BANNER.replace("10.0.2.15", "127.0.0.1"), False),
                                 (BANNER.replace("10.0.2.15", "192.0.2.7"), False),
                                 ("  Waiting for a network address (DHCP)\n", False), (None, False)):
            with self.subTest(banner=banner):
                checks, evidence = run_check(reads=(banner, CLEAN))
                self.assertEqual(checks["tty1-shows-address"], expected)
                if banner and "192.0.2.7" in banner:
                    self.assertEqual(evidence["banner_address"], "192.0.2.7")

    def test_the_desktop_banner_is_read_from_the_serial_console_where_tty1_is_gdm(self):
        # GNOME ISO of a private image run: tty1 held only gdm's blank screen, and the serial console showed the banner
        # with the guest's address. The desktop row reads the serial console; the server row still reads tty1 alone.
        gdm = "\n" * 40
        serial = "Booting `installer\n" + BANNER + "olivares login: "
        for commands, reads, log, expected, source in (
                (["boot"], (gdm, CLEAN), serial, True, "serial console (tty1 is gdm)"),
                (["boot"], (gdm, CLEAN), "Booting `installer\nolivares login: ", False, "serial console (tty1 is gdm)"),
                (["boot"], (gdm, CLEAN), serial.replace("10.0.2.15", "127.0.0.1"), False, "serial console (tty1 is gdm)"),
                (None, (gdm, CLEAN), serial, False, "tty1"),
                (None, (BANNER, CLEAN), "Booting `installer", True, "tty1")):
            with self.subTest(desktop=bool(commands), expected=expected):
                checks, evidence = run_check(reads=reads, commands=commands, log=log)
                self.assertEqual(checks["tty1-shows-address"], expected)
                self.assertEqual(evidence["banner_source"], source)

    def test_desktop_asks_before_erasing_accepts_complete_destination_with_zero_disk_writes(self):
        # The GNOME kickstart sets autopart with clearpart --none so Installation Destination opens complete on a
        # blank disk with no red warning; the installer still stops at the summary (waiting for User creation) with
        # zero bytes written to disk. The text server ISO still marks Installation Destination [!].
        complete = "Installation\n[x] Installation Destination\n[!] User creation\n'b' to begin installation"
        choose = Mock()
        checks, _ = run_check(commands=["boot"], hub=complete, disk_written=0, choose_destination=choose)
        self.assertTrue(checks["asks-before-erasing"])
        choose.assert_not_called()
        checks, _ = run_check(commands=["boot"], hub=complete, disk_written=4096)
        self.assertFalse(checks["asks-before-erasing"])
        checks, _ = run_check(commands=None, hub=complete, disk_written=0)
        self.assertFalse(checks["asks-before-erasing"])

    def test_the_banner_is_read_from_what_tty1_shows(self):
        # main renders the banner from /etc/issue.d templates (agetty fills in the address); no unit writes
        # /run/olivares-banner/issue any more, so reading that file failed the check on every install.
        guest = Mock()
        guest.log.return_value = ""
        typed = []
        guest.console_write.side_effect = typed.append
        guest.between.return_value = None
        with patch.object(boot.time, "sleep"), patch.object(boot.time, "time", side_effect=itertools.count(0, 100)):
            boot.installed_reads(guest, "pw")
        self.assertFalse(any("/run/olivares-banner" in t for t in typed), typed)
        self.assertTrue(any("/dev/vcsa1" in t and "sudo -n" in t for t in typed), typed)

    def test_the_management_interface_is_found_without_a_default_route(self):
        # The offline guest (QEMU restrict=on) has no default route: «invalid interface ''». The guest's
        # ip is a shell function here: it answers the address query and prints no default route.
        fake = ("ip() { case \"$*\" in *'addr show scope global'*) echo '2: enp0s2    inet 10.0.2.15/24 brd 10.0.2.255 "
                "scope global dynamic noprefixroute enp0s2\\       valid_lft 86313sec';; esac; }; ")
        lookup = boot.MANAGE.split("); ", 1)[0] + ")"
        out = subprocess.run(["bash", "-c", fake + lookup + '; printf %s "$iface"'], capture_output=True, text=True)
        self.assertEqual(out.stdout, "enp0s2", out.stderr)

    def test_only_expected_selinux_denials_pass(self):
        # The journey used to skip the installed system's AVC denials, so only the expected ones may pass.
        for audit, expected in ((CLEAN, True), ("Enforcing\n" + EXPECTED + "\n", True),
                                ("Enforcing\n" + EXPECTED + "\n" + OTHER + "\n", False),
                                ("Permissive\n<no matches>\n", False),
                                ("Enforcing\nsudo: ausearch: command not found\n", False)):
            with self.subTest(audit=audit):
                checks, evidence = run_check(reads=(BANNER, audit))
                self.assertEqual(checks["no-selinux-denial"], expected)
        self.assertEqual(evidence["selinux_unexpected_denials"], [])
        checks, evidence = run_check(reads=(BANNER, None))
        self.assertFalse(checks.get("no-selinux-denial"))
        _, evidence = run_check(reads=(BANNER, "Enforcing\n" + OTHER + "\n"))
        self.assertEqual(evidence["selinux_unexpected_denials"], [OTHER])

    def test_installs_offline_needs_a_blocked_network_and_a_finished_install(self):
        # An ISO that needs the internet to install passed while the guest could reach it.
        aborted = "The following error occurred while installing. This is a fatal error.\nPress ENTER to exit"
        for offline, end, expected in ((True, COMPLETE, True), (False, COMPLETE, False), (True, aborted, False)):
            with self.subTest(offline=offline, end=end):
                checks, _ = run_check(offline=offline, end=end)
                self.assertIs(checks["installs-offline"], expected)

    def test_the_ci_build_installs_offline_by_default(self):
        # The offline install was opt-in, and the Server build ran the boot check without it.
        call = " ".join(line.rstrip("\\") for line in BUILD_SERVER.read_text().splitlines()
                        if "boot-check.py" in line or line.lstrip().startswith("--sha256"))
        self.assertIn("boot-check.py", call)
        self.assertNotIn("--online", call)
        _, vm, _ = run_main()
        self.assertTrue(vm.call_args.kwargs["offline"])
        _, vm, _ = run_main("--online")
        self.assertFalse(vm.call_args.kwargs["offline"])

    def test_every_named_check_is_reported(self):
        self.assertLessEqual(NAMED, set(boot.CHECKS))
        code, _, out = run_main()
        self.assertEqual(code, 1)
        for name in boot.CHECKS:
            self.assertRegex(out, r"(?m)^%s +FAIL$" % name)
        code, _, out = run_main(report=lambda vm, checks, evidence, *_: checks.update(dict.fromkeys(boot.CHECKS, True)),
                                lock=True)
        self.assertEqual(code, 0)
        for name in boot.CHECKS:
            self.assertRegex(out, r"(?m)^%s +PASS$" % name)

    def test_the_installed_system_must_trust_exactly_the_channel_key(self):
        key = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nthe channel's key\n"
        listed = "%s  %s\n" % (hashlib.sha256(key).hexdigest(), boot.TRUSTED_KEY)
        self.assertTrue(boot.trusts_channel_key(listed, key))
        for label, listing in (("another key", "%s  %s\n" % (hashlib.sha256(b"delivery").hexdigest(), boot.TRUSTED_KEY)),
                               ("no file", "sha256sum: %s: No such file or directory\n" % boot.TRUSTED_KEY),
                               ("another path", "%s  /etc/pki/rpm-gpg/other\n" % hashlib.sha256(key).hexdigest()),
                               ("no answer", None)):
            with self.subTest(label):
                self.assertFalse(boot.trusts_channel_key(listing, key))
        with tempfile.TemporaryDirectory() as tmp:
            channel = Path(tmp) / "channel.asc"
            channel.write_bytes(key)
            for listing, verdict, code in ((listed, "PASS", 0), (None, "FAIL", 1)):
                def report(vm, checks, evidence, *_):
                    checks.update(dict.fromkeys(boot.CHECKS, True))
                    evidence["trusted_key"] = listing
                code_seen, _, out = run_main("--channel-key", str(channel), report=report, lock=True)
                self.assertEqual(code_seen, code, out)
                self.assertRegex(out, r"(?m)^trusts-channel-key +%s$" % verdict)
        _, _, out = run_main()
        self.assertNotIn("trusts-channel-key", out, "reported only when a channel key is named")

    def test_the_check_reads_the_trust_file_on_the_installed_system(self):
        self.assertEqual(boot.TRUSTED_KEY, "/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository")
        source = inspect.getsource(boot.check)
        self.assertIn('"%s; sha256sum %s; %s\\n" % (SAY_BEGIN, TRUSTED_KEY, SAY_END)', source)
        self.assertIn('evidence["trusted_key"] = vm.between(mark, 60)', source)

    def test_serial_console_is_drained_without_a_log_read(self):
        # The serial socket was read only inside log(): a guest writing its console between two reads could stall.
        ours, guest = socket.socketpair()

        class Console(socket.socket):
            def connect(self, _):
                pass

        console = Console(socket.AF_UNIX, socket.SOCK_STREAM, 0, ours.detach())
        qmp = Mock()
        qmp.makefile.return_value.readline.side_effect = ['{"QMP": {}}\n', '{"return": {}}\n']
        with tempfile.TemporaryDirectory() as tmp, patch.object(boot.subprocess, "run"), \
             patch.object(boot.shutil, "copy"), patch.object(boot.socket, "socket", side_effect=[qmp, console]):
            vm = boot.VM(Path(tmp), Path(tmp) / "server.iso", 18443)
            self.addCleanup(vm.console.close)
            guest.settimeout(10)
            try:
                guest.sendall(b"x" * (8 << 20))  # far more than a socket buffer; nobody calls vm.log()
            finally:
                guest.close()
            vm.stop()  # the console socket was left open until the process ended
            self.assertEqual(vm.console.fileno(), -1)


def openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def authority(directory, name):
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
            "-subj", "/CN=%s" % name, "-keyout", name + ".key", "-out", name + ".crt",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            cwd=directory)


def leaf(directory, ca, names):
    (directory / "leaf.ext").write_text("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                        "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n"
                                        "authorityKeyIdentifier=keyid\nsubjectAltName=%s\n" % names)
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=server",
            "-keyout", "leaf.key", "-out", "leaf.csr", cwd=directory)
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", ca + ".crt", "-CAkey", ca + ".key", "-set_serial", "2",
            "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.crt", cwd=directory)


PAGE = b"<!doctype html><html><head><title>Olivares</title></head><body><div id=root></div></body></html>"


class SetupGuest:
    """An HTTPS server on 127.0.0.1 standing in for the forwarded 8443: it serves LEAF, hands out SERVED as its CA,
    reports SETUP_REQUIRED in /v1/server-info and, like the server's console, answers every other path (/setup among
    them) with STATUS, BODY and TYPE."""

    def __init__(self, directory, served, status, body, kind, setup_required):
        pem = (directory / (served + ".crt")).read_bytes()
        info = json.dumps({"version": "test", "setup_required": setup_required}).encode()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                answer = {"/v1/server/ca.crt": (200, "application/x-pem-file", pem),
                          "/v1/server-info": (200, "application/json", info)}.get(self.path, (status, kind, body))
                self.send_response(answer[0])
                self.send_header("Content-Type", answer[1])
                if 300 <= answer[0] < 400:
                    self.send_header("Location", "/login")
                self.send_header("Content-Length", str(len(answer[2])))
                self.end_headers()
                self.wfile.write(answer[2])

            def log_message(self, *_):
                pass

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "leaf.crt", directory / "leaf.key")
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class SetupPage(unittest.TestCase):
    """GET /setup from the host side, trusting only the CA the server itself hands out, for the guest's address."""

    def probe(self, served="ca", names="IP:10.0.2.15", status=200, body=PAGE, kind="text/html; charset=utf-8",
              setup_required=True):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            authority(directory, "ca")
            authority(directory, "other")
            leaf(directory, "ca", names)
            guest = SetupGuest(directory, served, status, body, kind, setup_required)
            clock = [0.0]
            try:
                with patch.object(boot.time, "time", lambda: clock[0]), \
                     patch.object(boot.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds)):
                    return boot.setup_page(guest.port, 60)
            finally:
                guest.close()

    def passes(self, found):
        """What the journey makes of FOUND."""
        checks, _ = run_check(found)
        return checks["setup-answers-on-8443"]

    def test_answers_when_the_servers_own_ca_verifies_it(self):
        found = self.probe()
        self.assertEqual(found["answer"], "HTTP 200")
        self.assertRegex(found["ca_sha256"], r"^[0-9a-f]{64}$")
        self.assertIs(self.passes(found), True)

    def test_a_server_error_is_recorded_as_such(self):
        found = self.probe(status=500)
        self.assertEqual(found["answer"], "HTTP 500")
        self.assertIs(self.passes(found), False)

    def test_an_empty_setup_page_fails(self):
        # A 200 with no page passed: the status was all that was read.
        self.assertIs(self.passes(self.probe(body=b"")), False)

    def test_a_setup_page_that_is_not_html_fails(self):
        self.assertIs(self.passes(self.probe(body=b'{"error":"not found"}', kind="application/json")), False)

    def test_a_server_whose_setup_is_done_fails(self):
        # The console answers /setup with its page and 200 whether or not setup is open; only server-info says.
        found = self.probe(setup_required=False)
        self.assertIs(found["setup_required"], False)
        self.assertIs(self.passes(found), False)

    def test_a_redirect_is_no_setup_page(self):
        # A 3xx passed with any Location, never followed.
        self.assertIs(self.passes(self.probe(status=302, body=b"")), False)

    def test_no_answer_from_a_certificate_the_served_ca_did_not_sign(self):
        found = self.probe(served="other")
        self.assertEqual(found["answer"], "")
        self.assertIn("CERTIFICATE_VERIFY_FAILED", found["error"])

    def test_no_answer_from_a_certificate_without_the_guests_address(self):
        found = self.probe(names="IP:127.0.0.1,DNS:localhost")
        self.assertEqual(found["answer"], "")
        self.assertIn("CERTIFICATE_VERIFY_FAILED", found["error"])


class HostAdministration(unittest.TestCase):
    """Host administration checks judged on recorded console transcripts and HTTP answers; the image job's VM run is the real one."""

    ROW4 = ("cockpit-signs-in", "cockpit-pages-answer", "first-admin-on-iso", "first-admin-on-disk-image",
            "one-ca-8443-9090", "published-port-survives-reload")

    def test_the_row_four_checks_are_in_the_verdict(self):
        for name in self.ROW4:
            self.assertIn(name, boot.CHECKS)

    def test_a_working_host_passes_every_iso_check(self):
        guest = Guest()
        checks, evidence = guest.run()
        for name in ("cockpit-signs-in", "cockpit-pages-answer", "first-admin-on-iso", "one-ca-8443-9090",
                     "published-port-survives-reload"):
            self.assertTrue(checks[name], name)
        # Cockpit answers on 9090 only once the administrator binds the interface to the management zone (README).
        self.assertIn("--zone=olivares-management --change-interface", guest.typed[0])
        login = next(asked for asked in guest.asked if asked[2] == "/cockpit/login")
        self.assertEqual(login[3]["Authorization"], "Basic " + base64.b64encode(b"bootcheck:pw").decode())
        # what Cockpit's login page sends by default: the wheel administrator's session gets administrative access
        self.assertEqual(login[3]["X-Superuser"], "any")
        pages = [asked for asked in guest.asked if asked[2].startswith("/cockpit/@localhost/")]
        self.assertEqual(sorted(asked[2] for asked in pages),
                         ["/cockpit/@localhost/network/firewall.html", "/cockpit/@localhost/network/index.html",
                          "/cockpit/@localhost/storage/index.html", "/cockpit/@localhost/updates/index.html"])
        self.assertTrue(all(asked[3]["Cookie"] == "cockpit=djI7az0x" for asked in pages))
        self.assertEqual(evidence["published_port"], {"before_reload": "HTTP 200", "after_reload": "HTTP 200",
                                                      "published": "4f1c2a\npublished\n",
                                                      "reload": "success\nreloaded\n"})
        self.assertNotIn("pw", json.dumps(evidence))

    def test_each_failure_fails_its_own_check(self):
        refused = (401, {}, b"")
        cases = (
            ("cockpit-signs-in", dict(cockpit_login=refused)),
            ("cockpit-pages-answer", dict(cockpit_login=refused)),
            ("cockpit-pages-answer", dict(pages=404)),
            ("cockpit-pages-answer", dict(services={"FirewallD1": b"Failed to get property: Access denied\n"})),
            ("cockpit-pages-answer", dict(services={"NetworkManager": b"u 20\n"})),
            ("first-admin-on-iso", dict(console={"id -nG": "bootcheck\n"})),
            ("first-admin-on-iso", dict(cockpit_login=refused)),
            ("one-ca-8443-9090", dict(leaves={18443: "a" * 64, 19090: ssl.SSLCertVerificationError("other CA")})),
            ("published-port-survives-reload", dict(published=(200, OSError("timed out")))),
            ("published-port-survives-reload", dict(published=(404, 200))),
            ("published-port-survives-reload", dict(console={"docker run": "Error: no such image\n"})),
        )
        for name, change in cases:
            with self.subTest(check=name, change=change):
                checks, _ = Guest(**change).run()
                self.assertFalse(checks.get(name), name)

    def test_the_cockpit_channel_reads_the_page_service_with_administrative_access(self):
        # A private image run: the firewall page's read answered «Not Authorized(polkit): FirewallD1.config» to a limited
        # session; measured on the installed ISO, only a session signed in with X-Superuser: any and a channel opened with
        # superuser: try (how Cockpit's firewall page opens firewalld) reads its state.
        guest = Guest()
        guest.run()
        channels = [asked for asked in guest.asked if asked[2].startswith("/cockpit/channel/")]
        self.assertEqual(len(channels), 4)
        for asked in channels:
            opened = json.loads(base64.b64decode(asked[2].split("?", 1)[1]))
            self.assertEqual(opened["payload"], "stream")
            self.assertEqual(opened["spawn"][:3], ["busctl", "--system", "get-property"])
            self.assertEqual(opened["superuser"], "try")
            self.assertEqual(asked[3]["Cookie"], "cockpit=djI7az0x")


class SeedlessDiskImage(unittest.TestCase):
    """The disk image booted with no seed: tty1's token, then the product's first run makes the host admin. The token is
    on tty1 only, never on the serial console, and leaves tty1 once the first administrator exists."""

    BANNER = ("Olivares AI Server olivares\n"
              "This is a headless server: it has no desktop. Finish its first setup from a browser on the same network.\n")
    # tty1 as the kernel's copy (/dev/vcs1) shows it while no administrator exists, and once the first one does.
    TTY1_BEFORE = (BANNER + "No administrator exists on this machine yet. Make the first one in the product console's "
                   "first run:\nopen https://10.0.2.15:8443/setup and enter this one-time setup token: olst_TOKEN234\n"
                   "olivares login:")
    TTY1_AFTER = BANNER + "olivares login:"
    SERIAL = "\n" + BANNER + "\nolivares login: "

    def run_disk(self, answers=None, console=None, cockpit=COCKPIT_LOGIN, log=None, tty1=None):
        answers = dict({"/v1/setup": (201, {}, b"{}"), "/v1/auth/login": (200, {}, b'{"token":"olsess_1"}'),
                        "/v1/setup/host-admin": (201, {}, b'{"account":"bootcheck"}')}, **(answers or {}))
        asked = []

        def request(port, guest, method, path, context=None, headers=None, body=None):
            asked.append((path, headers or {}, json.loads(body) if body else None))
            return cockpit if path == "/cockpit/login" else answers[path]

        vm = Mock(port=18443, cockpit=19090)
        vm.log.return_value = self.SERIAL if log is None else log
        made = lambda: any(path == "/v1/setup/host-admin" for path, _, _ in asked)
        vm.tty1.side_effect = tty1 or (lambda: self.TTY1_AFTER if made() else self.TTY1_BEFORE)
        checks, evidence = {}, {}
        transcript = dict({"id -nG": "bootcheck wheel\n", "change-interface": "bound eth0\n"}, **(console or {}))
        with patch.object(boot.time, "sleep"), patch.object(boot, "request", request), \
             patch.object(boot, "installed_failed_units", return_value="running\n"), \
             patch.object(boot, "console_run", lambda vm, pw, command, seconds=300: next(
                 (answer for key, answer in transcript.items() if key in command), "")), \
             patch.object(boot.time, "time", side_effect=itertools.count(0, 60)):
            boot.check_disk_image(vm, checks, evidence)
        return checks, evidence, asked

    def test_the_first_run_route_makes_the_host_administrator(self):
        checks, evidence, asked = self.run_disk()
        self.assertTrue(checks["first-admin-on-disk-image"])
        self.assertEqual([path for path, _, _ in asked],
                         ["/v1/setup", "/v1/auth/login", "/v1/setup/host-admin", "/cockpit/login"])
        setup, _, host = asked[0][2], asked[1][2], asked[2]
        self.assertEqual(setup["token"], "olst_TOKEN234")
        self.assertTrue(setup["backup_key_saved"])
        self.assertEqual(host[1]["Authorization"], "Bearer olsess_1")
        self.assertEqual((host[2]["token"], host[2]["account"]), ("olst_TOKEN234", "bootcheck"))
        self.assertEqual(host[2]["password"], setup["password"])
        recorded = json.dumps(evidence)
        for secret in ("olst_TOKEN234", "olsess_1", setup["password"]):
            self.assertNotIn(secret, recorded)

    def test_a_refusal_anywhere_fails_it(self):
        for change in (dict(tty1=lambda: self.TTY1_AFTER),
                       dict(answers={"/v1/setup": (403, {}, b'{"code":"forbidden"}')}),
                       dict(answers={"/v1/auth/login": (200, {}, b'{"mfa_required":true}')}),
                       dict(answers={"/v1/setup/host-admin": (501, {}, b'{"code":"host_admin_unavailable"}')}),
                       dict(console={"id -nG": "bootcheck\n"}),
                       dict(cockpit=(401, {}, b""))):
            with self.subTest(change=change):
                checks, _, _ = self.run_disk(**change)
                self.assertFalse(checks.get("first-admin-on-disk-image"))

    def test_the_token_is_read_from_tty1_never_from_the_serial_console(self):
        checks, evidence, asked = self.run_disk(log=self.TTY1_BEFORE, tty1=lambda: self.TTY1_AFTER)
        self.assertEqual(asked, [])
        self.assertFalse(evidence["disk_image"]["token_on_tty1"])
        self.assertFalse(checks.get("first-admin-on-disk-image"))
        self.assertFalse(checks.get("tty1-token-until-first-admin"))

    def test_tty1_shows_the_token_until_the_first_administrator(self):
        checks, evidence, _ = self.run_disk()
        found = evidence["disk_image"]
        self.assertEqual((found["token_on_tty1"], found["token_gone_from_tty1"], found["token_on_serial"]),
                         (True, True, False))
        self.assertTrue(checks["tty1-token-until-first-admin"])
        self.assertNotIn("olst_TOKEN234", json.dumps(evidence))

    def test_a_token_left_on_tty1_after_the_first_administrator_fails(self):
        checks, evidence, _ = self.run_disk(tty1=lambda: self.TTY1_BEFORE)
        self.assertFalse(evidence["disk_image"]["token_gone_from_tty1"])
        self.assertFalse(checks["tty1-token-until-first-admin"])

    def test_a_token_on_the_serial_console_fails(self):
        serial = self.SERIAL + "open https://10.0.2.15:8443/setup and enter this one-time setup token: olst_TOKEN234\n"
        checks, evidence, _ = self.run_disk(log=serial)
        self.assertTrue(evidence["disk_image"]["token_on_serial"])
        self.assertFalse(checks["tty1-token-until-first-admin"])

    def test_the_disk_vm_copies_tty1_to_a_second_serial_port(self):
        # Nobody can sign in to read tty1 before the first administrator exists: an observer unit, handed to systemd as
        # an SMBIOS credential (the boot battery's mechanism), copies the kernel's copy of tty1 to a second serial port.
        with tempfile.TemporaryDirectory() as tmp:
            for disk in (True, False):
                with patch.object(boot.subprocess, "run") as run, patch.object(boot.shutil, "copy"), \
                     patch.object(boot.socket, "socket", side_effect=RuntimeError("stop after qemu")):
                    with self.assertRaisesRegex(RuntimeError, "stop after qemu"):
                        boot.VM(Path(tmp), Path(tmp) / "server.qcow2", 18443, disk=disk)
                command = run.call_args_list[-1].args[0]
                credentials = [command[i + 1] for i, arg in enumerate(command) if arg == "-smbios"]
                serials = [command[i + 1] for i, arg in enumerate(command) if arg == "-serial"]
                if not disk:
                    self.assertEqual((credentials, len(serials)), ([], 1), "the installer is booted as it ships")
                    continue
                prefix = "type=11,value=io.systemd.credential.binary:systemd.extra-unit.olivares-boot-check-tty1.service="
                units = [c[len(prefix):] for c in credentials if c.startswith(prefix)]
                self.assertEqual(len(units), 1, credentials)
                unit = base64.b64decode(units[0]).decode()
                self.assertIn("/dev/vcs1", unit)
                self.assertIn(">/dev/ttyS1", unit)
                self.assertTrue(any("olivares-boot-check-tty1.service" in base64.b64decode(c.split("=", 3)[-1]).decode()
                                    for c in credentials if "unit-dropin" in c), credentials)
                self.assertEqual(len(serials), 2)
                chardev = [command[i + 1] for i, arg in enumerate(command) if arg == "-chardev"
                           and ("id=%s," % serials[1].split(":", 1)[1]) in command[i + 1]]
                self.assertEqual(len(chardev), 1, command)
                self.assertIn("path=%s" % (Path(tmp) / "tty1.log"), chardev[0])

    def test_tty1_is_the_last_whole_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            vm = boot.VM.__new__(boot.VM)
            vm.work = Path(tmp)
            self.assertEqual(vm.tty1(), "")
            (vm.work / "tty1.log").write_bytes(b"@@tty1-begin\r\nfirst  \r\n@@tty1-end\r\n"
                                               b"@@tty1-begin\r\nsecond   \r\nolivares login:\r\n@@tty1-end\r\n"
                                               b"@@tty1-begin\r\nthird, half writ")
            self.assertEqual(vm.tty1(), "second\nolivares login:")

    def test_the_disk_vm_boots_the_image_itself_and_forwards_cockpit_and_the_published_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(boot.subprocess, "run") as run, patch.object(boot.shutil, "copy"), \
                 patch.object(boot.socket, "socket", side_effect=RuntimeError("stop after qemu")):
                with self.assertRaisesRegex(RuntimeError, "stop after qemu"):
                    boot.VM(Path(tmp), Path(tmp) / "server.qcow2", 18443, forwards=((19090, 9090),), disk=True)
            command = run.call_args_list[-1].args[0]
            self.assertNotIn("media=cdrom", " ".join(command))
            self.assertIn("file=%s,if=virtio,format=qcow2,snapshot=on" % (Path(tmp) / "server.qcow2"), command)
            network = command[command.index("-nic") + 1]
            self.assertIn("hostfwd=tcp:127.0.0.1:18443-:8443", network)
            self.assertIn("hostfwd=tcp:127.0.0.1:19090-:9090", network)
            self.assertEqual(len(run.call_args_list), 1)  # no blank disk is made: the image is the disk


# The UEFI boot menu of an Anaconda ISO as lorax and mkksiso write it (the default is the media test entry).
GRUB_CFG = """set default="1"

function load_video {
  insmod all_video
}

load_video
set gfxpayload=keep
set timeout=60
search --no-floppy --set=root -l 'AlmaLinux-10-3-x86_64-dvd'

menuentry 'Install AlmaLinux 10.3' --class fedora --class gnu-linux --class gnu --class os {
\tlinux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd quiet inst.ks=hd:LABEL=AlmaLinux-10-3-x86_64-dvd:/olivares.ks
\tinitrd /images/pxeboot/initrd.img
}
menuentry 'Test this media & install AlmaLinux 10.3' --class fedora --class gnu-linux --class gnu --class os {
\tlinux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd rd.live.check quiet inst.ks=hd:LABEL=AlmaLinux-10-3-x86_64-dvd:/olivares.ks
\tinitrd /images/pxeboot/initrd.img
}
submenu 'Troubleshooting -->' {
\tmenuentry 'Install AlmaLinux 10.3 in basic graphics mode' --class fedora --class gnu-linux --class gnu --class os {
\t\tlinux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd nomodeset quiet
\t\tinitrd /images/pxeboot/initrd.img
\t}
}
"""


class GraphicalInstaller(unittest.TestCase):
    """The GNOME installer's kickstart is graphical: on a VM with a screen Anaconda's summary never reached TTY1, where the
    checks read it, and with no screen Anaconda died on the RDP question. Such an
    installer boots the ISO's default entry from GRUB's command line with inst.text: an automated text install."""

    def boot_lines(self, kickstart, cfg=GRUB_CFG):
        files = {"/olivares.ks": kickstart, "/EFI/BOOT/grub.cfg": cfg}

        def extract(command, **_):
            self.assertEqual(command[:6], ["xorriso", "-osirrox", "on", "-indev", "/isos/installer.iso", "-extract"])
            if files.get(command[6]) is None:
                raise subprocess.CalledProcessError(5, command)
            Path(command[7]).write_text(files[command[6]])
        with tempfile.TemporaryDirectory() as tmp, patch.object(boot.subprocess, "run", side_effect=extract):
            return boot.text_boot(Path("/isos/installer.iso"), Path(tmp))

    def test_a_graphical_kickstart_boots_the_default_entry_with_inst_text(self):
        desktop = (Path(__file__).resolve().parents[1] / "images/anaconda/desktop.ks").read_text()
        commands, why = self.boot_lines(desktop)
        self.assertEqual(commands, [
            "linux /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd rd.live.check quiet "
            "inst.ks=hd:LABEL=AlmaLinux-10-3-x86_64-dvd:/olivares.ks inst.text",
            "initrd /images/pxeboot/initrd.img",
            "boot"])
        self.assertIn("entry 1", why)
        for command in commands:
            for char in command:  # every character can be typed at GRUB's prompt
                self.assertTrue(char in boot.SHIFTED or char in boot.PLAIN or char.isalnum(), char)

    def test_a_text_kickstart_boots_as_it_is(self):
        server = (Path(__file__).resolve().parents[1] / "images/anaconda/server.ks").read_text()
        self.assertEqual(self.boot_lines(server), (None, "text kickstart"))

    def test_an_unreadable_kickstart_or_menu_boots_as_it_is_and_says_why(self):
        desktop = (Path(__file__).resolve().parents[1] / "images/anaconda/desktop.ks").read_text()
        for kickstart, cfg in ((None, GRUB_CFG), (desktop, None), (desktop, GRUB_CFG.replace("\tlinux", "\tchainloader"))):
            with self.subTest(kickstart=kickstart is not None, cfg=cfg is not None):
                commands, why = self.boot_lines(kickstart, cfg)
                self.assertIsNone(commands)
                self.assertTrue("could not be read" in why or "no linux line" in why, why)

    def test_the_commands_are_typed_at_grubs_command_line_once_its_menu_shows(self):
        vm = Mock()
        vm.log.return_value = "GRUB version 2.12\n Press enter to boot the selected OS, `e' to edit the commands before"
        with patch.object(boot.time, "sleep"):
            self.assertTrue(boot.boot_from_grub(vm, ["linux /vmlinuz inst.text", "initrd /initrd.img", "boot"]))
        vm.keys.assert_called_once_with("c")
        self.assertEqual([c.args[0] for c in vm.type.call_args_list],
                         ["linux /vmlinuz inst.text\n", "initrd /initrd.img\n", "boot\n"])

    def test_no_menu_types_nothing(self):
        vm = Mock()
        vm.log.return_value = "BdsDxe: loading Boot0001"
        clock = itertools.count(0, 100)
        with patch.object(boot.time, "sleep"), patch.object(boot.time, "time", side_effect=lambda: next(clock)):
            self.assertFalse(boot.boot_from_grub(vm, ["boot"]))
        vm.keys.assert_not_called()
        vm.type.assert_not_called()

    def test_main_hands_the_commands_to_the_checks_and_says_how_it_booted(self):
        seen = {}
        with patch.object(boot, "text_boot", return_value=(["boot"], "graphical kickstart")):
            run_main(report=lambda vm, checks, evidence, commands: seen.update(commands=commands, evidence=evidence))
        self.assertEqual(seen["commands"], ["boot"])
        self.assertEqual(seen["evidence"]["installer_boot"], "graphical kickstart")

    def test_every_installer_vm_keeps_its_screen(self):
        # -vga none led Anaconda into the RDP question that kills it: the screen stays.
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(boot.subprocess, "run") as run, patch.object(boot.shutil, "copy"), \
                 patch.object(boot.socket, "socket", side_effect=RuntimeError("stop after qemu")):
                with self.assertRaisesRegex(RuntimeError, "stop after qemu"):
                    boot.VM(Path(tmp), Path(tmp) / "installer.iso", 18443)
            command = run.call_args_list[-1].args[0]
            self.assertEqual(command[command.index("-vga") + 1], "std")


# A person's terminal on the enforcing installed Server, through the product.
LINUX_PASSWORD = "linux-administrator-password"
SETUP_TOKEN = "olst_SETUPTOKEN0123456789"
TENANT = "t-0001"
DOMAIN = "system_u:system_r:olivares_terminal_t:s0"
LABEL = "system_u:object_r:olivares_person_home_t:s0"
HOME = "/var/lib/olivares/accounts/.persons/t-0001/u-person/home"
TERMINAL_AVC = ('type=AVC msg=audit(1789000100.1:41): avc:  denied  { write } for  pid=900 comm="bash" '
                'name="home" scontext=system_u:system_r:olivares_terminal_t:s0 '
                'tcontext=system_u:object_r:olivares_tool_home_t:s0 tclass=dir permissive=0')
HOME_AVC = ('type=AVC msg=audit(1789000100.1:42): avc:  denied  { read } for  pid=901 comm="olivares" '
            'name="boot-check-terminal.txt" scontext=system_u:system_r:olivares_t:s0 '
            'tcontext=system_u:object_r:olivares_person_home_t:s0 tclass=file permissive=0')
PORTAL_AVC = ('type=AVC msg=audit(1789000100.1:43): avc:  denied  { execute } for  pid=8 comm="olivares-portal" '
              'name="unix_chkpwd" scontext=system_u:system_r:olivares_portal_t:s0 '
              'tcontext=system_u:object_r:chkpwd_exec_t:s0 tclass=file permissive=0')


class FakeProduct:
    """The installed system's API as the forwarded port answers it: sign-in, people, the person's own folder and the
    terminal of that folder."""

    def __init__(self, domain=DOMAIN, label=LABEL, change_required=True, terminal_status=201, reads_back=True):
        self.domain, self.label, self.terminal_status, self.reads_back = domain, label, terminal_status, reads_back
        self.change_required = change_required
        self.users, self.tokens, self.calls, self.input, self.closed = {}, {}, [], "", False

    def setup(self, email, password):
        self.users[email] = {"password": password, "change": False, "admin": True}

    def api(self, port, method, path, body=None, token=None, tenant=None):
        self.calls.append((method, path, body, tenant))
        if (method, path) == ("POST", "/v1/auth/login"):
            user = self.users.get(body["email"])
            if not user or user["password"] != body["password"]:
                return 401, {"code": "unauthenticated"}
            session = "session-%d" % len(self.tokens)
            self.tokens[session] = body["email"]
            return 200, {"token": session}
        who = self.tokens.get(token)
        if who is None:
            return 401, {"code": "unauthenticated"}
        user = self.users[who]
        if (method, path) == ("GET", "/v1/auth/whoami"):
            answer = {"grants": [{"tenant": TENANT, "role": "owner" if user["admin"] else "editor"}]}
            if user["change"]:
                answer["password_change_required"] = True
            return 200, answer
        if (method, path) == ("POST", "/v1/account/password"):
            if body["current_password"] != user["password"] or body["new_password"] == user["password"]:
                return 400, {}
            user.update(password=body["new_password"], change=False)
            self.tokens = {k: v for k, v in self.tokens.items() if v != who}
            return 204, {}
        if user["change"]:
            return 403, {"code": "password_change_required"}
        if (method, path) == ("POST", "/v1/users"):
            if not user["admin"] or body.get("tenant") != TENANT or body.get("role") != "editor":
                return 403, {}
            self.users[body["email"]] = {"password": body["password"], "change": self.change_required, "admin": False}
            return 201, {"id": "u-person", "email": body["email"]}
        if tenant != TENANT:
            return 400, {"code": "tenant_required"}
        if (method, path) == ("GET", "/v1/m/sessions/workspaces"):
            return 200, {"items": [] if user["admin"] else [
                {"name": "My files", "workspace_ref": "ws_mine", "root_path": "/var/lib/olivares/files/tenant-t-0001/u-person"}]}
        if (method, path) == ("POST", "/v1/m/sessions/workspaces/ws_mine/terminals") and not user["admin"]:
            return self.terminal_status, {"terminal": "term1"} if self.terminal_status == 201 else {}
        if (method, path) == ("POST", "/v1/m/sessions/workspaces/ws_mine/terminals/term1/input"):
            self.input += body["data"]
            return 200, {}
        if (method, path) == ("DELETE", "/v1/m/sessions/workspaces/ws_mine/terminals/term1"):
            self.closed = True
            return 200, {"closed": True}
        return 404, {"code": "not_found"}

    def terminal_output(self, port, path, token, tenant, seconds):
        """The shell's output: the pty echoes the typed line, then the commands print."""
        self.calls.append(("STREAM", path, None, tenant))
        if path != "/v1/m/sessions/workspaces/ws_mine/terminals/term1/stream" or self.tokens.get(token) is None:
            return None
        written = re.search(r"printf '%s\\n' (\S+) >", self.input)
        out = self.input.replace("\n", "\r\n")
        out += boot.BEGIN + "\r\n"
        out += "domain=%s\r\n" % self.domain
        out += "read=%s\r\n" % (written.group(1) if written and self.reads_back else "")
        out += "label=%s\r\n" % self.label
        out += "home=%s\r\n" % HOME
        return out + boot.END + "\r\n"


class FakeGuest:
    """The administrator's serial session on the installed guest. What is written is echoed, as a console does; a line
    typed at a prompt that does not echo is kept in hidden and never shown."""
    between = boot.VM.between

    def __init__(self, product, audit="<no matches>\n", enforcing="Enforcing", sudo_cached_for_audit=True, tools=True,
                 setup_status=None):
        self.product, self.audit, self.enforcing, self.tools = product, audit, enforcing, tools
        self.setup_status = setup_status
        self.sudo_cached_for_audit = sudo_cached_for_audit
        self.port, self.text, self.hidden, self.pending, self.cached = 18443, "", [], None, False

    def log(self):
        return self.text

    def say(self, out):
        self.text += boot.BEGIN + "\n" + out + boot.END + "\n[bootcheck@olivares ~]$ "

    def say_whole(self, out):
        """OUT as sent_whole's command line prints it: each line tagged, then the digest of the text."""
        self.say("".join("@@LINE %s\n" % line for line in out.splitlines())
                 + "@@DIGEST %s  -\n" % hashlib.sha256(out.encode()).hexdigest())

    def console_write(self, data):
        if self.pending:
            then, self.pending = self.pending, None
            self.hidden.append(data.rstrip("\n"))
            self.text += "\n"
            then(data.rstrip("\n"))
            return
        self.text += data
        if "BC_START=$(date +%s)" in data:
            self.say("start=1789000000\n")
        elif "sudo -v" in data:
            self.sudo(lambda: self.say("[sudo] password for bootcheck: \nsudo-ready\n"))
        elif "read -rs" in data:
            self.text += "product password: "
            self.pending = lambda typed: setattr(self, "product_password", typed)
        elif "/v1/setup" in data:
            ok = (self.cached and "$(sudo -n cat /var/lib/olivares-appliance/setup-token)" in data
                  and '"$BC_PW"' in data and getattr(self, "product_password", ""))
            if ok and self.setup_status is None:
                email = re.search(r'"email":"([^"]+)"', data).group(1)
                self.product.setup(email, self.product_password)
            self.say("setup HTTP %s\n" % (self.setup_status or ("201" if ok else "403")))
        elif "ausearch" in data:
            if not self.tools:
                self.say_whole("sudo: ausearch: command not found\n")
            elif self.sudo_cached_for_audit:
                self.say_whole(self.enforcing + "\n" + self.audit)
            else:
                self.cached = False
                self.sudo(lambda: self.say_whole(self.enforcing + "\n" + self.audit))
        else:
            self.text += "[bootcheck@olivares ~]$ "

    def sudo(self, then):
        if self.cached:
            then()
            return
        self.text += "[sudo] password for bootcheck: "

        def answered(typed):
            self.cached = typed == LINUX_PASSWORD
            then()
        self.pending = answered


def journey(product=None, **guest):
    product = product or FakeProduct()
    vm = FakeGuest(product, **guest)
    checks, evidence = {}, {}
    with patch.object(boot.time, "sleep"), patch.object(boot, "api", side_effect=product.api), \
         patch.object(boot, "terminal_output", side_effect=product.terminal_output):
        boot.person_terminal(vm, LINUX_PASSWORD, checks, evidence)
    return checks, evidence, vm, product


class PersonTerminal(unittest.TestCase):
    def test_a_person_opens_a_terminal_and_writes_their_home_with_no_denial(self):
        checks, evidence, vm, product = journey()
        self.assertEqual({name: checks[name] for name in boot.PERSON_CHECKS}, dict.fromkeys(boot.PERSON_CHECKS, True))
        found = evidence["person_terminal"]
        self.assertEqual(found["shell"]["domain"], DOMAIN)
        self.assertEqual(found["shell"]["label"], LABEL)
        self.assertEqual(found["shell"]["home"], HOME)
        self.assertEqual(found["terminal_denials"], [])
        self.assertTrue(product.closed)
        # The person is made the product's own way and the terminal is the console's: their folder, their session.
        person = next(c for c in product.calls if c[:2] == ("POST", "/v1/users"))
        self.assertEqual((person[2]["role"], person[2]["tenant"]), ("editor", TENANT))
        opened = next(c for c in product.calls if c[:2] == ("POST", "/v1/m/sessions/workspaces/ws_mine/terminals"))
        self.assertEqual(opened[3], TENANT)
        # The denials are read from the check's own start, not from boot.
        self.assertIn("-ts $(LC_ALL=C date -d @$BC_START +%x) $(LC_ALL=C date -d @$BC_START +%H:%M:%S)", vm.text)
        self.assertIn("-m AVC,USER_AVC,SELINUX_ERR", vm.text)

    def test_no_secret_reaches_the_serial_log_the_evidence_or_this_host(self):
        checks, evidence, vm, product = journey()
        admin = product.users[boot.ADMIN_EMAIL]["password"]
        person = product.users[boot.PERSON_EMAIL]["password"]
        self.assertTrue(checks["person-created"])
        # Typed only at prompts that do not echo: sudo's (the administrator's) and read -s's (the product's).
        self.assertEqual(vm.hidden, [LINUX_PASSWORD, admin])
        shown = json.dumps(evidence)
        for secret in (LINUX_PASSWORD, admin, person, SETUP_TOKEN):
            self.assertNotIn(secret, vm.text)
            self.assertNotIn(secret, shown)
        # The setup token is read on the guest from its root-only file and sent from there.
        self.assertFalse(any(c[1] == "/v1/setup" for c in product.calls))

    def test_a_password_the_person_must_change_is_changed_first(self):
        checks, _, _, product = journey(FakeProduct(change_required=True))
        self.assertTrue(checks["person-home-write-read"])
        self.assertTrue(any(c[:2] == ("POST", "/v1/account/password") for c in product.calls))
        checks, _, _, _ = journey(FakeProduct(change_required=False))
        self.assertTrue(checks["person-home-write-read"])

    def test_a_denial_for_the_terminal_or_the_home_fails(self):
        for audit, expected in (("<no matches>\n", True),
                                (PORTAL_AVC + "\n", True),  # another domain's denial is no-selinux-denial's to judge
                                (TERMINAL_AVC + "\n", False),
                                (HOME_AVC + "\n", False),
                                ("----\ntime->Sun Nov 15 21:00:00 2026\n" + PORTAL_AVC + "\n" + TERMINAL_AVC + "\n", False)):
            with self.subTest(audit=audit):
                checks, evidence, _, _ = journey(audit=audit)
                self.assertEqual(checks["person-terminal-no-avc"], expected)
                self.assertEqual(evidence["person_terminal"]["terminal_denials"],
                                 [line for line in audit.splitlines() if line in (TERMINAL_AVC, HOME_AVC)])

    def test_the_denials_are_read_whether_or_not_sudo_asks_again(self):
        checks, _, vm, product = journey(sudo_cached_for_audit=False)
        self.assertTrue(checks["person-terminal-no-avc"])
        self.assertEqual(vm.hidden, [LINUX_PASSWORD, product.users[boot.ADMIN_EMAIL]["password"], LINUX_PASSWORD])

    def test_permissive_or_an_unmeasured_read_fails_closed(self):
        for guest in ({"enforcing": "Permissive"}, {"tools": False}, {"audit": ""}):
            with self.subTest(guest=guest):
                checks, _, _, _ = journey(**guest)
                self.assertTrue(checks["person-home-write-read"])
                self.assertFalse(checks["person-terminal-no-avc"])

    def test_a_terminal_outside_its_domain_or_home_label_fails(self):
        for product, opens, writes in (
                (FakeProduct(domain="system_u:system_r:olivares_t:s0"), False, True),
                (FakeProduct(label="system_u:object_r:olivares_tool_home_t:s0"), True, False),
                (FakeProduct(reads_back=False), True, False),
                (FakeProduct(terminal_status=403), False, False)):
            with self.subTest(domain=product.domain, label=product.label, status=product.terminal_status,
                              reads_back=product.reads_back):
                checks, _, _, _ = journey(product)
                self.assertTrue(checks["person-created"])
                self.assertEqual(checks["person-terminal-opens"], opens)
                self.assertEqual(checks["person-home-write-read"], writes)
                # Zero denials prove nothing about a terminal that did not run and write.
                self.assertEqual(checks["person-terminal-no-avc"], opens and writes)

    def test_an_unreachable_api_fails_every_part(self):
        product = FakeProduct()
        vm = FakeGuest(product)
        checks, evidence = {}, {}
        with patch.object(boot.time, "sleep"), \
             patch.object(boot, "api", side_effect=ConnectionRefusedError(111, "Connection refused")), \
             patch.object(boot, "terminal_output", side_effect=product.terminal_output):
            boot.person_terminal(vm, LINUX_PASSWORD, checks, evidence)
        self.assertEqual({name: checks[name] for name in boot.PERSON_CHECKS}, dict.fromkeys(boot.PERSON_CHECKS, False))
        self.assertIn("Connection refused", evidence["person_terminal"]["error"])

    def test_a_refused_setup_fails_every_part(self):
        for guest in ({"setup_status": "403"}, {"setup_status": "000"}, {"tools": False, "setup_status": "127"}):
            with self.subTest(guest=guest):
                checks, evidence, _, product = journey(**guest)
                self.assertEqual({name: checks[name] for name in boot.PERSON_CHECKS},
                                 dict.fromkeys(boot.PERSON_CHECKS, False))
                self.assertFalse(any(c[1] == "/v1/auth/login" for c in product.calls))
                self.assertIn("setup", evidence["person_terminal"]["error"])

    def test_the_terminal_stream_is_decoded_until_the_end_marker(self):
        frames = (b": connected\n\nevent: replay\ndata: {\"end\":40}\n\n"
                  + b"event: out\ndata: {\"o\":0,\"d\":\"%s\"}\n\n" % base64.b64encode(b"echo x\r\n" + boot.BEGIN.encode())
                  + b": ping\n\n"
                  + b"event: out\ndata: {\"o\":20,\"d\":\"%s\"}\n\n" % base64.b64encode(b"\r\nread=x\r\n" + boot.END.encode() + b"\r\n")
                  + b"event: out\ndata: {\"o\":40,\"d\":\"%s\"}\n\n" % base64.b64encode(b"never read"))
        self.assertEqual(boot.sse_output(io.BytesIO(frames), time.time() + 60),
                         "echo x\r\n" + boot.BEGIN + "\r\nread=x\r\n" + boot.END + "\r\n")
        ended = b"event: out\ndata: {\"o\":0,\"d\":\"%s\"}\n\nevent: exit\ndata: {\"code\":1}\n\n" % base64.b64encode(b"bash: no")
        self.assertEqual(boot.sse_output(io.BytesIO(ended), time.time() + 60), "bash: no")


# Recorded serial consoles. The seedless disk image's first boot: agetty's issue with the console setup file of
# appliance/layer/base/consolesetup.go, which shows the one-time setup token while no administrator exists. The
# installed ISO system: the product's first start, whose stdout reaches the console with its token.
RECORDED_TOKEN = "olst_" + "MZXW6YTBOI2DQNRUGEZTMNZYHE3TCMRTGQ2TMNZYHE"
DISK_CONSOLE = (
    "\r\nAlmaLinux 10.1 (Heliotrope Lion)\r\nKernel 6.12.0-124.8.1.el10_1.x86_64 on x86_64\r\n\r\n"
    "No administrator exists on this machine yet. Make the first one in the product console's first run:\r\n"
    "open https://10.0.2.15:8443/setup and enter this one-time setup token: %s\r\n"
    "The first run then makes your host account, for Cockpit (https://10.0.2.15:9090) and SSH.\r\n"
    "The token stops working once that account exists.\r\n\r\n"
    "olivares login: " % RECORDED_TOKEN)
ISO_CONSOLE = (
    "[  OK  ] Started olivares.service - Olivares AI.\r\n"
    "olivares[1302]: first-boot setup: open https://10.0.2.15:8443/setup with the one-time setup token %s\r\n"
    "\r\nolivares login: bootcheck\r\nPassword: \r\n[bootcheck@olivares ~]$ " % RECORDED_TOKEN)


class SerialLogs(unittest.TestCase):
    def test_no_setup_token_reaches_a_serial_log_or_the_evidence_left_for_upload(self):
        # The qualification job uploads DIR's *.log and *.json for 7 days; each VM's serial.log (the installer's and
        # the disk image's, in a directory of its own) carried that VM's setup token, and so did evidence read from it.
        # The disk image's copy of tty1 (tty1.log), where the check reads the token, carries it by design.
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp, "boot")

            class Recorded:
                def __init__(self, work, iso, port, offline=False, **_):
                    self.work = work
                    (work / "serial.log").write_text(ISO_CONSOLE)

                def stop(self):
                    pass

            def check(vm, checks, evidence, *_):
                evidence["installed_boot_problems"] = ISO_CONSOLE.splitlines()

            def disk_image(disk, work, offline, checks, evidence):
                Recorded(work, disk, 0)
                (work / "serial.log").write_text(DISK_CONSOLE)
                (work / "tty1.log").write_text("@@tty1-begin\n" + DISK_CONSOLE + "\n@@tty1-end\n")
                evidence["disk_image"] = {"console": DISK_CONSOLE}

            with patch.object(boot, "VM", Recorded), patch.object(boot, "check", side_effect=check), \
                 patch.object(boot, "boot_disk_image", side_effect=lambda disk, work, *rest: (
                     work.mkdir(), disk_image(disk, work, *rest))), \
                 patch.object(boot, "iso_file", return_value=Path(tmp, "installer.iso")), \
                 patch.object(boot.signal, "signal"), patch("sys.stdout", io.StringIO()):
                boot.main(["--iso", "installer.iso", "--sha256", "0" * 64, "--work", str(work),
                           "--disk", str(Path(tmp, "server.qcow2"))])
            for path in (work / "serial.log", work / "disk-image/serial.log", work / "disk-image/tty1.log",
                         work / "boot-check.json"):
                with self.subTest(path=path.name):
                    text = path.read_text()
                    self.assertNotIn(RECORDED_TOKEN, text)
                    self.assertNotRegex(text, r"olst_(?!REDACTED)")
                    self.assertIn("setup token", text)  # blanked, not dropped: the rest of the log stays
            self.assertIn(b"one-time setup token: olst_REDACTED\r\n", (work / "disk-image/serial.log").read_bytes())


class FakeLogin:
    """The installed system's serial console at its login prompt, as agetty and login show it: the user name is
    echoed, and login asks for the password only after DELAY reads of the console (a slow first boot). A line typed
    before that prompt is echoed, as the tty does; one typed at the prompt is not."""
    between = boot.VM.between

    def __init__(self, delay):
        self.delay, self.state, self.hidden = delay, "login", []
        self.text = "\nAlmaLinux 10.1 (Heliotrope Lion)\nKernel 6.12.0 on x86_64\n\nolivares login: "

    def log(self):
        if self.state == "asking":
            self.delay -= 1
            if self.delay <= 0:
                self.text, self.state = self.text + "Password: ", "password"
        return self.text

    def console_write(self, data):
        if self.state == "password":
            self.hidden.append(data.rstrip("\n"))
            self.text, self.state = self.text + "\n[bootcheck@olivares ~]$ ", "shell"
            return
        self.text += data
        if self.state == "login" and data == boot.USER + "\n":
            self.state = "asking"
        elif self.state == "shell" and boot.SAY_BEGIN in data:
            self.text += boot.BEGIN + "\nrunning\n" + boot.END + "\n[bootcheck@olivares ~]$ "


class FakeShell(FakeLogin):
    """FakeLogin whose shell runs the typed check line with bash, a systemctl stub answering STATE and listing FAILED,
    and CONSOLE written on the console right after the begin marker, as systemd's status lines reach ttyS0."""

    def __init__(self, state, failed="", console=""):
        super().__init__(1)
        self.answers, self.console = (state, failed), console

    def console_write(self, data):
        if self.state != "shell" or boot.SAY_BEGIN not in data:
            return FakeLogin.console_write(self, data)
        out = run_with_systemctl(data, *self.answers)
        first, _, rest = out.partition("\n")
        self.text += data + first + "\n" + (self.console + "\n" if self.console else "") + rest + "[bootcheck@olivares ~]$ "


KDUMP = "[\x1b[0;32m  OK  \x1b[0m] Finished \x1b[0;1;39mkdump.service\x1b[0m - Crash recovery kernel arming."


def run_with_journal(command, failed=""):
    """COMMAND run by bash with stubs: systemctl lists FAILED and says each unit's status, journalctl gives the unit's
    line of this boot, and sudo runs what it is given."""
    with tempfile.TemporaryDirectory() as stub:
        stubs = {
            "systemctl": '#!/bin/sh\ncase "$1" in is-system-running) echo running;; --failed) [ -z "$FAILED" ] || echo "$FAILED";;\n'
                         '  status) for u; do :; done; printf "x %s - The unit\\n     Loaded: loaded\\n'
                         '     Active: failed (Result: timeout)\\n" "$u";; esac\n',
            "journalctl": '#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -u ] && u=$2; shift; done\n'
                          'echo "[   12.345678] localhost systemd[1]: $u: Failed with result \'timeout\'."\n',
            "sudo": '#!/bin/sh\nexec "$@"\n',
        }
        for name, body in stubs.items():
            Path(stub, name).write_text(body)
            Path(stub, name).chmod(0o755)
        env = {"PATH": stub + ":/usr/bin:/bin", "FAILED": failed}
        return subprocess.run(["bash", "-c", command], capture_output=True, text=True, env=env, timeout=30).stdout


class FailedUnitJournals(unittest.TestCase):
    """A failed unit leaves what systemctl status and its journal of this boot say in the evidence, so a red names its
    cause: plymouth-start.service failed in a Server installer's boot, and the evidence held only its name."""

    PLYMOUTH = "plymouth-start.service loaded failed failed Show Plymouth Boot Screen"

    def installer(self, failed, typed):
        def shell(command):
            typed.append(command)
            if "systemctl" not in command and "journalctl" not in command:
                return ""
            return "\n" + KDUMP + "\n" + run_with_journal(command, failed)  # a status line PID 1 writes meanwhile
        return shell

    def test_a_failed_installer_unit_leaves_its_status_and_journal(self):
        typed = []
        checks, evidence = run_check(installer=self.installer(self.PLYMOUTH, typed))
        for command in typed:  # typed key by key on the installer's TTY2: every character has its key
            boot.VM.type(Mock(), command)
        self.assertFalse(checks["no-failed-unit"])
        journal = evidence["installer_failed_unit_journals"]["plymouth-start.service"]
        self.assertIn("Active: failed (Result: timeout)", journal)
        self.assertIn("plymouth-start.service: Failed with result 'timeout'.", journal)
        self.assertNotIn("kdump", journal)  # a console line is not the unit's journal

    def test_every_line_of_a_journal_command_reaches_the_installers_serial_port(self):
        # VM.installer_shell types `COMMAND >/dev/ttyS0 2>&1` on TTY2: with a COMMAND of several pipelines only the last
        # was redirected, and systemctl status's lines stayed on TTY2's screen.
        class TypedShell:
            """TTY2's root shell as VM.installer_shell reaches it: the typed line is run by bash with the stubs, and only
            what it writes to /dev/ttyS0 is the serial port's; its standard output is TTY2's screen."""
            serial = ""
            between = boot.VM.between

            def keys(self, *names):
                pass

            def log(self):
                return self.serial

            def type(self, text):
                with tempfile.TemporaryDirectory() as tmp:
                    port = Path(tmp, "ttyS0")
                    port.write_text("")
                    # The serial port is a device: a redirect to it appends, which a file stand-in does with >>.
                    run_with_journal(text.replace(">/dev/ttyS0", ">>" + str(port)), self.PLYMOUTH)
                    self.serial += port.read_text()

        shell = TypedShell()
        shell.PLYMOUTH = self.PLYMOUTH
        with patch.object(boot.time, "sleep"):
            journals = boot.failed_unit_journals([self.PLYMOUTH], lambda command: boot.VM.installer_shell(shell, command))
        journal = journals["plymouth-start.service"]
        self.assertIn("Active: failed (Result: timeout)", journal)
        self.assertIn("plymouth-start.service: Failed with result 'timeout'.", journal)

    def test_a_clean_installer_reads_no_journal(self):
        typed = []
        checks, evidence = run_check(installer=self.installer("", typed))
        self.assertTrue(checks["no-failed-unit"])
        self.assertEqual(evidence["installer_failed_unit_journals"], {})
        self.assertEqual([command for command in typed if "journalctl" in command], [])

    def test_only_a_unit_name_is_typed_into_a_shell(self):
        typed = []
        run_check(installer=self.installer("$(reboot).service loaded failed failed X\n" + self.PLYMOUTH, typed))
        journals = [command for command in typed if "journalctl" in command]
        self.assertEqual(len(journals), 1, journals)
        self.assertNotIn("reboot", journals[0])

    def test_a_failed_unit_of_the_installed_system_leaves_its_journal_read_with_sudo(self):
        ran = []

        def console(vm, password, command, seconds=300):
            ran.append(command)
            return "\n" + run_with_journal(command)

        checks, evidence = run_check(units=answer("degraded", "kdump.service loaded failed failed Crash recovery kernel arming"),
                                     console=console)
        self.assertFalse(checks["no-failed-unit"])
        journal = evidence["installed_failed_unit_journals"]["kdump.service"]
        self.assertIn("kdump.service: Failed with result 'timeout'.", journal)
        self.assertTrue(ran and all("sudo " in command for command in ran), ran)


class ConsoleStatusLines(unittest.TestCase):
    """A server guest answered «running» with no failed unit while systemd's status line for kdump.service reached the
    same serial console between the markers: no-failed-unit read that line as the state and failed the image build. A
    line the console carries is never the commands' answer; a failed unit or a degraded state still fails."""

    def test_a_status_line_between_the_markers_is_not_the_state(self):
        checks, evidence = run_check(units=answer("running", console=KDUMP))
        self.assertTrue(checks["no-failed-unit"], evidence.get("installed_units"))
        self.assertEqual(evidence["installed_state"], "running")

    def test_a_failed_unit_or_a_degraded_state_still_fails_with_a_status_line(self):
        for state, failed in (("degraded", "mcelog.service loaded failed failed Machine Check Exception Logging Daemon"),
                              ("running", "kdump.service loaded failed failed Crash recovery kernel arming"),
                              ("degraded", "")):
            with self.subTest(state=state, failed=failed):
                checks, _ = run_check(units=answer(state, failed, console=KDUMP))
                self.assertFalse(checks["no-failed-unit"])

    def test_the_installers_failed_units_are_read_the_same_way(self):
        typed = []
        shell = installer_shell(console=KDUMP)
        checks, evidence = run_check(installer=lambda command: typed.append(command) or shell(command))
        for command in typed:  # typed key by key on the installer's TTY2: every character has its key
            boot.VM.type(Mock(), command)
        self.assertTrue(checks["no-failed-unit"], evidence.get("installer_failed_units"))
        self.assertEqual(evidence["installer_failed_units"], "")
        checks, evidence = run_check(installer=installer_shell("anaconda.service loaded failed failed Anaconda", KDUMP))
        self.assertFalse(checks["no-failed-unit"])
        self.assertIn("anaconda.service", evidence["installer_failed_units"])

class ConsoleLogin(unittest.TestCase):
    def test_the_password_is_typed_only_at_the_password_prompt(self):
        # The login typed the password 3 s after the user name: on a slow first boot login had not asked yet, so the
        # tty echoed the password into serial.log.
        for delay in (1, 40):
            with self.subTest(delay=delay):
                vm = FakeLogin(delay)
                with patch.object(boot.time, "sleep"):
                    units = boot.installed_failed_units(vm, LINUX_PASSWORD, 0)
                self.assertEqual(units, "\nrunning\n")
                self.assertEqual(vm.hidden, [LINUX_PASSWORD])
                self.assertNotIn(LINUX_PASSWORD, vm.text)

    def test_no_password_prompt_types_no_password(self):
        vm = FakeLogin(10 ** 9)
        with patch.object(boot.time, "sleep"):
            self.assertIsNone(boot.installed_failed_units(vm, LINUX_PASSWORD, 0))
        self.assertEqual(vm.hidden, [])
        self.assertNotIn(LINUX_PASSWORD, vm.text)

    def test_a_slow_first_boot_is_waited_for_and_its_time_is_recorded(self):
        # Run 3p's GNOME guest, booted beside the server guest on the image job's runner, offered its serial login only
        # after boot-check's 900 s had run out; booted alone on a lab host it offered it 60 s after the install. The wait
        # covers a loaded runner, and the seconds the installed system took are kept for the evidence.
        clock = [0.0]
        vm = FakeLogin(1)
        prompt = vm.text
        vm.text = "\nBooting `AlmaLinux\n"
        def log():
            if vm.state == "login" and clock[0] >= 1000 and not vm.text.endswith(prompt):
                vm.text += prompt
            return FakeLogin.log(vm)
        vm.log = log
        with patch.object(boot.time, "sleep", side_effect=lambda s: clock.__setitem__(0, clock[0] + s)), \
             patch.object(boot.time, "time", side_effect=lambda: clock[0]):
            units = boot.installed_failed_units(vm, LINUX_PASSWORD, 0)
        self.assertEqual(units, "\nrunning\n")
        self.assertGreaterEqual(vm.login_seconds, 1000)
        self.assertLess(vm.login_seconds, boot.INSTALLED_LOGIN_SECONDS)


class ServerTextInstallerReads(unittest.TestCase):
    """The Server text installer's TTY2 root shell recovers from a dropped quote or a missed serial marker, records the
    kernel command line, failed units, RPMs and lorax package log without serial console status noise, and fails
    no-failed-unit whenever any installer read stays unmeasured (None)."""

    def test_installer_shell_clears_an_unclosed_quote_and_retries_a_dropped_marker(self):
        class PoisonedTTY2:
            serial = ""
            unclosed_quote = True
            drop_end_once = True
            sent_keys = []
            between = boot.VM.between

            def keys(self, *names):
                self.sent_keys.append(names)
                if names == ("ctrl", "c"):
                    self.unclosed_quote = False

            def log(self):
                return self.serial

            def type(self, text):
                if self.unclosed_quote:
                    # Without Ctrl-C first, bash on TTY2 stays inside the unclosed quote from a prior dropped key.
                    return
                with tempfile.TemporaryDirectory() as tmp:
                    port = Path(tmp, "ttyS0")
                    port.write_text("")
                    subprocess.run(["bash", "-c", text.replace(">/dev/ttyS0", ">>" + str(port))],
                                   capture_output=True, text=True, timeout=30, check=True)
                    written = port.read_text()
                if self.drop_end_once:
                    self.drop_end_once = False
                    written = written.replace(boot.END, "@@CHECK-EN")
                self.serial += written

        tty2 = PoisonedTTY2()
        with patch.object(boot.time, "sleep"):
            out = boot.VM.installer_shell(tty2, boot.INSTALLER_CMDLINE.replace("/proc/cmdline", "/dev/null")
                                          .replace("cat /dev/null", "printf 'plymouth.enable=0 rd.plymouth=0\\n'"))
        self.assertIsNotNone(out)
        self.assertEqual(boot.tagged(out, boot.LINE_TAG), ["plymouth.enable=0 rd.plymouth=0"])
        self.assertEqual(tty2.sent_keys[0], ("ctrl", "alt", "f2"))
        self.assertIn(("ctrl", "c"), tty2.sent_keys)
        self.assertEqual(tty2.sent_keys[-1], ("ctrl", "alt", "f1"))

    def test_server_text_installer_records_cmdline_units_rpms_and_lorax_without_serial_noise(self):
        typed = []
        with tempfile.TemporaryDirectory() as tmp:
            cmdline_file = Path(tmp, "cmdline")
            cmdline_file.write_text("BOOT_IMAGE=/images/pxeboot/vmlinuz plymouth.enable=0 rd.plymouth=0\n")
            lorax_file = Path(tmp, "lorax-packages.log")
            lorax_file.write_text("anaconda-core-40.22.3.26-1.el10\nlorax-40.13-1.el10\n")
            rpm_stub = Path(tmp, "rpm")
            rpm_stub.write_text("#!/bin/sh\nprintf 'olivares-1.0.0-1.el10.x86_64\\nanaconda-core-40.22.3.26-1.el10.x86_64\\n'\n")
            rpm_stub.chmod(0o755)
            systemctl_stub = Path(tmp, "systemctl")
            systemctl_stub.write_text("#!/bin/sh\nexit 0\n")
            systemctl_stub.chmod(0o755)

            def shell(command):
                typed.append(command)
                rewritten = (command.replace("/proc/cmdline", str(cmdline_file))
                             .replace("/root/lorax-packages.log", str(lorax_file)))
                ran = subprocess.run(["bash", "-c", rewritten], capture_output=True, text=True, timeout=30,
                                     env={"PATH": tmp + ":/usr/bin:/bin"}).stdout
                return "\n" + KDUMP + "\n" + ran

            checks, evidence = run_check(commands=None, installer=shell)
        for command in typed:
            boot.VM.type(Mock(), command)
        self.assertTrue(checks["no-failed-unit"])
        self.assertEqual(evidence["installer_cmdline"],
                         "BOOT_IMAGE=/images/pxeboot/vmlinuz plymouth.enable=0 rd.plymouth=0")
        self.assertEqual(evidence["installer_failed_units"], "")
        self.assertEqual(evidence["installer_rpms"],
                         "anaconda-core-40.22.3.26-1.el10.x86_64\nolivares-1.0.0-1.el10.x86_64")
        self.assertEqual(evidence["installer_lorax_packages"],
                         "anaconda-core-40.22.3.26-1.el10\nlorax-40.13-1.el10")

    def test_unmeasured_installer_reads_fail_no_failed_unit(self):
        for missing in ("systemctl", "rpm -qa", "lorax-packages.log"):
            with self.subTest(missing=missing):
                def shell(command, target=missing):
                    return None if target in command else ""
                checks, evidence = run_check(commands=None, installer=shell)
                self.assertFalse(checks["no-failed-unit"], evidence)


# The ISO's own package lock, as inventory.py records it in /package-lock.json: the base RPMs of its BaseOS and AppStream
# repositories, the product's own packages beside them.
LOCK = {"packages": [
    dict(name="kernel", epoch="0", version="6.12.0", release="211.74.1.el10_2", arch="x86_64", path="BaseOS/kernel.rpm"),
    dict(name="kernel-core", epoch="0", version="6.12.0", release="211.74.1.el10_2", arch="x86_64",
         path="BaseOS/kernel-core.rpm"),
    dict(name="tzdata", epoch="0", version="2026f", release="1.el10", arch="noarch", path="BaseOS/tzdata.rpm"),
    dict(name="olivares", epoch="0", version="1.0.0", release="1", arch="x86_64", path="olivares/olivares.rpm")]}
LOCKED_RPMS = ("kernel|0|6.12.0|211.74.1.el10_2|x86_64\nkernel-core|0|6.12.0|211.74.1.el10_2|x86_64\n"
               "tzdata|0|2026f|1.el10|noarch\nolivares|0|1.0.0|1|x86_64\ngpg-pubkey|0|1|1|noarch\n")
LOCKED_KERNEL = "\n6.12.0-211.74.1.el10_2.x86_64\n"


class PackageLock(unittest.TestCase):
    """The installed system holds exactly the base RPMs of the lock the ISO carries, and boots its kernel: the image
    build's relock record named kernel 211.74.1 while the installed system booted 211.73.1."""

    def locked(self, rpms=LOCKED_RPMS, kernel=LOCKED_KERNEL, lock=LOCK, given=None):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            def iso_read(iso, path, target):
                self.assertEqual(path, boot.PACKAGE_LOCK)
                if lock is None:
                    return None, "%s could not be read from the ISO (not there)" % path
                target.write_text(json.dumps(lock))
                return target.read_text(), None
            if given is not None:
                (work / "given.json").write_text(json.dumps(given))
            evidence = {"installed_rpms": rpms, "installed_kernel": kernel}
            with patch.object(boot, "iso_read", side_effect=iso_read):
                verdict = boot.locked_base_packages(work / "server.iso", work, None if given is None else work / "given.json",
                                                    evidence)
        return verdict, evidence["base_package_comparison"]

    def test_the_check_is_always_reported(self):
        self.assertIn("locked-base-packages", boot.CHECKS)
        code, _, out = run_main(report=lambda vm, checks, evidence, *_: checks.update(dict.fromkeys(boot.CHECKS, True)))
        self.assertEqual(code, 1)
        self.assertRegex(out, r"(?m)^locked-base-packages +FAIL$")

    def test_an_install_of_the_locked_set_booting_the_locked_kernel_passes(self):
        verdict, comparison = self.locked()
        self.assertTrue(verdict, comparison)
        self.assertEqual(comparison["booted_kernel"], "6.12.0-211.74.1.el10_2.x86_64")
        self.assertEqual(comparison["locked_kernels"], ["6.12.0-211.74.1.el10_2.x86_64"])

    def test_an_install_of_another_kernel_fails_and_names_it(self):
        older = LOCKED_RPMS.replace("211.74.1", "211.73.1")
        verdict, comparison = self.locked(rpms=older, kernel=LOCKED_KERNEL.replace("211.74.1", "211.73.1"))
        self.assertFalse(verdict)
        self.assertIn("kernel-core|0|6.12.0|211.74.1.el10_2|x86_64", comparison["missing"])
        self.assertIn("kernel-core|0|6.12.0|211.73.1.el10_2|x86_64", comparison["unexpected"])

    def test_a_system_booting_a_kernel_the_lock_does_not_name_fails(self):
        # Its packages are the locked set, but GRUB booted another kernel (one left on the disk, or none read).
        for kernel in (LOCKED_KERNEL.replace("211.74.1", "211.73.1"), "", None):
            with self.subTest(kernel=kernel):
                verdict, comparison = self.locked(kernel=kernel)
                self.assertFalse(verdict)
                self.assertTrue(comparison["equal"])

    def test_an_iso_without_its_lock_fails_unmeasured(self):
        verdict, comparison = self.locked(lock=None)
        self.assertFalse(verdict)
        self.assertIn(boot.PACKAGE_LOCK, comparison["error"])

    def test_a_given_lock_must_be_the_one_the_iso_carries(self):
        verdict, _ = self.locked(given=LOCK)
        self.assertTrue(verdict)
        other = {"packages": [dict(row, release="211.73.1.el10_2") if row["name"].startswith("kernel") else row
                              for row in LOCK["packages"]]}
        verdict, comparison = self.locked(given=other, rpms=LOCKED_RPMS.replace("211.74.1", "211.73.1"),
                                          kernel=LOCKED_KERNEL.replace("211.74.1", "211.73.1"))
        self.assertFalse(verdict)
        self.assertIn("not the lock the ISO carries", comparison["error"])

    def test_the_check_reads_the_booted_kernel_on_the_installed_system(self):
        source = inspect.getsource(boot.check)
        self.assertIn('"%s; uname -r; %s\\n" % (SAY_BEGIN, SAY_END)', source)
        self.assertIn('evidence["installed_kernel"] = vm.between(mark, 60)', source)


RPM = ('#!/bin/sh\n[ "$1 $2 $3" = "-qa --qf %{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}\\n" ] || exit 1\n'
       'cat "$0.out"\n')


class StubConsole:
    """A serial console whose shell is a real bash: it runs each typed line with STUBS (a command's script, or a pair
    of its script and the text it prints from $0.out) first on PATH. DAMAGE (reading number, text) is what the console
    makes of the answer. sudo runs what it is given."""
    between = boot.VM.between

    def __init__(self, stubs, damage=lambda reading, text: text):
        self.stubs, self.damage, self.text, self.typed = stubs, damage, "[bootcheck@olivares ~]$ ", []

    def log(self):
        return self.text

    def console_write(self, data):
        self.typed.append(data)
        with tempfile.TemporaryDirectory() as stub:
            stubs = {"sudo": '#!/bin/sh\n[ "$1" != -n ] || shift\nexec "$@"\n', **self.stubs}
            for name, body in stubs.items():
                script, out = body if isinstance(body, tuple) else (body, "")
                Path(stub, name).write_text(script)
                Path(stub, name).chmod(0o755)
                Path(stub, name + ".out").write_text(out)
            out = subprocess.run(["bash", "-c", data], capture_output=True, env={"PATH": stub + ":/usr/bin:/bin"},
                                 timeout=30).stdout.decode(errors="replace")
        self.text += data + self.damage(len(self.typed), out) + "[bootcheck@olivares ~]$ "

    def installer_shell(self, command):
        """VM.installer_shell's command line, with the console in place of the installer's serial port."""
        mark = len(self.text)
        self.console_write("exec 3>&1 >/dev/null; %s >&3; %s >&3 2>&1; %s >&3\n" % (boot.SAY_BEGIN, command, boot.SAY_END))
        return self.between(mark, 1)


class InstalledPackageList(unittest.TestCase):
    """The serial console doubled one character of the installed system's list, «6.12..0» for «6.12.0», and an image
    build failed with the locked packages installed. A list counts only when it is what its digest says."""

    def read(self, packages=LOCKED_RPMS, damage=lambda reading, text: text):
        console = StubConsole({"rpm": (RPM, packages)}, damage)
        with patch.object(boot.time, "sleep"):
            listed, readings = boot.whole(lambda command: boot.serial_run(console, command), boot.INSTALLED_RPMS)
        self.assertEqual(len(readings), len(console.typed))
        return listed, readings

    def verdict(self, listed, readings):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = {"installed_rpms": listed, "installed_rpms_readings": readings, "installed_kernel": LOCKED_KERNEL}
            with patch.object(boot, "iso_read", return_value=(json.dumps(LOCK), None)):
                return boot.locked_base_packages(Path(tmp, "server.iso"), Path(tmp), None, evidence), evidence["base_package_comparison"]

    def test_a_whole_list_is_read_once_and_compared(self):
        listed, readings = self.read()
        self.assertEqual(readings, ["whole"])
        self.assertEqual(sorted(listed.split()), sorted(LOCKED_RPMS.split()))
        self.assertTrue(self.verdict(listed, readings)[0])

    def test_a_list_the_console_damaged_is_asked_for_again(self):
        for name, damage in (("doubled", lambda text: text.replace("6.12.0", "6.12..0", 1)),
                             ("dropped", lambda text: text.replace("kernel-core", "kernelcore", 1)),
                             ("lost line", lambda text: re.sub(r"@@LINE kernel-core.*\n", "", text)),
                             ("status line inside a line", lambda text: text.replace("|6.12.0", "|6.1" + KDUMP + "\n2.0", 1)),
                             ("digest", lambda text: re.sub(r"(@@DIGEST .)", r"\1\1", text)),
                             ("end marker", lambda text: text.replace(boot.END, "@@CHECK-ND@@"))):
            with self.subTest(name):
                listed, readings = self.read(damage=lambda reading, text: damage(text) if reading == 1 else text)
                self.assertEqual((len(readings), readings[-1]), (2, "whole"))
                self.assertTrue(self.verdict(listed, readings)[0])

    def test_a_status_line_between_whole_lines_is_not_the_list(self):
        listed, readings = self.read(damage=lambda _, text: text.replace("@@LINE ", KDUMP + "\n@@LINE ", 1))
        self.assertEqual(readings, ["whole"])
        self.assertNotIn("kdump", listed)

    def test_a_list_that_never_arrives_whole_fails_and_says_so(self):
        listed, readings = self.read(damage=lambda _, text: text.replace("6.12.0", "6.12..0", 1))
        self.assertIsNone(listed)
        self.assertEqual(len(readings), boot.WHOLE_READINGS)
        verdict, comparison = self.verdict(listed, readings)
        self.assertFalse(verdict)
        self.assertIn("did not arrive whole", comparison["error"])

    def test_another_package_still_fails_whatever_the_console_does(self):
        other = LOCKED_RPMS.replace("211.74.1", "211.73.1")
        verdict, comparison = self.verdict(*self.read(other))
        self.assertFalse(verdict)
        self.assertIn("kernel-core|0|6.12.0|211.73.1.el10_2|x86_64", comparison["unexpected"])
        # A console that shows the locked version of a package the guest does not have proves nothing.
        verdict, _ = self.verdict(*self.read(other, lambda _, text: text.replace("211.73.1", "211.74.1")))
        self.assertFalse(verdict)


class DamagedAnswers(unittest.TestCase):
    """The two readings of the audit and the installer's failed units pass when they name nothing bad, so a character
    the console damages could hide a denial or a unit. Only an answer that arrived whole is judged."""
    CAT = '#!/bin/sh\ncat "$0.out"\n'
    HOME_DENIAL = OTHER.replace("olivares_portal_t", "olivares_terminal_t")
    # An enriched record carries its interpreted fields after the separator 0x1d.
    ENRICHED = OTHER + '\x1dARCH=x86_64 SYSCALL=execve AUID="unset"'

    def audit(self, denials, damage=lambda reading, text: text, mode="Enforcing"):
        """no-selinux-denial's verdict on DENIALS read through installed_reads, and the console."""
        console = StubConsole({"getenforce": (self.CAT, mode + "\n"), "ausearch": (self.CAT, denials)}, damage)
        with patch.object(boot.time, "sleep"):
            _, audit, readings = boot.installed_reads(console, LINUX_PASSWORD)
        checks, evidence = run_check(reads=(BANNER, audit))
        return checks.get("no-selinux-denial", False), readings, console, evidence

    @staticmethod
    def once(damage):
        return lambda reading, text: damage(text) if reading == 1 else text

    def test_a_whole_audit_is_judged_as_before(self):
        for denials, mode, verdict in (("<no matches>\n", "Enforcing", True), (EXPECTED + "\n", "Enforcing", True),
                                       (OTHER + "\n", "Enforcing", False), (self.ENRICHED + "\n", "Enforcing", False),
                                       ("<no matches>\n", "Permissive", False)):
            with self.subTest(denials=denials, mode=mode):
                passed, readings, _, _ = self.audit(denials, mode=mode)
                self.assertEqual((passed, readings), (verdict, ["whole"]))

    def test_a_damaged_denial_is_read_again_and_still_fails(self):
        for name, damage in (("avc", lambda text: text.replace("avc:  denied", "avcc:  denied")),
                             ("denied", lambda text: text.replace("denied", "deied")),
                             ("source type", lambda text: text.replace("olivares_portal_t", "olivares_cmd_t")),
                             ("tag", lambda text: text.replace("@@LINE type", "@LINE type"))):
            with self.subTest(name):
                passed, readings, console, evidence = self.audit(EXPECTED + "\n" + OTHER + "\n", self.once(damage))
                self.assertFalse(passed)
                self.assertEqual((len(readings), readings[-1]), (2, "whole"))
                self.assertEqual(evidence["selinux_unexpected_denials"], [OTHER])
                self.assertIn("sudo env LC_ALL=C ausearch", console.typed[0])
                self.assertIn("sudo -n env LC_ALL=C ausearch", console.typed[1])

    def test_the_mode_is_under_the_digest(self):
        damage = lambda text: text.replace("Permissive", "Enforcing")
        passed, readings, _, _ = self.audit("<no matches>\n", self.once(damage), mode="Permissive")
        self.assertEqual((passed, len(readings)), (False, 2))

    def test_an_audit_that_never_arrives_whole_fails(self):
        for denials in ("<no matches>\n", OTHER + "\n"):
            passed, readings, _, _ = self.audit(denials, lambda _, text: text.replace("Enforcing", "Enforcingg"))
            self.assertEqual((passed, len(readings)), (False, boot.WHOLE_READINGS))

    def person(self, denials, damage=lambda reading, text: text, ausearch=CAT):
        """person-terminal-no-avc's verdict when the guest answers the audit through a real shell."""
        product = FakeProduct()
        vm = FakeGuest(product)
        console = StubConsole({"getenforce": (self.CAT, "Enforcing\n"), "ausearch": (ausearch, denials)}, damage)
        write = vm.console_write

        def console_write(data):
            if "ausearch" not in data:
                return write(data)
            mark = len(console.text)
            console.console_write("BC_START=1789000000; " + data)
            vm.text += console.text[mark:]
        vm.console_write = console_write
        checks, evidence = {}, {}
        with patch.object(boot.time, "sleep"), patch.object(boot, "api", side_effect=product.api), \
             patch.object(boot, "terminal_output", side_effect=product.terminal_output):
            boot.person_terminal(vm, LINUX_PASSWORD, checks, evidence)
        return checks["person-terminal-no-avc"], evidence["person_terminal"]["audit_readings"]

    def test_the_terminals_audit_is_read_the_same_way(self):
        self.assertEqual(self.person("<no matches>\n"), (True, ["whole"]))
        self.assertEqual(self.person(self.HOME_DENIAL + "\n"), (False, ["whole"]))
        hide = lambda text: text.replace("olivares_terminal_t", "olivares_terminal_")
        passed, readings = self.person(self.HOME_DENIAL + "\n", self.once(hide))
        self.assertEqual((passed, len(readings)), (False, 2))
        passed, readings = self.person("<no matches>\n", lambda _, text: text.replace("matches", "matchess"))
        self.assertEqual((passed, len(readings)), (False, boot.WHOLE_READINGS))

    def test_the_start_date_is_read_in_the_locale_it_is_written_in(self):
        """The installed system speaks en_US.UTF-8, whose dates write the year in four digits: there ausearch takes the C
        locale's 12/28/26 for the year 26 and answers an error alone. The date and ausearch are both in the C locale."""
        ausearch = ('#!/bin/sh\nwhile [ "$1" != -ts ]; do shift; done\ncase $LC_ALL,$2 in\n'
                    'C,[01][0-9]/[0-3][0-9]/[0-9][0-9]) cat "$0.out" ;;\n*) echo "Error - year is 26"; exit 1 ;;\nesac\n')
        self.assertEqual(self.person("<no matches>\n", ausearch=ausearch), (True, ["whole"]))
        self.assertEqual(self.person(self.HOME_DENIAL + "\n", ausearch=ausearch), (False, ["whole"]))

    def test_the_installers_failed_units_are_read_the_same_way(self):
        unit = "anaconda.service loaded failed failed Anaconda\n"
        spoil = lambda text: text.replace("@@LINE", "@LINE")
        for failed, damage, verdict, count in (
                ("", lambda _, text: text, True, 1), (unit, lambda _, text: text, False, 1),
                (unit, self.once(spoil), False, 2), ("", self.once(spoil), True, 2),
                ("", lambda _, text: spoil(text), False, boot.WHOLE_READINGS)):
            with self.subTest(failed=failed, count=count):
                console = StubConsole({"systemctl": (self.CAT, failed)}, damage)
                checks, evidence = run_check(
                    installer=lambda command: console.installer_shell(command) if command == boot.sent_whole(boot.LIST_FAILED) else "")
                self.assertEqual((checks["no-failed-unit"], len(evidence["installer_failed_units_readings"])), (verdict, count))

    def test_the_installers_console_has_a_key_for_every_character(self):
        boot.VM.type(Mock(), boot.sent_whole(boot.LIST_FAILED))


# The second boot, on the installed disk, at each answer erase_confirmation gives: the summary once the disk and «Use
# All Space» are picked, after «b», the spoke, after a wrong name, back at the summary, the spoke again, after «vda».
ERASE_HUB = ("Installation\n 1) [!] Erase confirmation          2) [x] Installation Destination\n"
             "        Erases vda: not confirmed               Automatic partitioning selected\n"
             "Please make a selection from the above ['b' to begin installation, 'q' to quit, 'r' to refresh]: ")
ERASE_SPOKE = ("Erase confirmation\n\nThis erases:\nvda (Virtio Block Device, 40 GiB)\n  vda2: xfs /boot\n"
               "Installed systems erased: AlmaLinux 10.3 (Purple Lion)\n\nEverything listed above is lost when the "
               "installation begins.\nTo erase it, type vda. To keep it, enter 'c' and change Installation Destination.\n")
ERASE_WRONG = ERASE_SPOKE + "\n'vdz' does not name the disks this erases; nothing is confirmed.\n"
ERASE_DONE = ERASE_HUB.replace("[!] Erase confirmation", "[x] Erase confirmation").replace(
    "Erases vda: not confirmed", "Confirmed: erases vda    ")




def disk_reading(writes=(4207616, 18), outside=0, **other):
    """A reading of the disk. The default is one scan of the installer: a read-only mount of each of the two XFS file
    systems (measured on the Server installer)."""
    counts = dict.fromkeys(boot.OTHER_COUNTS, 0)
    counts.update(zip(boot.WRITE_COUNTS, writes), **other)
    return {"counts": counts, "changed_sectors": 8192, "outside_logs": outside, "outside_logs_first": []}


TWO_SCANS = disk_reading((8415232, 36))


def run_erase(screens=None, readings=(disk_reading(), TWO_SCANS, TWO_SCANS), summary=ERASE_HUB):
    vm = Mock()
    vm.log.return_value = "Booting `Install Olivares AI Server"
    vm.answer.side_effect = list(screens or (ERASE_HUB, ERASE_SPOKE, ERASE_WRONG, ERASE_HUB, ERASE_SPOKE, ERASE_DONE))
    checks, evidence = {}, {"erase": {}}
    with patch.object(boot, "wait_for", return_value="Installation\n'b' to begin installation"), \
         patch.object(boot, "disk_state", side_effect=list(readings)), \
         patch.object(boot, "choose_all_space", return_value=summary), patch.object(boot.time, "sleep"):
        boot.erase_confirmation(vm, checks, evidence)
    return checks, evidence, vm


class EraseConfirmation(unittest.TestCase):
    """erase-needs-the-disk-name: on a disk that holds an installed system, the text installer erases nothing until the
    person types the disk's name in its Erase confirmation spoke (images/anaconda/addons/org_olivares_erase)."""

    def test_it_passes_when_only_the_disk_name_confirms_and_nothing_is_written(self):
        checks, evidence, vm = run_erase()
        self.assertIs(checks[boot.ERASE_CHECK], True)
        self.assertEqual(evidence["erase"]["verdicts"], dict.fromkeys(
            ("asked", "begin_refused", "listed", "wrong_name_kept", "confirmed_by_name"), True))
        typed = [call.args[0] for call in vm.answer.call_args_list]
        self.assertEqual(typed, ["b\n", "1\n", "vdz\n", "c\n", "1\n", "vda\n"])

    def test_it_fails_when_the_summary_does_not_ask(self):
        nothing = ERASE_HUB.replace("[!] Erase confirmation", "[x] Erase confirmation").replace(
            "Erases vda: not confirmed", "Nothing on the disks is erased")
        checks, _, _ = run_erase(summary=nothing)
        self.assertIs(checks[boot.ERASE_CHECK], False)

    def test_it_fails_when_a_wrong_name_confirms(self):
        checks, evidence, _ = run_erase(screens=(ERASE_HUB, ERASE_SPOKE, ERASE_SPOKE, ERASE_DONE, ERASE_SPOKE, ERASE_DONE))
        self.assertIs(checks[boot.ERASE_CHECK], False)
        self.assertIs(evidence["erase"]["verdicts"]["wrong_name_kept"], False)

    def test_it_fails_when_begin_leaves_the_summary(self):
        checks, _, _ = run_erase(screens=("Starting package installation process\n", ERASE_SPOKE, ERASE_WRONG, ERASE_HUB,
                                          ERASE_SPOKE, ERASE_DONE))
        self.assertIs(checks[boot.ERASE_CHECK], False)

    def fails(self, *readings):
        checks, evidence, _ = run_erase(readings=readings)
        self.assertIs(evidence["erase"]["disk_untouched"], False)
        self.assertIs(checks[boot.ERASE_CHECK], False)

    def test_it_fails_when_the_answers_write_to_the_disk(self):
        # The readings: at the summary, after the destination, at the end. A write after the destination is a FAIL, also
        # one over bytes the scan already wrote, and whatever its size.
        for end in ((8415232 + 512, 37), (8415232 + 65536, 37), (8415232, 37)):
            with self.subTest(end=end):
                self.fails(disk_reading(), TWO_SCANS, disk_reading(end))

    def test_the_installers_own_scans_are_recorded_not_counted(self):
        checks, evidence, _ = run_erase()
        self.assertIs(checks[boot.ERASE_CHECK], True)
        self.assertEqual(evidence["erase"]["disk_at_summary"], disk_reading())
        self.assertEqual(evidence["erase"]["disk_after_destination"], TWO_SCANS)
        self.assertEqual(evidence["erase"]["disk_at_end"], TWO_SCANS)

    def test_it_fails_when_the_destination_step_writes_more_than_the_first_scan(self):
        # The same content written again (a partition table with the same layout) changes no byte: the counts say it.
        for picked in ((8415232 + 512, 36), (8415232, 37)):
            with self.subTest(picked=picked):
                self.fails(disk_reading(), disk_reading(picked), disk_reading(picked))

    def test_it_fails_when_a_byte_changed_outside_the_logs_in_any_reading(self):
        first, second = disk_reading(outside=1), disk_reading((8415232, 36), outside=1)
        self.fails(first, second, second)
        self.fails(first, TWO_SCANS, TWO_SCANS)
        self.fails(disk_reading(), second, TWO_SCANS)
        self.fails(disk_reading(), second, second)
        self.fails(disk_reading(), TWO_SCANS, second)

    def test_it_fails_on_a_discard_or_a_failed_write(self):
        # Counted apart from the writes, where qemu counts them; a discard it does not count reads as zeros (below).
        for name in boot.OTHER_COUNTS:
            with self.subTest(name=name):
                second = disk_reading((8415232, 36), **{name: 1})
                self.fails(disk_reading(), TWO_SCANS, second)
                self.fails(disk_reading(), second, second)
                self.fails(disk_reading(**{name: 1}), second, second)

    def test_it_fails_when_a_reading_could_not_be_taken(self):
        for at in range(3):
            with self.subTest(at=at):
                readings = [disk_reading(), TWO_SCANS, TWO_SCANS]
                readings[at] = {"error": "unreadable"}
                self.fails(*readings)
        self.fails(*[{"error": "unreadable"}] * 3)

    def test_it_boots_the_iso_again_on_an_overlay_of_the_installed_disk_only_after_an_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "disk.qcow2").write_bytes(b"")
            for end in ("Press ENTER to exit", None):
                with self.subTest(end=end), patch.object(boot, "VM") as vm:
                    checks, evidence = {}, {"install_end": end}
                    boot.check_erase(work / "server.iso", work, True, None, checks, evidence)
                    vm.assert_not_called()
                    self.assertEqual(checks, {})
            with patch.object(boot, "VM") as vm, patch.object(boot, "erase_confirmation") as phase, \
                 patch.object(boot, "free_port", return_value=40000):
                checks, evidence = {}, {"install_end": COMPLETE, "installed_powered_off": True}
                boot.check_erase(work / "server.iso", work, True, ["boot"], checks, evidence)
                self.assertEqual(evidence["erase"], {})
                vm.assert_called_once_with(work / "erase", work / "server.iso", 40000, offline=True,
                                           backing=work / "disk.qcow2")
                phase.assert_called_once_with(vm.return_value, checks, evidence, ["boot"])
                vm.return_value.stop.assert_called_once_with()
                self.assertIs(checks[boot.ERASE_CHECK], False, "a phase that set nothing is a FAIL")

    def test_an_installed_system_that_did_not_shut_down_is_named_in_the_erase_evidence(self):
        # Its file systems are not clean, so the installer's scan writes outside the logs: the FAIL must not read as an
        # erase. It stays a FAIL.
        for end in ({"installed_powered_off": False}, {}):
            with self.subTest(end=end), tempfile.TemporaryDirectory() as tmp, patch.object(boot, "VM"), \
                 patch.object(boot, "erase_confirmation"), patch.object(boot, "free_port", return_value=40000):
                work, checks, evidence = Path(tmp), {}, {"install_end": COMPLETE, **end}
                (work / "disk.qcow2").write_bytes(b"")
                boot.check_erase(work / "server.iso", work, True, None, checks, evidence)
                self.assertIn("did not shut down", evidence["erase"]["installed_not_shut_down"])
                self.assertIs(checks[boot.ERASE_CHECK], False)

    def test_the_bytes_written_are_the_overlays_own_after_a_flush(self):
        # qemu-img reads the file; qemu keeps new clusters in its own table cache until a flush, which a stop does.
        mapped = json.dumps([{"start": 0, "length": 65536, "depth": 1, "data": True},
                             {"start": 65536, "length": 4096, "depth": 0, "data": True},
                             {"start": 69632, "length": 8192, "depth": 0, "data": False}])
        vm, calls = boot.VM.__new__(boot.VM), []
        vm.work, vm.qmp = Path("/nonexistent"), lambda name: calls.append(name) or {"return": {}}
        with patch.object(boot.subprocess, "run",
                          side_effect=lambda *_, **__: calls.append("map") or Mock(stdout=mapped)):
            self.assertEqual(vm.disk_written(), 4096)
        self.assertEqual(calls, ["stop", "map", "cont"])
        vm.qmp = Mock(return_value={"error": {}})
        with self.assertRaises(ValueError):
            vm.disk_written()
        source = inspect.getsource(boot.VM.__init__)
        self.assertIn('create = ["-o", "cluster_size=%d" % OVERLAY_CLUSTER, "-b", str(backing), "-F", "qcow2"] if backing',
                      source)
        self.assertEqual(boot.OVERLAY_CLUSTER, 4096)
        self.assertIn('"file=%s,if=virtio,format=qcow2,id=%s%s" % (work / "disk.qcow2", DISK,', source)
        self.assertIn('",discard=unmap" if backing else "")', source)

    def test_a_summary_that_asks_on_the_blank_disk_keeps_the_spokes_screen(self):
        # A blank disk erases nothing; when the summary asks anyway, the evidence names what the spoke read.
        _, evidence = run_check(summary=ERASE_HUB)
        self.assertIn("erase_spoke_on_blank_disk", evidence)
        _, evidence = run_check()
        self.assertNotIn("erase_spoke_on_blank_disk", evidence)

    def test_the_installed_system_is_shut_down_before_its_disk_is_booted_again(self):
        # The installed disk is booted again as a person's machine is left: shut down. Booted after qemu was killed under
        # it, the overlay took 13107200 bytes during the phase although the installation never began (measured).
        _, evidence = run_check()
        self.assertIs(evidence["installed_powered_off"], True)
        with tempfile.TemporaryDirectory() as tmp:
            vm = Mock(work=Path(tmp))
            done = subprocess.Popen(["true"]); done.wait()
            (Path(tmp) / "qemu.pid").write_text(str(done.pid))
            with patch.object(boot, "console_run") as run:
                self.assertIs(boot.power_off(vm, "pw", seconds=5), True)
            run.assert_called_once_with(vm, "pw", "sudo systemctl poweroff", seconds=60)
            alive = subprocess.Popen(["sleep", "30"])
            try:
                (Path(tmp) / "qemu.pid").write_text(str(alive.pid))
                with patch.object(boot, "console_run"), patch.object(boot.time, "sleep"):
                    self.assertIs(boot.power_off(vm, "pw", seconds=0), False)
            finally:
                alive.kill(); alive.wait()
            (Path(tmp) / "qemu.pid").unlink()
            with patch.object(boot, "console_run"):
                self.assertIs(boot.power_off(vm, "pw", seconds=5), False)

    def test_the_check_runs_after_the_installed_checks_and_before_the_disk_image(self):
        source = inspect.getsource(boot.main)
        self.assertLess(source.index("vm.stop()  # one VM at a time"), source.index("check_erase("))
        self.assertLess(source.index("check_erase("), source.index("boot_disk_image("))
        self.assertIn(boot.ERASE_CHECK, boot.CHECKS)


CLUSTER = 65536
XFS_AT, LOG_AT, LVM_AT = 1 << 20, 2 << 20, 3 << 20
LOG_END = LOG_AT + 64 * 4096


def xfs_superblock(lsn=1, crc=b"\1\2\3\4", copy=0, log=256, blocks=320):
    """The fields of an XFS superblock the check reads: 320 blocks of 4 KiB, 1024 in a group, the log of 64 blocks in
    group 0 at block 256, so it ends where the file system does."""
    block = bytearray(512)
    block[:4], block[4:8], block[48:56] = b"XFSB", struct.pack(">I", 4096), struct.pack(">Q", log)
    block[8:16] = struct.pack(">Q", blocks)
    block[84:88], block[96:100], block[124], block[126] = struct.pack(">I", 1024), struct.pack(">I", 64), 10, copy
    block[224:228], block[240:248] = crc, struct.pack(">Q", lsn)
    return bytes(block)


def installed_disk():
    disk = bytearray(4 << 20)
    disk[512:520] = b"EFI PART"
    disk[XFS_AT:XFS_AT + 512] = xfs_superblock()
    disk[LOG_AT:LOG_AT + 4] = b"\xfe\xed\xba\xbe"
    disk[LVM_AT:LVM_AT + 8] = b"LABELONE"
    return disk


class DiskReadings(unittest.TestCase):
    """disk_state: what the guest changed on the overlay, sector by sector against the installed disk."""

    SCAN = {XFS_AT: xfs_superblock(lsn=9, crc=b"\5\6\7\x08"), LOG_AT + 1024: b"\1" * 512, LOG_END - 512: b"\1" * 512}

    def reading(self, changes, zeroed=(), beneath=(), installed=None, shell="@@LINE synced\n", qmp=None):
        """disk_state on an overlay that holds CHANGES, {offset: bytes}, in whole clusters, and ZEROED clusters; its map
        also lists the clusters BENEATH, which only the installed disk holds."""
        installed, now = installed or installed_disk(), {}
        for at, data in changes.items():
            start = at - at % CLUSTER
            now.setdefault(start, bytearray(installed[start:start + CLUSTER]))[at - start:at - start + len(data)] = data
        with tempfile.TemporaryDirectory() as tmp:
            work, backing = Path(tmp) / "erase", Path(tmp) / "disk.qcow2"
            work.mkdir()
            backing.write_bytes(installed)
            (work / "disk.qcow2").write_bytes(b"".join(now[start] for start in sorted(now)))
            own = [{"start": start, "length": CLUSTER, "depth": 0, "present": True, "zero": False, "data": True,
                    "offset": at * CLUSTER} for at, start in enumerate(sorted(now))]
            own += [{"start": start, "length": CLUSTER, "depth": 0, "present": True, "zero": True, "data": False}
                    for start in zeroed]
            own += [{"start": start, "length": CLUSTER, "depth": 1, "present": True, "zero": False, "data": True,
                     "offset": start} for start in beneath]
            own += [{"start": 8 << 20, "length": 1 << 40, "depth": 0, "present": False, "zero": True, "data": False}]
            extents = {work / "disk.qcow2": own,
                       backing: [{"start": 0, "length": len(installed), "depth": 0, "present": True, "zero": False,
                                  "data": True, "offset": 0}]}
            vm = boot.VM.__new__(boot.VM)
            vm.work, vm.backing, vm.installer_shell = work, backing, Mock(return_value=shell)
            stats = dict.fromkeys(boot.WRITE_COUNTS + boot.OTHER_COUNTS, 0)
            vm.qmp = qmp or Mock(return_value={"return": [{"device": "ide2-cd0", "stats": {}},
                                                          {"device": boot.DISK, "stats": stats}]})
            with patch.object(boot, "disk_extents", side_effect=lambda path: extents[path]):
                return boot.disk_state(vm)

    def outside(self, changes, **other):
        reading = self.reading(self.SCAN | changes, **other)
        self.assertNotIn("error", reading)
        self.assertEqual(reading["outside_logs"], len(reading["outside_logs_first"]))
        return reading["outside_logs_first"]

    def test_a_scan_changes_only_the_logs_and_the_log_position(self):
        self.assertEqual(self.outside({}), [])
        self.assertEqual(self.reading({})["changed_sectors"], 0)

    def test_a_log_that_wrapped_begins_in_the_middle_of_a_record(self):
        # Measured on the Server installer: the root file system's log, which the install itself had written round.
        installed = installed_disk()
        installed[LOG_AT:LOG_AT + 4], installed[LOG_AT + 5120:LOG_AT + 5124] = bytes(4), b"\xfe\xed\xba\xbe"
        self.assertEqual(self.outside({}, installed=installed), [])

    def test_every_other_change_is_outside(self):
        sector = b"\xff" * 512
        cases = {"partition table": (512, sector), "LVM metadata": (LVM_AT + 4096, sector),
                 "a signature in LVM": (LVM_AT + 65536, sector), "file contents": (XFS_AT + 8192, sector),
                 "before the log": (LOG_AT - 512, sector), "after the log": (LOG_END, sector)}
        for name, (at, data) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.outside({at: data}), [at])

    def test_a_wiped_or_changed_superblock_is_outside(self):
        for name, data in {"wiped": bytes(4) + xfs_superblock()[4:], "another file system": xfs_superblock()[:32]
                           + b"new uuid" + xfs_superblock()[40:]}.items():
            with self.subTest(name):
                self.assertEqual(self.outside({XFS_AT: data}), [XFS_AT])

    def test_only_the_checksum_and_the_log_position_of_a_superblock_may_change(self):
        for at, outside in ((223, [XFS_AT]), (224, []), (227, []), (228, [XFS_AT]), (239, [XFS_AT]), (240, []), (247, []),
                            (248, [XFS_AT])):
            with self.subTest(at=at):
                data = bytearray(xfs_superblock())
                data[at] ^= 0xFF
                self.assertEqual(self.outside({XFS_AT: bytes(data)}), outside)

    def test_a_log_outside_its_file_system_is_an_error(self):
        # An external log (sb_logstart 0) would put the region on the file system's first blocks, and one past the end on
        # whatever follows: no region is taken from either. Each has a record header where the region would be.
        for name, fields in (("another device", {"log": 0}), ("beyond its own end", {"blocks": 319})):
            with self.subTest(name):
                installed = installed_disk()
                installed[XFS_AT:XFS_AT + 512] = xfs_superblock(**fields)
                installed[XFS_AT + 4096:XFS_AT + 4100] = b"\xfe\xed\xba\xbe"
                reading = self.reading(self.SCAN, installed=installed)
                self.assertIn(name, reading["error"])
                self.assertIs(boot.disk_untouched(reading, reading, reading), False)

    def test_far_more_than_a_scan_changes_is_an_error(self):
        with patch.object(boot, "CHANGED_MOST", 3):
            self.assertNotIn("error", self.reading(self.SCAN))
        with patch.object(boot, "CHANGED_MOST", 2):
            self.assertIn("more than 2 sectors changed", self.reading(self.SCAN)["error"])

    def test_what_the_overlay_does_not_hold_is_not_compared(self):
        self.assertEqual(self.outside({}, beneath=[LVM_AT]), [])

    def test_a_cluster_discarded_or_written_as_zeros_is_compared_too(self):
        # A discard alone: no write is counted, and the overlay holds the cluster as zeros.
        self.assertEqual(self.outside({}, zeroed=[LVM_AT]), [LVM_AT])

    def test_a_superblock_copy_or_a_log_with_no_record_explains_nothing(self):
        copy, blank = installed_disk(), installed_disk()
        copy[XFS_AT:XFS_AT + 512] = xfs_superblock(copy=1)
        blank[LOG_AT:LOG_AT + 4] = bytes(4)
        for name, installed in (("copy", copy), ("blank", blank)):
            with self.subTest(name):
                self.assertIn(LOG_AT + 1024, self.outside({}, installed=installed))

    def test_error_text_or_no_answer_is_no_reading(self):
        for shell in (None, "", "bash: sync: command not found\n", "@@LINE bash: sync: command not found\n"):
            with self.subTest(shell=shell):
                self.assertIn("error", self.reading(self.SCAN, shell=shell))

    def test_an_unreadable_count_or_disk_is_an_error_not_a_traceback(self):
        replies = {"qemu refuses": {"error": {"class": "GenericError"}}, "no drive": {"return": []},
                   "a count is missing": {"return": [{"device": boot.DISK, "stats": {"wr_bytes": 0}}]}}
        for name, reply in replies.items():
            with self.subTest(name):
                self.assertIn("error", self.reading(self.SCAN, qmp=Mock(return_value=reply)))
        with self.subTest("no partition table was read"):
            self.assertIn("partition table", self.reading(self.SCAN, installed=bytearray(4 << 20))["error"])

    def test_a_scan_still_running_is_waited_for(self):
        counts = iter((1, 2, 3, 3))

        def qmp(name):
            number = next(counts) if name == "query-blockstats" else 0
            stats = dict.fromkeys(boot.WRITE_COUNTS + boot.OTHER_COUNTS, number)
            return {"return": [{"device": boot.DISK, "stats": stats}]}

        self.assertEqual(self.reading(self.SCAN, qmp=qmp)["counts"]["wr_bytes"], 3)
        counts = iter(range(100))
        self.assertIn("still being written", self.reading(self.SCAN, qmp=qmp)["error"])

    def test_a_reading_that_fails_leaves_the_later_checks_to_run(self):
        # main() runs check_erase and then boot_disk_image: the erase check answers FAIL and raises nothing.
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "disk.qcow2").write_bytes(b"")
            vm = Mock(backing=work / "disk.qcow2")
            vm.log.return_value = "Booting `Install Olivares AI Server"
            vm.installer_shell.return_value, vm.disk_counts.side_effect = "@@LINE synced\n", KeyError("stats")
            vm.answer.side_effect = [ERASE_HUB, ERASE_SPOKE, ERASE_WRONG, ERASE_HUB, ERASE_SPOKE, ERASE_DONE]
            checks, evidence = {}, {"install_end": COMPLETE}
            with patch.object(boot, "VM", return_value=vm), patch.object(boot.time, "sleep"), \
                 patch.object(boot, "wait_for", return_value="'b' to begin installation"), \
                 patch.object(boot, "choose_all_space", return_value=ERASE_HUB):
                boot.check_erase(work / "server.iso", work, True, None, checks, evidence)
            self.assertEqual(checks, {boot.ERASE_CHECK: False})
            self.assertIn("KeyError", evidence["erase"]["disk_at_summary"]["error"])


if __name__ == "__main__":
    unittest.main()
