#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Tests for the public Olivares AI Server release/follower workflows and self-contained scripts."""
from __future__ import annotations

import base64
import ctypes
import gzip
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
_STAGED_WF = ROOT / "appliance/server-repo/.github/workflows"
SERVER_WF_DIR = _STAGED_WF if _STAGED_WF.is_dir() else ROOT / ".github/workflows"
APPLIANCE_WF = SERVER_WF_DIR / "appliance-image.yml"
FOLLOW_WF = SERVER_WF_DIR / "release-follow.yml"
FOLLOW_SCRIPT = ROOT / "appliance/images/ci/release-follow.py"
VERIFY_SCRIPT = ROOT / "appliance/images/ci/verify-and-prepare-server-release.py"
LEAK_SCRIPT = ROOT / "appliance/images/ci/check-server-public-leak.py"

PINNED_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$")
SCRIPT_REF_RE = re.compile(r"(?<![A-Za-z0-9_./-])((?:appliance|scripts)/[A-Za-z0-9_./-]+\.(?:sh|py|mjs))\b")
ALLOWED_PUBLIC_RUNNERS = {"ubuntu-latest", "ubuntu-24.04", "ubuntu-22.04"}
SHA_TAG = "a" * 40


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


srf = load_module("server_release_follow", FOLLOW_SCRIPT)
ver_mod = load_module("server_verify_prepare", VERIFY_SCRIPT)


def compress_zstd(data: bytes) -> bytes:
    try:
        from compression import zstd as py_zstd

        return py_zstd.compress(data)
    except ImportError:
        pass
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        return subprocess.run([zstd_bin, "-q", "-c"], input=data, capture_output=True, check=True).stdout
    lib = ctypes.CDLL("libzstd.so.1")
    lib.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
    lib.ZSTD_compressBound.restype = ctypes.c_size_t
    lib.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    lib.ZSTD_compress.restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    bound = lib.ZSTD_compressBound(len(data))
    out = ctypes.create_string_buffer(bound)
    written = lib.ZSTD_compress(out, bound, data, len(data), 1)
    assert not lib.ZSTD_isError(written)
    return out.raw[:written]


def make_cpio_newc(entries: list[tuple[str, bytes]], links: tuple[tuple[str, bytes], ...] = ()) -> bytes:
    out = bytearray()
    members = [(0o100644, *e) for e in entries] + [(0o120777, *e) for e in links] + [(0, "TRAILER!!!", b"")]
    for idx, (mode, name, body) in enumerate(members, 1):
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701{idx:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(body):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4 != 0:
            out.append(0)
        out.extend(body)
        while len(out) % 4 != 0:
            out.append(0)
    return bytes(out)


def _rpm_header(string_tags: dict[int, str | list[str]]) -> bytes:
    """A header of STRING tags; a list is a STRING_ARRAY, as rpm writes the changelog."""
    store = bytearray()
    entries = bytearray()
    for tag, value in sorted(string_tags.items()):
        offset = len(store)
        kind, values = (8, value) if isinstance(value, list) else (6, [value])
        for v in values:
            store.extend(v.encode("utf-8") + b"\x00")
        entries.extend(struct.pack(">IIII", tag, kind, offset, len(values)))
    intro = b"\x8e\xad\xe8\x01\x00\x00\x00\x00" + struct.pack(">II", len(string_tags), len(store))
    return intro + bytes(entries) + bytes(store)


def make_rpm(path: Path, entries: list[tuple[str, bytes]], compressor: str = "gzip",
             tags: dict[int, str | list[str]] | None = None, links: tuple[tuple[str, bytes], ...] = ()) -> None:
    lead = b"\xed\xab\xee\xdb" + b"\x03\x00" + b"\x00" * 90
    sig_hdr = _rpm_header({1000: "sig"})
    pad_len = (-len(sig_hdr)) % 8
    main_hdr = _rpm_header({1000: "olivares-appliance-base", 1124: "cpio", 1125: compressor, **(tags or {})})
    cpio_bytes = make_cpio_newc(entries, links)
    payload = gzip.compress(cpio_bytes) if compressor == "gzip" else compress_zstd(cpio_bytes)
    path.write_bytes(lead + sig_hdr + (b"\x00" * pad_len) + main_hdr + payload)


class FakeAPI:
    def __init__(self, routes=None):
        self.routes = dict(routes or {})
        self.posts = []

    def __call__(self, method, path, auth=None, body=None, accept="application/vnd.github+json"):
        if method == "POST":
            self.posts.append((path, auth, body))
            return 204, {}
        key = (method, path)
        if key in self.routes:
            return self.routes[key]
        base = (method, path.split("?")[0])
        if base in self.routes:
            return self.routes[base]
        return 404, {"message": "not found"}


def ready_routes():
    return {
        ("GET", f"repos/{srf.PUBLIC_REPO}/releases/latest"): (
            200,
            {"tag_name": "1.0.1", "draft": False, "prerelease": False},
        ),
        ("GET", f"repos/{srf.PUBLIC_REPO}/releases/tags/1.0.1"): (
            200,
            {"tag_name": "1.0.1", "draft": False, "prerelease": False},
        ),
        ("GET", f"repos/{srf.SERVER_REPO}/releases"): (
            200,
            [{"tag_name": "1.0.0", "draft": False, "prerelease": False}],
        ),
        ("GET", f"repos/{srf.SERVER_REPO}/git/ref/tags/1.0.1"): (
            200,
            {"object": {"type": "commit", "sha": SHA_TAG}},
        ),
        ("GET", f"repos/{srf.SERVER_REPO}/contents/RELEASE-VERSION"): (
            200,
            "1.0.1\n",
        ),
        ("GET", f"repos/{srf.SERVER_REPO}/commits/{SHA_TAG}/check-runs"): (
            200,
            {"check_runs": [{"id": 10, "name": "check", "app": {"slug": "github-actions"}, "status": "completed", "conclusion": "success"}]},
        ),
        ("GET", f"repos/{srf.SERVER_REPO}/actions/workflows/appliance-image.yml/runs"): (
            200,
            {"workflow_runs": []},
        ),
    }


class ServerReleaseWorkflowContractTests(unittest.TestCase):
    def test_every_server_workflow_uses_hosted_ubuntu_only_and_calls_existing_scripts(self):
        # Every public Server workflow must run strictly on GitHub-hosted Ubuntu runners and call only shipped scripts.
        wfs = sorted(SERVER_WF_DIR.glob("*.yml"))
        self.assertGreaterEqual(len(wfs), 3)
        for wf in wfs:
            raw = wf.read_text(encoding="utf-8")
            doc = yaml.safe_load(raw)
            self.assertNotIn("self-hosted", raw, wf.name)
            for jname, job in (doc.get("jobs") or {}).items():
                self.assertIn(job.get("runs-on"), ALLOWED_PUBLIC_RUNNERS, f"{wf.name}:{jname}")
                for step in job.get("steps") or []:
                    if step.get("uses"):
                        self.assertRegex(str(step["uses"]), PINNED_ACTION, f"{wf.name}:{jname}: {step['uses']}")
                    for line in str(step.get("run") or "").splitlines():
                        if line.lstrip().startswith("#"):
                            continue
                        for m in SCRIPT_REF_RE.finditer(line):
                            ref = m.group(1)
                            self.assertTrue(
                                (ROOT / ref).is_file(),
                                f"{wf.name}:{jname} references missing script {ref!r}",
                            )

    def test_a_job_has_more_time_than_its_steps_together(self):
        for path in sorted(SERVER_WF_DIR.glob("*.yml")):
            for name, job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].items():
                with self.subTest(workflow=path.name, job=name):
                    self.assertGreater(job["timeout-minutes"], sum(s.get("timeout-minutes", 0) for s in job["steps"]))

    def test_appliance_image_workflow_locks_origin_never_clobbers_and_signs_public_identity(self):
        raw = APPLIANCE_WF.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw)
        self.assertEqual(doc["permissions"], {})
        self.assertNotIn("secrets.", raw)
        self.assertNotIn("--clobber", raw)
        self.assertIn("refusing to overwrite already-published Server release", raw)
        self.assertIn("upstream leak gate of record", raw)
        on = doc.get(True, doc.get("on"))
        self.assertEqual(sorted(on), ["workflow_dispatch"])
        inputs = on["workflow_dispatch"]["inputs"]
        self.assertEqual(sorted(inputs), ["community_release", "confirm", "release_tag"])
        self.assertTrue(inputs["confirm"]["required"])
        jobs = doc["jobs"]
        self.assertEqual(sorted(jobs), ["authorize", "verify-and-sign"])
        for jname, job in jobs.items():
            self.assertEqual(job["runs-on"], "ubuntu-latest", jname)
            self.assertNotIn("environment", job, jname)
            self.assertIn("olivaresai/olivares-server", str(job.get("if", "")), jname)
        sign_job = jobs["verify-and-sign"]
        self.assertEqual(sign_job["permissions"].get("id-token"), "write")
        self.assertEqual(sign_job["permissions"].get("contents"), "write")
        sign_run = "\n".join(str(s.get("run", "")) for s in sign_job["steps"])
        self.assertIn("appliance/images/ci/verify-and-prepare-server-release.py", sign_run)
        self.assertIn("appliance/images/ci/check-server-public-leak.py", sign_run)
        self.assertIn(
            "https://github.com/olivaresai/olivares-server/.github/workflows/appliance-image.yml@refs/tags/${RELEASE_TAG}",
            sign_run,
        )
        # Secondary public leak check runs both before and after keyless signing.
        first_gate = sign_run.find("check-server-public-leak.py")
        sign_pos = sign_run.find("sign-blob --yes")
        second_gate = sign_run.rfind("check-server-public-leak.py")
        self.assertGreater(first_gate, 0)
        self.assertGreater(sign_pos, first_gate)
        self.assertGreater(second_gate, sign_pos)

    def test_release_follow_workflow_holds_no_secrets_has_checks_read_and_gates_schedule(self):
        raw = FOLLOW_WF.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw)
        self.assertEqual(doc["permissions"], {})
        self.assertEqual(doc["concurrency"], {"group": "server-release-follow", "cancel-in-progress": False})
        self.assertNotIn("secrets.", raw)
        self.assertEqual(doc["jobs"]["look"]["permissions"].get("checks"), "read")
        for jname, job in doc["jobs"].items():
            self.assertNotIn("environment", job, jname)
            self.assertEqual(job["runs-on"], "ubuntu-latest", jname)
        self.assertIn("vars.RELEASE_TRAIN == 'true'", doc["jobs"]["look"]["if"])
        self.assertEqual(doc["jobs"]["dispatch"]["needs"], "look")


class ServerReleaseFollowScriptTests(unittest.TestCase):
    def setUp(self):
        self._gh = os.environ.get("GH_TOKEN")
        os.environ["GH_TOKEN"] = "public-job-token"

    def tearDown(self):
        if self._gh is None:
            os.environ.pop("GH_TOKEN", None)
        else:
            os.environ["GH_TOKEN"] = self._gh

    def _args(self, **kw):
        d = {"event": "schedule", "version": "", "confirm": ""}
        d.update(kw)
        return type("Args", (), d)()

    def test_dispatches_when_tag_version_and_ci_are_ready(self):
        api = FakeAPI(ready_routes())
        res = srf.cmd_look(self._args(), api=api)
        self.assertEqual(res["action"], "dispatch")
        self.assertEqual(res["version"], "1.0.1")
        out = srf.cmd_dispatch(type("A", (), {"version": "1.0.1"})(), api=api)
        self.assertEqual(out["dispatched"], "true")
        self.assertEqual(api.posts[0][2]["inputs"]["confirm"], "publish server 1.0.1")

    def test_waits_for_missing_tag_and_refuses_downgrade(self):
        routes = ready_routes()
        del routes[("GET", f"repos/{srf.SERVER_REPO}/git/ref/tags/1.0.1")]
        res = srf.cmd_look(self._args(), api=FakeAPI(routes))
        self.assertEqual(res["action"], "noop")
        self.assertIn("waiting for tag", res["reason"])

        routes2 = ready_routes()
        routes2[("GET", f"repos/{srf.SERVER_REPO}/releases")] = (
            200,
            [{"tag_name": "1.0.2", "draft": False, "prerelease": False}],
        )
        res2 = srf.cmd_look(self._args(), api=FakeAPI(routes2))
        self.assertEqual(res2["action"], "noop")
        self.assertIn("not newer", res2["reason"])
        with self.assertRaises(srf.Refused):
            srf.cmd_look(self._args(event="workflow_dispatch", version="1.0.1", confirm="follow server 1.0.1"), api=FakeAPI(routes2))

    def test_blocks_on_red_server_ci_or_prior_failed_run(self):
        routes = ready_routes()
        routes[("GET", f"repos/{srf.SERVER_REPO}/commits/{SHA_TAG}/check-runs")] = (
            200,
            {"check_runs": [{"id": 10, "name": "check", "app": {"slug": "github-actions"}, "status": "completed", "conclusion": "failure"}]},
        )
        res = srf.cmd_look(self._args(), api=FakeAPI(routes))
        self.assertEqual(res["action"], "noop")
        self.assertIn("Server CI", res["reason"])

        routes2 = ready_routes()
        routes2[("GET", f"repos/{srf.SERVER_REPO}/actions/workflows/appliance-image.yml/runs")] = (
            200,
            {"workflow_runs": [{"id": 77, "head_branch": "1.0.1", "head_sha": SHA_TAG, "status": "completed", "conclusion": "failure"}]},
        )
        res2 = srf.cmd_look(self._args(), api=FakeAPI(routes2))
        self.assertEqual(res2["action"], "noop")
        self.assertIn("failed", res2["reason"])


class VerifyAndPrepareServerReleaseTests(unittest.TestCase):
    def test_locked_origin_and_pinned_key_fingerprint_checks(self):
        # Any host other than https://downloads.olivares.ai/server/ is refused.
        for bad_url in (
            "https://attacker.example.com/server/1.0.1/",
            "http://downloads.olivares.ai/server/1.0.1/",
            "https://downloads.olivares.ai/other/1.0.1/",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises(ver_mod.Unable):
                    ver_mod._validate_url(bad_url)
        ver_mod._validate_url("https://downloads.olivares.ai/server/1.0.1/SHA256SUMS-server")

        # CLI must not expose any --base-url override flag.
        proc = subprocess.run(
            [sys.executable, "-IB", str(VERIFY_SCRIPT), "--version", "1.0.1", "--out-dir", "/tmp/unused", "--base-url", "https://evil.example/"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)

        # Real pinned key file matches package-repository-key.json fingerprint and refuses a wrong fingerprint.
        key_path, fpr = ver_mod.load_pinned_release_key(ROOT)
        ver_mod.assert_key_file_matches_fingerprint(key_path, fpr)
        with self.assertRaises(ver_mod.Refused):
            ver_mod.assert_key_file_matches_fingerprint(key_path, "0" * 40)

    def test_fetches_authenticates_rpms_and_scopes_sha256sums_to_inspected_rpms_only(self):
        key_path, fpr = ver_mod.load_pinned_release_key(ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            serve = root / "serve"
            repo = root / "repo"
            out = root / "out"
            fake_bin = root / "bin"
            serve.mkdir()
            repo.mkdir()
            fake_bin.mkdir()
            (repo / "RELEASE-VERSION").write_text("1.0.1\n", encoding="utf-8")

            rpm1 = serve / "olivares-appliance-base_1.0.1_linux_amd64.rpm"
            rpm2 = serve / "olivares-appliance-selinux_1.0.1_linux_noarch.rpm"
            make_rpm(rpm1, [("./usr/share/olivares/README", b"Server base\n")], compressor="gzip")
            make_rpm(rpm2, [("./usr/share/olivares/SELINUX", b"Server selinux\n")], compressor="zstd")
            d1 = hashlib.sha256(rpm1.read_bytes()).hexdigest()
            d2 = hashlib.sha256(rpm2.read_bytes()).hexdigest()
            # Upstream SHA256SUMS-server includes uninspected ISO row; output table must exclude it!
            (serve / "SHA256SUMS-server").write_text(
                f"{'f' * 64}  olivares-appliance-server-amd64.iso\n{d1}  {rpm1.name}\n{d2}  {rpm2.name}\n",
                encoding="utf-8",
            )

            # Controlled rpmkeys shim verifying --import and --checksig invocation and rejection behavior.
            fake_rpmkeys = fake_bin / "rpmkeys"
            fake_rpmkeys.write_text(
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *--import*) exit 0 ;;\n"
                "  *--checksig*)\n"
                "    if [ \"${FAKE_RPMKEYS_MODE:-ok}\" = 'nokey' ]; then\n"
                "      echo 'Header V4 RSA/SHA256 Signature, key ID deadbeef: NOKEY'\n"
                "      exit 0\n"
                "    fi\n"
                "    if [ \"${FAKE_RPMKEYS_MODE:-ok}\" = 'unsigned' ]; then\n"
                "      echo 'Header SHA256 digest: OK'\n"
                "      exit 0\n"
                "    fi\n"
                "    echo 'Header V4 RSA/SHA256 Signature, key ID 155e5ec6: OK'\n"
                "    exit 0\n"
                "    ;;\n"
                "esac\n"
                "exit 2\n",
                encoding="utf-8",
            )
            fake_rpmkeys.chmod(0o755)
            old_path = os.environ.get("PATH", "")

            class Handler(SimpleHTTPRequestHandler):
                def __init__(self, *a, **kw):
                    super().__init__(*a, directory=str(serve), **kw)

                def log_message(self, format, *args):
                    pass

            srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                base_url = f"http://127.0.0.1:{port}/"
                os.environ["PATH"] = f"{fake_bin}:{old_path}"

                # 1. Valid OpenPGP signatures pass, and output SHA256SUMS-server contains ONLY the two verified RPMs.
                verified = ver_mod.prepare_server_release(
                    "1.0.1", repo, out, _loopback_test_url=base_url, _key_override=(key_path, fpr)
                )
                self.assertEqual(len(verified), 3)
                scoped_text = (out / "SHA256SUMS-server").read_text(encoding="utf-8")
                self.assertNotIn("olivares-appliance-server-amd64.iso", scoped_text)
                self.assertEqual(scoped_text.splitlines(), [f"{d1}  {rpm1.name}", f"{d2}  {rpm2.name}"])

                # 2. NOKEY or unsigned RPM MUST be refused (exit 1 / Refused), writing nothing to out_dir.
                for bad_mode in ("nokey", "unsigned"):
                    with self.subTest(rpmkeys_mode=bad_mode):
                        os.environ["FAKE_RPMKEYS_MODE"] = bad_mode
                        bad_out = root / f"out-{bad_mode}"
                        with self.assertRaises(ver_mod.Refused):
                            ver_mod.prepare_server_release(
                                "1.0.1", repo, bad_out, _loopback_test_url=base_url, _key_override=(key_path, fpr)
                            )
                        self.assertFalse((bad_out / "SHA256SUMS-server").exists())
                os.environ.pop("FAKE_RPMKEYS_MODE", None)

                # 3. Missing rpmkeys MUST fail closed (exit 2 / Unable).
                empty_bin = root / "empty-bin"
                empty_bin.mkdir()
                os.environ["PATH"] = str(empty_bin)
                with self.assertRaises(ver_mod.Unable):
                    ver_mod.prepare_server_release(
                        "1.0.1", repo, root / "out-norpmkeys", _loopback_test_url=base_url, _key_override=(key_path, fpr)
                    )
                os.environ["PATH"] = f"{fake_bin}:{old_path}"

                # 4. Tampered digest or RELEASE-VERSION mismatch must refuse.
                (serve / "SHA256SUMS-server").write_text(f"{'0' * 64}  {rpm1.name}\n{d2}  {rpm2.name}\n", encoding="utf-8")
                with self.assertRaises(ver_mod.Refused):
                    ver_mod.prepare_server_release(
                        "1.0.1", repo, root / "out-badsum", _loopback_test_url=base_url, _key_override=(key_path, fpr)
                    )
                (repo / "RELEASE-VERSION").write_text("1.0.0\n", encoding="utf-8")
                with self.assertRaises(ver_mod.Refused):
                    ver_mod.prepare_server_release(
                        "1.0.1", repo, root / "out-badrv", _loopback_test_url=base_url, _key_override=(key_path, fpr)
                    )
            finally:
                os.environ["PATH"] = old_path
                os.environ.pop("FAKE_RPMKEYS_MODE", None)
                srv.shutdown()
                srv.server_close()


class ServerPublicLeakGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        # The gate runs the real gitleaks. This secret is made up, and assembled here so that this file holds none.
        self.secret = b"token=gh" + b"p_" + b"A1b2C3d4E5F6g7H8i9J0k1L2m3N4o5P6q7R8" + b"\n"

    def tearDown(self):
        self.tmp.cleanup()

    def run_gate(self, d: Path, extra=(), env=None):
        return subprocess.run(
            [sys.executable, "-IB", str(LEAK_SCRIPT), "--dir", str(d), *extra],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )

    def test_clean_rpms_pass_and_leaks_inside_rpm_multiframe_zst_or_dot_paths_fail(self):
        d_clean = self.root / "clean"
        d_clean.mkdir()
        make_rpm(d_clean / "base.rpm", [("./usr/share/olivares/ok.txt", b"Olivares AI Server\n")], compressor="zstd")
        (d_clean / "SHA256SUMS-server").write_text("0" * 64 + "  base.rpm\n", encoding="utf-8")
        res = self.run_gate(d_clean)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        d_leak = self.root / "leak-rpm"
        d_leak.mkdir()
        make_rpm(d_leak / "base.rpm", [("./usr/share/olivares/bad.txt", self.secret)], compressor="zstd")
        res_leak = self.run_gate(d_leak)
        self.assertEqual(res_leak.returncode, 1, res_leak.stdout + res_leak.stderr)

        # gitleaks alone passes over a token across the end of the piece it reads, and one that contains "false".
        token = self.secret.split(b"=")[1].strip()
        for name, data in (("cut", b"\n".join([b"a line of text"] * 9000)[:124_979] + b"\n" + token + b"\n"),
                           ("false", b"token=" + token[:20] + b"false" + token[25:] + b"\n")):
            with self.subTest(name):
                d_over = self.root / f"over-{name}"
                d_over.mkdir()
                make_rpm(d_over / "base.rpm", [("./usr/share/olivares/bad.txt", data)], compressor="zstd")
                res_over = self.run_gate(d_over)
                self.assertEqual(res_over.returncode, 1, res_over.stdout + res_over.stderr)
                self.assertIn("secret(s) detected", res_over.stderr)

        # Multi-frame zstd stream with leak in the second frame must be caught.
        d_mf = self.root / "multiframe-zst"
        d_mf.mkdir()
        (d_mf / "notes.txt.zst").write_bytes(compress_zstd(b"clean frame 1\n") + compress_zstd(self.secret))
        res_mf = self.run_gate(d_mf)
        self.assertEqual(res_mf.returncode, 1, res_mf.stdout + res_mf.stderr)

        d_dot = self.root / "dot-path"
        d_dot.mkdir()
        with tarfile.open(d_dot / "pkg.tar.gz", "w:gz") as tf:
            info = tarfile.TarInfo(name=".git/config")
            info.size = 4
            tf.addfile(info, io.BytesIO(b"ok!\n"))
        res_dot = self.run_gate(d_dot)
        self.assertEqual(res_dot.returncode, 1, res_dot.stdout + res_dot.stderr)

        empty = self.root / "empty-bin"
        empty.mkdir()
        res_nogl = self.run_gate(d_clean, env=dict(os.environ, PATH=str(empty)))
        self.assertEqual(res_nogl.returncode, 2, res_nogl.stdout + res_nogl.stderr)

        d_unk = self.root / "unk"
        d_unk.mkdir()
        (d_unk / "blob.dat").write_bytes(b"\xde\xad\xbe\xef\x00\x01\x02\x03")
        res_unk = self.run_gate(d_unk)
        self.assertEqual(res_unk.returncode, 2, res_unk.stdout + res_unk.stderr)

    # Where an rpm holds text that is in none of its files, by the tag rpm keeps it in.
    RPM_TEXT = {
        "the pre-install script": lambda text: {"tags": {1023: "#!/bin/sh\n" + text}},
        "the post-install script": lambda text: {"tags": {1024: "#!/bin/sh\n" + text}},
        "the pre-uninstall script": lambda text: {"tags": {1025: "#!/bin/sh\n" + text}},
        "the post-uninstall script": lambda text: {"tags": {1026: "#!/bin/sh\n" + text}},
        "a trigger script": lambda text: {"tags": {1065: ["true", text]}},
        "the changelog": lambda text: {"tags": {1081: ["Olivares AI - 1.0.1", "Olivares AI - 1.0.0"],
                                                1082: ["- A fix.", "- " + text]}},
        "the target of a link": lambda text: {"links": (("./usr/share/olivares/link", text.encode()),)},
    }

    def inspected(self, name: str, build):
        """The gate after it read one release file that BUILD wrote, before the secret scan runs over what it staged."""
        gate_mod = load_module("check_server_public_leak", LEAK_SCRIPT)
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            asset = Path(tmp) / name
            build(asset)
            gate = gate_mod.ServerPublicLeakGate(Path(tmp) / "work")
            gate.inspect_file(asset)
            return gate.findings, b"\n".join(p.read_bytes() for p in sorted(gate.gitleaks_dir.iterdir()))

    def test_text_of_an_rpm_that_is_in_none_of_its_files_goes_through_the_rules_of_a_text_file(self):
        token = self.secret.decode().strip()
        key = "\n".join(("-----BEGIN PRIVATE " + "KEY-----", "MC4CAQAwBQYDK2Vw" + "BCIEI" + "A" * 43, "-----END PRIVATE " + "KEY-----"))
        clean = [("./usr/share/olivares/ok.txt", b"Olivares AI Server\n")]
        for where, put in self.RPM_TEXT.items():
            for text, finding in ((token, None), ("cp /workspace/lane/x .", "local workspace path"),
                                  ("curl http://192.168." + "7.7/", "private network address"),
                                  ("see olivares" + ".io", "wrong-domain"), (key, "private key in text")):
                with self.subTest(where=where, text=finding or "a token"):
                    findings, staged = self.inspected("base.rpm", lambda p: make_rpm(p, clean, **put(text)))
                    self.assertIn(text.encode(), staged)  # what the secret scan reads
                    if finding is None:
                        self.assertEqual(findings, [])
                    else:
                        self.assertTrue(any(finding in f for f in findings), findings)
        findings, staged = self.inspected("base.rpm", lambda p: make_rpm(
            p, clean, tags={1024: "#!/bin/sh\nsystemctl daemon-reload\n", 1082: ["- A fix.", "- Another."]},
            links=(("./etc/olivares/link", b"../../usr/share/olivares/ok.txt"),)))
        self.assertEqual(findings, [])
        for text in (b"systemctl daemon-reload", b"- Another.", b"../../usr/share/olivares/ok.txt", b"Olivares AI Server"):
            self.assertIn(text, staged)

    def test_a_list_of_an_rpm_that_holds_no_string_has_no_text(self):
        gate_mod = load_module("check_server_public_leak", LEAK_SCRIPT)
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            rpm = Path(tmp) / "base.rpm"
            make_rpm(rpm, [("./usr/share/olivares/ok.txt", b"Olivares AI Server\n")], tags={1082: [], 5000: [], 1024: "true"})
            strings = dict(gate_mod.parse_rpm_file(rpm, "base.rpm", Path(tmp) / "payload")[0])
        # 5000 is the last tag, so nothing follows it in the header's text.
        self.assertEqual([strings[f"rpm-tag-{tag}"] for tag in (1024, 1082, 1125, 5000)], ["true", "", "gzip", ""])

    def test_the_link_targets_of_a_tar_go_through_the_rules_of_a_text_file(self):
        def tar(target, kind):
            def build(path):
                with tarfile.open(path, "w:gz") as tf:
                    info = tarfile.TarInfo(name="usr/share/olivares/link")
                    info.type, info.linkname = kind, target
                    tf.addfile(info)
            return build
        token = self.secret.decode().strip()
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            findings, staged = self.inspected("layer.tar.gz", tar(token, kind))
            self.assertEqual((findings, token.encode() in staged), ([], True))
            findings, _ = self.inspected("layer.tar.gz", tar("/workspace/lane/x", kind))
            self.assertEqual(len(findings), 1, findings)
            self.assertIn("usr/share/olivares/link (link target)", findings[0])

    def test_the_gate_refuses_a_token_in_the_text_of_an_rpm_that_is_in_none_of_its_files(self):
        token = self.secret.decode().strip()
        clean = [("./usr/share/olivares/ok.txt", b"Olivares AI Server\n")]
        for i, (where, put) in enumerate(self.RPM_TEXT.items()):
            for text, code in ((token, 1), ("a line of text", 0)):
                with self.subTest(where=where, text=text if code == 0 else "a token"):
                    d = self.root / f"text-{i}-{code}"
                    d.mkdir()
                    make_rpm(d / "base.rpm", clean, **put(text))
                    res = self.run_gate(d)
                    self.assertEqual(res.returncode, code, res.stdout + res.stderr)
                    if code:
                        self.assertIn("secret(s) detected", res.stderr)
                        self.assertNotIn(token.partition("=")[2], res.stderr)

    def test_the_gate_refuses_a_token_in_a_compiled_program(self):
        """At the end of the first piece gitleaks reads, between two other literals, and with "false" in it."""
        token = self.secret.strip().partition(b"=")[2]
        word = b"\x00a plain literal of the program"
        long = b"\x7fELF\x02\x01\x01" + b"\x00" * 64 + word * 5000
        at = 124_990
        programs = {
            "clean": (long, 0),
            "at the end of a piece": (long[:at] + b"\x00" + token + long[at + 1 + len(token):], 1),
            "between two literals": (long + b"\x00previous" + token + b"next\x00", 1),
            "with the word false": (long + b"\x00" + token[:20] + b"false" + token[25:] + b"\x00", 1),
            "a PEM header that a message names": (long + b"\x00-----BEGIN " + b"PRIVATE KEY-----\x00", 0),
        }
        for i, (name, (program, code)) in enumerate(programs.items()):
            with self.subTest(name):
                d = self.root / f"program-{i}"
                d.mkdir()
                make_rpm(d / "base.rpm", [("./usr/bin/olivares-x", program)])
                res = self.run_gate(d)
                self.assertEqual(res.returncode, code, res.stdout + res.stderr)
                if code:
                    self.assertIn("secret(s) detected inside the compiled programs", res.stderr)
                    self.assertNotIn(token.decode(), res.stderr)

    def test_certificate_san_check_accepts_public_identity_and_refuses_mismatch(self):
        d = self.root / "cert"
        d.mkdir()
        san = "https://github.com/olivaresai/olivares-server/.github/workflows/appliance-image.yml@refs/tags/1.0.1"
        cfg = self.root / "openssl.cnf"
        cfg.write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
            "[dn]\nCN=sigstore-test\n"
            f"[ext]\nsubjectAltName=URI:{san}\n"
            f"1.3.6.1.4.1.57264.1.9=ASN1:UTF8String:{san}\n1.3.6.1.4.1.57264.1.18=ASN1:UTF8String:{san}\n",
            encoding="utf-8",
        )
        key = self.root / "tmp.key"
        cert = d / "SHA256SUMS-server.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1", "-config", str(cfg)],
            check=True,
            capture_output=True,
        )
        res_ok = self.run_gate(d, extra=("--expected-cert-identity", san))
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)

        for other in (san.replace("1.0.1", "1.0.2"), san[:-1], san + "0"):
            res_bad = self.run_gate(d, extra=("--expected-cert-identity", other))
            self.assertEqual(res_bad.returncode, 1, res_bad.stdout + res_bad.stderr)

        # cosign --output-certificate writes the base64 of the PEM, which openssl cannot read as it is.
        pem = cert.read_bytes()
        cert.write_bytes(base64.b64encode(pem))
        res_b64 = self.run_gate(d, extra=("--expected-cert-identity", san))
        self.assertEqual(res_b64.returncode, 0, res_b64.stdout + res_b64.stderr)
        for more in (pem + pem, pem + b"text\n", base64.b64encode(pem) + b"\n"):
            cert.write_bytes(more)
            res_more = self.run_gate(d, extra=("--expected-cert-identity", san))
            self.assertEqual(res_more.returncode, 1, res_more.stdout + res_more.stderr)


if __name__ == "__main__":
    unittest.main()
