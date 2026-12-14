# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The Server image's installed evidence: evidence_package.py stages a candidate's sealed overlay as olivares-evidence of the
signed delivery, refuses an overlay that is not the sealed evidence of the delivered engine, and reads the package back."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
KIWI = ROOT / "appliance/images/kiwi"
sys.path.insert(0, str(KIWI))
import evidence_package as ep  # noqa: E402

RELEASE_SERIES = next(
    row.strip() for row in (ROOT / "RELEASE-VERSION").read_text().splitlines() if row.strip() and not row.startswith("#")
)
VERSION = f"{RELEASE_SERIES}-rc.4"
NATIVE = f"{RELEASE_SERIES}~rc.4"
ENGINE = b"the delivered engine\n"
RELEASE = {"edition": "server", "version": VERSION, "source_commit": "e" * 40, "core_commit": "c" * 40,
           "platform": "linux/amd64", "channel": "rehearsal"}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def record(component, subject):
    documents = {"provenance.json": encode({"statement": component}), "sbom.spdx.json": encode({"spdx": component}),
                 "scan.json": encode({"scan": component})}
    manifest = {"schema": "olivares.installed-evidence/v1", "component": {"id": component, "version": VERSION},
                "subject": {"name": component, "sha256": hashlib.sha256(subject).hexdigest()}, "release": RELEASE,
                "documents": {key: {"file": file, "sha256": hashlib.sha256(documents[file]).hexdigest()}
                              for key, file in (("provenance", "provenance.json"), ("sbom", "sbom.spdx.json"),
                                                ("scan", "scan.json"))}}
    return {"manifest.json": encode(manifest), "manifest.sig": b"c2lnbmF0dXJl\n", **documents}


def members(records, receipt_release=RELEASE):
    """The seal job's tar listing: the directories, each component's five files and the receipt."""
    entries = [(d, None) for d in ("rootfs", "rootfs/usr", "rootfs/usr/share", "rootfs/usr/share/olivares",
                                   "rootfs/usr/share/olivares/evidence", "rootfs/usr/share/olivares/evidence/v1")]
    for component, files in sorted(records.items()):
        entries.append((ep.ROOTFS_PREFIX + component, None))
        entries += [(ep.ROOTFS_PREFIX + component + "/" + name, data) for name, data in sorted(files.items())]
    entries += [("transaction", None),
                ("transaction/installed-release.json", encode({"schema": "olivares.installed-release/v1",
                                                               "release": receipt_release})),
                ("transaction/installed-release.sig", b"cmVjZWlwdA==\n")]
    return entries


def write_overlay(path, entries, extra=()):
    with tarfile.open(path, "w:gz") as tar:
        for name, data in [*entries, *extra]:
            info = tarfile.TarInfo(name)
            if isinstance(data, tarfile.TarInfo):
                info = data
            elif data is None:
                info.type, info.mode = tarfile.DIRTYPE, 0o755
            else:
                info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data) if isinstance(data, bytes) else None)
    return path


class Overlay(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.records = {"olivares": record("olivares", ENGINE), "claude-source": record("claude-source", b"plugin\n")}
        self.base = self.root / "olivares-appliance-base.yaml"
        self.base.write_text("# a comment line\n# another\n" + json.dumps(
            {"name": "olivares-appliance-base", "version": "${VERSION}", "arch": "${ARCH}",
             "contents": [{"src": "bin/appliance-firstboot", "dst": "/usr/bin/appliance-firstboot"}]}, indent=2) + "\n")
        engine_sha = hashlib.sha256(ENGINE).hexdigest()
        patcher = mock.patch.object(ep, "rpm_engine_sha256", return_value=engine_sha)
        patcher.start()
        self.addCleanup(patcher.stop)

    def overlay(self, entries=None, extra=()):
        return write_overlay(self.root / f"overlay-{len(list(self.root.iterdir()))}.tar.gz",
                             members(self.records) if entries is None else entries, extra)

    def stage(self, overlay, out=None):
        out = out or self.root / f"stage-{len(list(self.root.iterdir()))}"
        ep.stage(overlay, self.root / "product.rpm", VERSION, NATIVE, self.base, out)
        return out

    def refused(self, overlay, pattern):
        out = self.root / "refused"
        with self.assertRaisesRegex(ep.Refused, pattern):
            ep.stage(overlay, self.root / "product.rpm", VERSION, NATIVE, self.base, out)
        self.assertFalse(out.exists())

    def test_stages_the_records_the_trust_directory_and_a_base_layer_that_requires_them(self):
        out = self.stage(self.overlay())
        config = json.loads((out / "olivares-evidence.yaml").read_text())
        self.assertEqual((config["name"], config["arch"], config["version"]), ("olivares-evidence", "all", NATIVE))
        by_dst = {entry["dst"]: entry for entry in config["contents"]}
        self.assertEqual(by_dst["/etc/olivares/trust"], {"dst": "/etc/olivares/trust", "type": "dir",
                                                          "file_info": {"mode": 0o755, "owner": "root", "group": "root"}})
        files = {dst: entry for dst, entry in by_dst.items() if entry.get("src")}
        self.assertEqual(sorted(files), sorted(f"{ep.EVIDENCE_ROOT}/{c}/{n}" for c in self.records for n in ep.RECORD_FILES))
        for dst, entry in files.items():
            component, name = dst.split("/")[-2:]
            self.assertEqual(Path(entry["src"]).read_bytes(), self.records[component][name])
            self.assertEqual(entry["file_info"], {"mode": 0o644, "owner": "root", "group": "root"})
        # Nothing of the receipt is installed: provisioning places it under the trust directory.
        self.assertFalse(any("installed-release" in dst for dst in by_dst))
        base = json.loads((out / "olivares-appliance-base.yaml").read_text())
        self.assertEqual(base["depends"], [f"olivares-evidence = {NATIVE}"])
        self.assertEqual(base["contents"], [{"src": "bin/appliance-firstboot", "dst": "/usr/bin/appliance-firstboot"}])

    def test_the_real_appliance_layer_requires_the_evidence_in_the_list_its_rpm_takes(self):
        # nfpm merges overrides.rpm over the top level and its depends list replaces the top level's: the requirement must
        # be in overrides.rpm.depends, or the built RPM drops it and neither image installs the evidence.
        real = ROOT / "packaging/nfpm/olivares-appliance-base.yaml"
        self.base = real
        out = self.stage(self.overlay())
        source = json.loads("\n".join(l for l in real.read_text().splitlines() if not l.lstrip().startswith("#")))
        base = json.loads((out / "olivares-appliance-base.yaml").read_text())
        requirement = f"olivares-evidence = {NATIVE}"
        self.assertTrue(source["overrides"]["rpm"]["depends"], "the real configuration has an rpm depends override")
        self.assertEqual(base["overrides"]["rpm"]["depends"], [*source["overrides"]["rpm"]["depends"], requirement])
        self.assertEqual(base["overrides"]["deb"], source["overrides"]["deb"])
        # The rest of the RPM override, its conflict with an older olivares-business included, is kept as it is.
        self.assertEqual({k: v for k, v in base["overrides"]["rpm"].items() if k != "depends"},
                         {k: v for k, v in source["overrides"]["rpm"].items() if k != "depends"})
        self.assertIn("conflicts", base["overrides"]["rpm"])
        self.assertIn(requirement, base["depends"])
        self.assertEqual({k: v for k, v in base.items() if k not in ("depends", "overrides")},
                         {k: v for k, v in source.items() if k not in ("depends", "overrides")})

    def test_refuses_an_overlay_whose_engine_record_names_another_engine(self):
        self.records["olivares"] = record("olivares", b"a substituted engine\n")
        self.refused(self.overlay(), "not of the product's engine")

    def test_refuses_an_overlay_without_the_engine_record(self):
        del self.records["olivares"]
        self.refused(self.overlay(), "no evidence of the engine")

    def test_refuses_a_symbolic_link_a_hard_link_or_a_device(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE):
            info = tarfile.TarInfo(ep.ROOTFS_PREFIX + "olivares/extra")
            info.type, info.linkname = kind, "/etc/shadow"
            with self.subTest(kind=kind):
                self.refused(self.overlay(extra=[(info.name, info)]), "neither a regular file nor a directory")

    def test_refuses_a_link_in_place_of_a_record(self):
        entries = [(n, d) for n, d in members(self.records) if not n.endswith("olivares/scan.json")]
        info = tarfile.TarInfo(ep.ROOTFS_PREFIX + "olivares/scan.json")
        info.type, info.linkname = tarfile.SYMTYPE, "../claude-source/scan.json"
        self.refused(self.overlay(entries, extra=[(info.name, info)]), "neither a regular file nor a directory")

    def test_refuses_a_path_that_leaves_the_tree_or_an_unexpected_name(self):
        for name, pattern in (("../escape", "outside its tree"), ("/etc/passwd", "outside its tree"),
                              ("rootfs/usr/share/olivares/evidence/v1/olivares/../../x", "outside its tree"),
                              ("rootfs/etc/olivares/trust/installed-release.json", "outside"),
                              (ep.ROOTFS_PREFIX + "olivares/notes.txt", "not a component's evidence record"),
                              (ep.ROOTFS_PREFIX + "Olivares/manifest.json", "not a component's evidence record"),
                              ("transaction/installed-release.pin.json", "not the release receipt")):
            with self.subTest(name=name):
                self.refused(self.overlay(extra=[(name, b"x\n")]), pattern)

    def test_refuses_a_duplicate_member(self):
        name = ep.ROOTFS_PREFIX + "olivares/scan.json"
        self.refused(self.overlay(extra=[(name, b"a second scan\n")]), "twice")

    def test_refuses_an_incomplete_record_or_receipt(self):
        entries = [(n, d) for n, d in members(self.records) if not n.endswith("claude-source/sbom.spdx.json")]
        self.refused(self.overlay(entries), "claude-source: the record holds exactly")
        entries = [(n, d) for n, d in members(self.records) if n != "transaction/installed-release.sig"]
        self.refused(self.overlay(entries), "release receipt and its signature")

    def test_refuses_a_document_its_manifest_does_not_sign(self):
        self.records["claude-source"]["scan.json"] = encode({"scan": "changed after the seal"})
        self.refused(self.overlay(), "claude-source/scan.json is not the document its manifest signs")

    def test_refuses_another_version_or_a_record_of_another_release(self):
        self.refused(write_overlay(self.root / "v.tar.gz", members(self.records, dict(RELEASE, version=f"{RELEASE_SERIES}-rc.3"))),
                     f"not of {VERSION}")
        other = record("claude-source", b"plugin\n")
        manifest = json.loads(other["manifest.json"])
        manifest["release"] = dict(RELEASE, source_commit="f" * 40)
        other["manifest.json"] = encode(manifest)
        self.records["claude-source"] = other
        self.refused(self.overlay(), "another release than the receipt")

    def test_refuses_a_manifest_with_a_duplicate_key(self):
        self.records["olivares"]["manifest.json"] = b'{"component": {"id": "olivares"}, "component": {"id": "x"}}\n'
        self.refused(self.overlay(), "duplicate key")

    def test_refuses_an_existing_output(self):
        out = self.root / "exists"
        out.mkdir()
        with self.assertRaisesRegex(ep.Refused, "must be new"):
            ep.stage(self.overlay(), self.root / "product.rpm", VERSION, NATIVE, self.base, out)


class ReadBack(unittest.TestCase):
    """compare_payload over `rpm -qp --dump` and the unpacked payload of the built package."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.records = {"olivares": record("olivares", ENGINE)}
        self.expected = ep.expected_payload(self.records)
        for component, files in self.records.items():
            directory = self.root / ep.EVIDENCE_ROOT.lstrip("/") / component
            directory.mkdir(parents=True)
            for name, data in files.items():
                (directory / name).write_bytes(data)

    def dump(self, change=None):
        lines = []
        for path, (kind, digest) in sorted(self.expected.items()):
            mode = "040755" if kind == "dir" else "0100644"
            fields = [path, "0", "0", digest or "0" * 64, mode, "root", "root", "0", "0", "X", "X"]
            if change:
                fields = change(fields) or fields
            lines.append(" ".join(fields))
        return "\n".join(lines) + "\n"

    def test_accepts_the_overlay_byte_for_byte(self):
        ep.compare_payload(self.expected, self.dump(), self.root)

    def test_refuses_a_link_another_owner_or_mode_a_missing_or_extra_path_or_other_bytes(self):
        scan = f"{ep.EVIDENCE_ROOT}/olivares/scan.json"
        cases = {
            "is a link": lambda f: f[:4] + ["0120777"] + f[5:10] + ["/tmp/x"] if f[0] == scan else None,
            "is not root's": lambda f: f[:5] + ["olivares"] + f[6:] if f[0] == scan else None,
            "not a 0644 regular file": lambda f: f[:4] + ["0100666"] + f[5:] if f[0] == scan else None,
            "mode 775": lambda f: f[:4] + ["040775"] + f[5:] if f[0] == ep.TRUST_DIR else None,
        }
        for pattern, change in cases.items():
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ep.Refused, pattern):
                ep.compare_payload(self.expected, self.dump(change), self.root)
        with self.assertRaisesRegex(ep.Refused, "missing"):
            ep.compare_payload(self.expected, "".join(line + "\n" for line in self.dump().splitlines()
                                                      if not line.startswith(ep.TRUST_DIR)), self.root)
        extra = f"{ep.EVIDENCE_ROOT}/olivares/extra.json"
        (self.root / extra.lstrip("/")).write_bytes(b"{}\n")
        with self.assertRaisesRegex(ep.Refused, "extra"):
            ep.compare_payload(self.expected, self.dump() + f"{extra} 3 0 x 0100644 root root 0 0 X X\n", self.root)
        (self.root / scan.lstrip("/")).write_bytes(b"other bytes\n")
        with self.assertRaisesRegex(ep.Refused, "other bytes"):
            ep.compare_payload(self.expected, self.dump(), self.root)


class Wiring(unittest.TestCase):
    """The delivery, its check and both images carry the evidence package when a candidate's overlay is given."""

    def test_qualification_delivery_packages_and_reads_back_the_evidence_before_its_own_check(self):
        text = (KIWI / "qualification-delivery.sh").read_text()
        stage = text.index('evidence_package.py" stage')
        base = text.index('package --config "$base_config"')
        render = text.index("render-rpm-repodata.py\" render")
        check = text.index('evidence_package.py" check')
        own = text.index('python3 "$here/delivery_check.py"')
        self.assertLess(stage, base)
        self.assertLess(render, check)
        self.assertLess(check, own)

    def test_an_overlay_needs_a_candidate_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            overlay = Path(tmp) / "overlay.tar.gz"
            overlay.write_bytes(b"x")
            result = subprocess.run(["bash", str(KIWI / "qualification-delivery.sh"), str(Path(tmp) / "out")],
                                    cwd=ROOT, capture_output=True, text=True, timeout=30,
                                    env={**os.environ, "VERSION": "0.0.0-dev", "EVIDENCE_OVERLAY": str(overlay)})
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("EVIDENCE_OVERLAY is a candidate's sealed evidence", result.stderr)
            self.assertFalse((Path(tmp) / "out").exists())

    def test_product_only_builds_a_candidate_s_product_and_nothing_it_would_seal_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            for env, message in (({"VERSION": "0.0.0-dev"}, "VERSION must be X.Y.Z-rc.N"),
                                 ({"VERSION": VERSION, "PRODUCT_RPM": str(Path(tmp) / "p.rpm")}, "no PRODUCT_RPM"),
                                 ({"VERSION": VERSION, "EVIDENCE_OVERLAY": str(Path(tmp) / "o")}, "no PRODUCT_RPM")):
                (Path(tmp) / "p.rpm").write_bytes(b"rpm")
                with self.subTest(env=env):
                    result = subprocess.run(["bash", str(KIWI / "qualification-delivery.sh"), "--product-only",
                                             str(Path(tmp) / "out")], cwd=ROOT, capture_output=True, text=True,
                                            timeout=30, env={**os.environ, **env})
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(message, result.stderr)
                    self.assertFalse((Path(tmp) / "out").exists())
        text = (KIWI / "qualification-delivery.sh").read_text()
        product_only = text[text.index('if [ "$product_only" = true ]; then\n  step env'):]
        self.assertLess(product_only.index("product-dev.nfpm.yaml"), product_only.index("exit 0"))
        self.assertNotIn("rpm-payload-sign.py", product_only[:product_only.index("exit 0")])

    def test_product_only_embeds_the_rehearsal_key_never_none_or_the_production_anchor(self):
        key = "A" * 43 + "="
        with tempfile.TemporaryDirectory() as tmp:
            for env, message in (({}, "needs the rehearsal key"),
                                 ({"OLIVARES_OTA_PUBKEY": key}, "needs the rehearsal key"),
                                 ({"OLIVARES_OTA_PUBKEY": key, "OLIVARES_PRODUCTION_OTA_PUBKEY": key}, "never enters a rehearsal"),
                                 ({"OLIVARES_OTA_PUBKEY": "c2hvcnQ=", "OLIVARES_PRODUCTION_OTA_PUBKEY": key}, "32-byte Ed25519"),
                                 ({"OLIVARES_OTA_PUBKEY": "not base64!", "OLIVARES_PRODUCTION_OTA_PUBKEY": key}, "32-byte Ed25519")):
                with self.subTest(env=env):
                    clean = {k: v for k, v in os.environ.items() if not k.startswith("OLIVARES_")}
                    result = subprocess.run(["bash", str(KIWI / "qualification-delivery.sh"), "--product-only",
                                             str(Path(tmp) / "out")], cwd=ROOT, capture_output=True, text=True,
                                            timeout=30, env={**clean, "VERSION": VERSION, **env})
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(message, result.stderr)
                    self.assertFalse((Path(tmp) / "out").exists())
        text = (KIWI / "qualification-delivery.sh").read_text()
        self.assertIn("core/release.artifactVerifyKeyB64=$OLIVARES_OTA_PUBKEY", text)
        self.assertIn('info.get("ota_key") != sys.argv[3]', text)

    def test_both_rpm_readers_find_the_engine_under_either_payload_naming(self):
        # rpmbuild stores ./usr/bin/olivares; nfpm, which builds the product-only RPM, stores /usr/bin/olivares.
        import rpm_identity
        for members in (ep.ENGINE_MEMBERS, rpm_identity.ENGINE_MEMBERS):
            self.assertEqual(set(members), {"./usr/bin/olivares", "usr/bin/olivares", "/usr/bin/olivares"})

    def test_the_delivery_check_admits_the_evidence_package_and_nothing_else(self):
        import delivery_check
        self.assertEqual(delivery_check.EVIDENCE, "olivares-evidence")
        self.assertNotIn(delivery_check.EVIDENCE, delivery_check.PRODUCT)

    def test_the_image_checks_the_installed_evidence_against_its_engine(self):
        text = (KIWI / "config.sh").read_text()
        self.assertIn("rpm -q --quiet olivares-evidence", text)
        self.assertIn("rpm -V olivares-evidence", text)
        self.assertIn("! -type f ! -type d", text)
        self.assertIn('/usr/share/olivares/evidence/v1/olivares/manifest.json /usr/bin/olivares', text)


if __name__ == "__main__":
    unittest.main()
