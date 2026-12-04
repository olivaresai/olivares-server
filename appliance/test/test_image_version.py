# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Version identity from the image builder to the inventory embedded in each installer."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

IMAGES = Path(__file__).resolve().parents[1] / "images"
ROOT = IMAGES.parents[1]
SERIES = subprocess.check_output(["sh", str(ROOT / "scripts/build-ldflags.sh"), "--version"], text=True).strip()
CANDIDATE = SERIES + "-rc.1"


class ImageVersion(unittest.TestCase):
    def test_qualification_accepts_current_candidate_before_touching_the_tree(self):
        prior = str(int(SERIES.split(".")[0]) - 1) + ".1.0-rc.1"
        with tempfile.TemporaryDirectory() as tmp:
            for value in (SERIES, CANDIDATE, SERIES + "-rc", SERIES + "-rc.0", SERIES + ".0-rc.4",
                          "v" + CANDIDATE, prior, CANDIDATE + "\n", CANDIDATE + " "):
                with self.subTest(value=value):
                    result = subprocess.run(["bash", str(IMAGES / "kiwi/qualification-delivery.sh"), "out"],
                                            cwd=tmp, capture_output=True, text=True, env=dict(os.environ, VERSION=value))
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("run from the pinned source root" if value in (SERIES, CANDIDATE) else "VERSION",
                                  result.stderr)

    def test_candidate_rpm_round_trip_and_invalid_native_spelling(self):
        sys.path.insert(0, str(IMAGES / "kiwi"))
        self.addCleanup(sys.path.pop, 0)
        from image_version import convert_version
        native = SERIES + "~rc.1"
        self.assertEqual(convert_version(CANDIDATE), native)
        self.assertEqual(convert_version(native, from_rpm=True), CANDIDATE)
        self.assertEqual(convert_version(SERIES, from_rpm=True), SERIES)
        self.assertEqual(convert_version("0.0.0~dev", from_rpm=True), "0.0.0-dev")
        for invalid in (CANDIDATE, native + " ", SERIES + "~rc.0", SERIES + "~rc"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                convert_version(invalid, from_rpm=True)

    def test_record_reads_both_package_headers_and_rejects_the_wrong_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            media = root / "media"
            media.mkdir()
            for name in ("olivares", "olivares-appliance-base", "olivares-logos"):
                (media / (name + ".rpm")).write_bytes(b"package fixture")
            rpm = root / "rpm"
            rpm.write_text("#!/bin/sh\nfor last do :; done\nname=${last##*/}; name=${name%.rpm}\n"
                           "version=$PRODUCT; [ \"$name\" != olivares-appliance-base ] || version=$LAYER\n"
                           "[ \"$name\" != olivares-logos ] || version=${LOGOS:-$PRODUCT}\n"
                           "printf '%s|0|%s|1|x86_64|source|license' \"$name\" \"$version\"\n")
            rpm.chmod(0o755)
            lock = root / "lock.json"
            lock.write_text('{"image_packages": {}}')
            source, recipe = "a" * 40, "b" * 40
            witness = root / "readback.json"
            package_hash = hashlib.sha256(b"package fixture").hexdigest()
            native = SERIES + "~rc.1"
            other = str(int(SERIES.split('.')[0]) + 1) + '.0.0'
            for product, layer, expected, readback_hash, ok, logos in (
                    (native, native, CANDIDATE, package_hash, True, ""), (native, native, "", package_hash, True, ""),
                    # the system logos package is the product's own build, like the base layer
                    (native, native, CANDIDATE, package_hash, False, SERIES + "~rc.2"),
                    (SERIES + "~rc.2", native, CANDIDATE, package_hash, False, ""),
                    (native, SERIES, CANDIDATE, package_hash, False, ""), (SERIES, SERIES, CANDIDATE, package_hash, False, ""),
                    (other + "~rc.1", other + "~rc.1", other + "-rc.1", package_hash, False, ""),
                    (other + "~rc.1", other + "~rc.1", "", package_hash, False, ""),
                    (native, native, CANDIDATE, "c" * 64, False, "")):
                with self.subTest(product=product, layer=layer, expected=expected, readback_hash=readback_hash, logos=logos):
                    record = media / "package-lock.json"
                    record.unlink(missing_ok=True)
                    witness.write_text(json.dumps(dict(version=product.replace('~rc.', '-rc.'), source_commit=source,
                                                       rpm_sha256=readback_hash)))
                    cmd = [sys.executable, "-I", str(IMAGES / "anaconda/inventory.py"), str(media), str(lock),
                           expected, source, "--recipe-commit", recipe, "--rpm-readback", str(witness),
                           "--release-file", str(ROOT / "RELEASE-VERSION")]
                    p = subprocess.run(cmd, capture_output=True, text=True,
                                       env=dict(os.environ, PATH=str(root) + ":" + os.environ["PATH"],
                                                PRODUCT=product, LAYER=layer, LOGOS=logos))
                    self.assertEqual(p.returncode == 0, ok, p.stderr)
                    if ok:
                        result = json.loads(record.read_text())
                        self.assertEqual((result["version"], result["source_commit"], result["recipe_commit"]),
                                         (CANDIDATE, source, recipe))
                    else:
                        self.assertFalse(record.exists())

    def test_supplied_product_rpm_has_to_contain_the_requested_executable(self):
        source = "a" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            packages = root / "packages"
            packages.mkdir()
            package = packages / "product.rpm"
            # Stand-ins preserve the executable bytes through the extraction and invoke exactly the file mounted for readback.
            scripts = {
                "rpm": 'printf "olivares|%s" "$RPM_VERSION"',
                "rpm2cpio": 'cat -- "$1"',
                "cpio": 'case "$*" in *usr/bin/olivares*) cat;; *) exit 2;; esac',
                "docker": 'while [ "$#" -gt 0 ]; do case "$1" in -v) exe=${2%:/olivares:ro}; shift 2;; '
                          '*) shift;; esac; done; exec "$exe" version -o json',
            }
            for name, body in scripts.items():
                tool = root / name
                tool.write_text("#!/bin/sh\n" + body + "\n")
                tool.chmod(0o755)
            env = dict(os.environ, PATH=str(root) + ':' + os.environ['PATH'], RPM_VERSION=SERIES + "~rc.1")
            for version, commit, ok in ((CANDIDATE, source, True), (SERIES, source, False),
                                       (SERIES + '-rc.10', source, False), (CANDIDATE, 'b' * 40, False)):
                with self.subTest(version=version, commit=commit):
                    payload = json.dumps(dict(version=version, commit=commit))
                    package.write_text("#!/bin/sh\n" + "printf '%s\\n' '" + payload + "'\n")
                    result = subprocess.run([sys.executable, '-I', str(IMAGES / 'kiwi/rpm_identity.py'), str(packages),
                                             CANDIDATE, source], env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, ok, result.stderr)
                    if ok:
                        self.assertEqual(json.loads(result.stdout), dict(version=CANDIDATE, source_commit=source,
                                         rpm_sha256=hashlib.sha256(package.read_bytes()).hexdigest()))
                    else:
                        self.assertEqual(result.stdout, '')



if __name__ == "__main__":
    unittest.main()
