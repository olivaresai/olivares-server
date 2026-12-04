# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Storage is Cockpit's (#4876 iii-4): no image or package carries the appliance's own storage helper, its units or its
growth unit, and the images carry cockpit-storaged (which requires udisks2) and cloud-init's own root growth."""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KIWI = ROOT / "appliance/images/kiwi"
ANACONDA = ROOT / "appliance/images/anaconda"

# What the layer built, shipped and enabled: the helper binary and its units, the growth template, the SELinux types and
# the engine's step-up authorizer. /mnt/olivares-backups and olivares_backups_t stay: the product's backup bundles are
# written there and the operator's mount (Cockpit Storage) is what fills it.
GONE = re.compile(r"olivares-portal-storage|olivares-helper-storage|olivares-grow-data|olivares_helper_storage"
                  r"|olivares_storage_grow|appliance/layer/storage|storage/authorize|authorizeStorageIntent")

SHIPPING = ("packaging/nfpm", "scripts/build-appliance-portal.sh", "appliance/images/anaconda", "appliance/images/kiwi",
            "appliance/layer/base/almalinux", "appliance/layer/base/units", "appliance/layer/netguard/package",
            "appliance/layer/portal/units", "appliance/selinux/access.tsv", "appliance/selinux/contexts.tsv",
            "appliance/selinux/denied.tsv", "appliance/selinux/manifest.tsv", "appliance/selinux/olivares.te",
            "appliance/selinux/olivares.fc", "core/api/server.go", "core/api/openapi.go", "core/api/openapi_permissions.go")


def shipped_files():
    for entry in SHIPPING:
        path = ROOT / entry
        if path.is_file():
            yield path
        elif path.is_dir():
            yield from (p for p in sorted(path.rglob("*")) if p.is_file() and p.suffix not in (".pyc",))


class NoStorageLayer(unittest.TestCase):
    def test_the_layer_its_tests_and_its_engine_endpoint_are_gone(self):
        for gone in ("appliance/layer/storage", "appliance/test/storage", "core/api/storage_authority.go",
                     "core/api/storage_authority_test.go", "appliance/layer/portal/storage_actions.go"):
            self.assertFalse((ROOT / gone).exists(), gone + " still exists")

    def test_no_image_package_unit_or_policy_names_a_storage_helper_or_the_growth_unit(self):
        for path in shipped_files():
            with self.subTest(path=str(path.relative_to(ROOT))):
                found = GONE.search(path.read_text(errors="replace"))
                self.assertIsNone(found, "names the storage layer: " + (found.group(0) if found else ""))


class CockpitStorageIsInTheImages(unittest.TestCase):
    def test_every_image_installs_cockpit_storaged_and_never_excludes_udisks2(self):
        config = (KIWI / "config.xml").read_text()
        self.assertIn('<package name="cockpit-storaged"/>', config)
        texts = [config] + [(ANACONDA / name).read_text() for name in ("server.ks", "desktop.ks")]
        for text in texts[1:]:
            self.assertRegex(text, r"(?m)^cockpit-storaged$")
        for text in texts:
            # cockpit-storaged requires udisks2 (AlmaLinux 10.2 AppStream metadata); an exclusion would drop the page's backend.
            self.assertNotRegex(text, r"(?m)^-(udisks2|cockpit-storaged)\b")
            self.assertNotIn('<ignore name="udisks2"', text)


class CloudInitGrowsTheRoot(unittest.TestCase):
    """S4: the disk image is written to a disk larger than the 12 GB image, and the btrfs root grows at the first boot by
    cloud-init's growpart and resizefs modules, the distribution's own route. Neither fails a unit on a disk with no
    room: growpart answers NOCHANGE and cloud-init records it."""

    def cloud_config(self):
        script = (KIWI / "config.sh").read_text()
        body = re.search(r"cat > /etc/cloud/cloud.cfg.d/90-olivares-appliance.cfg <<'CLOUD'\n(.*?)\nCLOUD\n", script, re.S)
        self.assertIsNotNone(body, "config.sh writes no cloud-init configuration")
        return body.group(1)

    def test_growpart_and_resizefs_are_configured_for_the_root(self):
        cfg = self.cloud_config()
        self.assertRegex(cfg, r"(?m)^growpart:\n  mode: auto\n  devices: \[\"/\"\]\n")
        self.assertRegex(cfg, r"(?m)^resize_rootfs: true$")

    def test_the_growpart_tool_is_installed_and_locked(self):
        # cloud-init does not require cloud-utils-growpart (AlmaLinux 10.2 AppStream, and 10.3's read 2026-11-16): without
        # the package its growpart module finds no tool, skips quietly and the disk stays at the image's size.
        config = (KIWI / "config.xml").read_text()
        self.assertEqual(config.count('<package name="cloud-utils-growpart"/>'), 1)
        lock = json.loads((ROOT / "appliance/images/toolchain/almalinux10/input-lock.json").read_text())
        entry = lock["image_packages"]["cloud-utils-growpart"]
        self.assertEqual(entry["repo"], "almalinux-appstream")
        self.assertTrue(entry["nevra"].startswith("cloud-utils-growpart-"))
        self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(entry["srpm"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(entry["url"], "https://repo.almalinux.org/almalinux/10.3/AppStream/x86_64/os/" + entry["href"])

    def test_the_appliances_own_growth_unit_is_not_enabled_or_shipped(self):
        preset = (ROOT / "appliance/layer/base/almalinux/10-olivares-appliance.preset").read_text()
        self.assertNotIn("olivares-grow-data", preset)
        for path in (ROOT / "packaging/nfpm").glob("*.yaml"):
            self.assertNotIn("olivares-grow-data", path.read_text(), str(path))
        self.assertFalse(list((ROOT / "appliance").rglob("olivares-grow-data@*")), "a growth unit file remains")


if __name__ == "__main__":
    unittest.main()
