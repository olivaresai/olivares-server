#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The installer's erase confirmation (images/anaconda/addons/org_olivares_erase): what a storage plan erases, named by
disk, and confirmed only by those disks' names (plan.py, which the spoke reads); the spoke a mandatory one of the
Installation Summary; product.img carries the add-on where Anaconda loads it (/usr/share/anaconda/addons)."""
import ast
import gzip
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
ANACONDA = ROOT / "appliance/images/anaconda"
ADDON = ANACONDA / "addons/org_olivares_erase"
SPOKE = ADDON / "tui/spokes/erase_confirmation.py"

spec = importlib.util.spec_from_file_location("org_olivares_erase_plan", ADDON / "plan.py")
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)


def destroy(name, obj, what="", mount=""):
    return {"type": "destroy", "object": obj, "what": what, "name": name, "mount": mount}


def create(name, obj, what=""):
    return {"type": "create", "object": obj, "what": what, "name": name, "mount": ""}


# What «Use All Space» plans on a disk that holds an installed AlmaLinux: its partitions, their formats, the LVM volumes
# on them and the partition table go, a new table and partitions come.
REINSTALL = [
    destroy("almalinux-root", "format", "xfs", "/"), destroy("almalinux-root", "device", "lvmlv"),
    destroy("almalinux-swap", "format", "swap"), destroy("almalinux-swap", "device", "lvmlv"),
    destroy("almalinux", "device", "lvmvg"),
    destroy("vda3", "format", "physical volume (LVM)"), destroy("vda3", "device", "partition"),
    destroy("vda2", "format", "xfs", "/boot"), destroy("vda2", "device", "partition"),
    destroy("vda1", "format", "EFI System Partition", "/boot/efi"), destroy("vda1", "device", "partition"),
    destroy("vda", "format", "partition table (GPT)"),
    create("vda", "format", "partition table (GPT)"), create("vda1", "device", "partition"),
]


class Plan(unittest.TestCase):

    def test_a_plan_on_a_blank_disk_erases_nothing(self):
        blank = [create("vda", "format", "partition table (GPT)"), create("vda1", "device", "partition"),
                 create("vda1", "format", "xfs")]
        self.assertEqual(plan.erased(blank, ["vda"]), {})
        self.assertEqual(plan.names({}), [])
        self.assertFalse(plan.typed("vda", {}))

    def test_a_blank_disk_initialized_by_the_plan_erases_nothing(self):
        # Anaconda initializes a blank disk by destroying its empty format, which it lists as «Unknown» (measured on the
        # Server installer, Anaconda 40.22.3.57), and creating the partition table: the first install of a new machine
        # must not be asked to erase anything.
        for empty in ("Unknown", "unformatted"):
            with self.subTest(empty=empty):
                initialized = [destroy("vda", "format", empty), create("vda", "format", "partition table (GPT)"),
                               create("vda1", "device", "partition"), create("vda1", "format", "EFI System Partition")]
                self.assertEqual(plan.erased(initialized, ["vda"]), {})
        # An unformatted partition is still a partition the plan destroys.
        erased = plan.erased([destroy("vda3", "format", "unformatted"), destroy("vda3", "device", "partition")], ["vda"])
        self.assertEqual(erased, {"vda": [("vda3", [])]})
        self.assertEqual(plan.names(erased), ["vda"])

    def test_an_empty_partition_table_alone_holds_nothing(self):
        self.assertEqual(plan.erased([destroy("vda", "format", "partition table (MSDOS)")], ["vda"]), {})

    def test_a_reinstall_names_the_disk_its_partitions_and_their_volumes(self):
        erased = plan.erased(REINSTALL, ["vda", "vdb"])
        self.assertEqual(sorted(erased, key=str), [None, "vda"])
        self.assertEqual(erased["vda"], [("vda1", ["EFI System Partition /boot/efi"]), ("vda2", ["xfs /boot"]),
                                         ("vda3", ["physical volume (LVM)"])])
        self.assertEqual([name for name, _ in erased[None]], ["almalinux", "almalinux-root", "almalinux-swap"])
        self.assertEqual(plan.names(erased), ["vda"])

    def test_only_the_names_of_the_erased_disks_confirm(self):
        erased = plan.erased(REINSTALL, ["vda", "vdb"])
        self.assertTrue(plan.typed("vda", erased))
        self.assertTrue(plan.typed("  vda \n", erased))
        for text in ("", "vdb", "vda vda", "vda vdb", "yes", "c", "VDA", "/dev/vda"):
            with self.subTest(text=text):
                self.assertFalse(plan.typed(text, erased))
        two = plan.erased(REINSTALL + [destroy("vdb1", "format", "ext4"), destroy("vdb1", "device", "partition")],
                          ["vda", "vdb"])
        self.assertEqual(plan.names(two), ["vda", "vdb"])
        self.assertTrue(plan.typed("vdb vda", two))
        self.assertFalse(plan.typed("vda", two))

    def test_partitions_map_to_their_disk_whatever_its_naming(self):
        disks = ["sda", "nvme0n1", "md127", "vda", "vdaa"]
        for name, disk in (("sda2", "sda"), ("nvme0n1p3", "nvme0n1"), ("md127p1", "md127"), ("vda", "vda"),
                           ("vdaa1", "vdaa"), ("vda10", "vda"), ("almalinux-root", None), ("sdb1", None)):
            with self.subTest(name=name):
                self.assertEqual(plan.disk_of(name, disks), disk)

    def test_a_plan_of_volumes_alone_is_confirmed_by_the_word_erase(self):
        erased = plan.erased([destroy("data-lv", "device", "lvmlv")], ["vda"])
        self.assertEqual(plan.names(erased), ["erase"])
        self.assertTrue(plan.typed("erase", erased))

    def test_another_plan_is_not_the_one_confirmed(self):
        first = plan.erased(REINSTALL, ["vda"])
        other = plan.erased(REINSTALL + [destroy("vdb1", "device", "partition")], ["vda", "vdb"])
        self.assertEqual(plan.digest(first), plan.digest(plan.erased(list(reversed(REINSTALL)), ["vda"])))
        self.assertNotEqual(plan.digest(first), plan.digest(other))

    def test_the_screen_names_the_disk_its_model_size_partitions_and_systems(self):
        erased = plan.erased(REINSTALL, ["vda"])
        lines = plan.describe(erased, {"vda": {"model": "Virtio Block Device", "size": "40 GiB"}},
                              [("AlmaLinux 10.3 (Purple Lion) for x86_64", ["almalinux-root", "vda2", "vda1"]),
                               ("Another system", ["sdz1"])])
        self.assertEqual(lines[0], "vda (Virtio Block Device, 40 GiB)")
        self.assertIn("  vda2: xfs /boot", lines)
        self.assertIn("  vda1: EFI System Partition /boot/efi", lines)
        self.assertIn("Installed systems erased: AlmaLinux 10.3 (Purple Lion) for x86_64", lines)
        self.assertFalse([line for line in lines if "Another system" in line])


class Spoke(unittest.TestCase):

    def tree(self):
        return ast.parse(SPOKE.read_text())

    def test_the_spoke_is_a_mandatory_spoke_of_the_system_category(self):
        tree = self.tree()
        spoke = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "EraseConfirmationSpoke")
        self.assertEqual([ast.unparse(base) for base in spoke.bases], ["NormalTUISpoke"])
        body = {node.name: node for node in spoke.body if isinstance(node, ast.FunctionDef)}
        self.assertIn("category = SystemCategory", ast.unparse(spoke))
        self.assertEqual(ast.unparse(body["mandatory"].body[-1]), "return True")
        for name in ("completed", "status", "refresh", "input", "initialize", "apply"):
            self.assertIn(name, body)
        self.assertIn("Erase confirmation", ast.unparse(body["__init__"]))
        # The confirmation compares the plan it confirmed with the plan now: a changed plan asks again.
        self.assertIn("self._confirmed == plan_lib.digest(plan)", ast.unparse(body["completed"]))

    def test_the_spoke_reads_its_plan_by_path_and_the_applied_device_tree(self):
        text = SPOKE.read_text()
        self.assertIn('"plan.py"', text)
        self.assertIn("STORAGE.get_proxy(DEVICE_TREE)", text)
        self.assertIn("tree.GetActions()", text)
        # Only a kickstart's own clearing is an unattended answer; the shipped kickstarts clear nothing.
        self.assertIn("CLEAR_PARTITIONS_NONE", text)
        for kickstart in ("server.ks", "desktop.ks"):
            with self.subTest(kickstart=kickstart):
                lines = (ANACONDA / kickstart).read_text().splitlines()
                self.assertIn("clearpart --none", lines)
                self.assertFalse([line for line in lines if line.startswith(("zerombr", "clearpart --all"))])

    def test_every_add_on_file_compiles(self):
        for path in sorted(ADDON.rglob("*.py")):
            with self.subTest(path=path.relative_to(ADDON)):
                compile(path.read_text(), str(path), "exec")


class ProductImage(unittest.TestCase):

    def test_product_img_carries_the_add_on_where_anaconda_loads_add_ons(self):
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "product.img"
                subprocess.run([sys.executable, str(ANACONDA / "product_img.py"), str(out), edition, "1.0.0",
                                str(ROOT / "appliance/logos/assets")], check=True, capture_output=True, timeout=60)
                archive = gzip.decompress(out.read_bytes())
                files = sorted(ADDON.rglob("*.py"))
                self.assertIn(SPOKE, files)
                for path in files:
                    name = "usr/share/anaconda/addons/org_olivares_erase/" + path.relative_to(ADDON).as_posix()
                    self.assertIn(name.encode() + b"\x00", archive, name)
                    self.assertIn(path.read_bytes(), archive, name)


if __name__ == "__main__":
    unittest.main()
