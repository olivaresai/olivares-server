# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
"""Olivares AI Server branding across the installer, GDM, Plymouth, GNOME, qcow2 and OVA.

Verifies every branding contract row:
  1. Own olivares-logos package (Provides: system-logos, replaces almalinux-logos) using the 4-row Ledger O mark from
     web/src/components/layout/brand.tsx (second row orange, never the retired 3-row cut).
  2. Installer title, GDM and Plymouth show «Olivares AI Server».
  3. /etc/os-release keeps ID and ID_LIKE for compatibility and adds VARIANT="Olivares AI Server" and VARIANT_ID.
  4. Upstream attribution «based on AlmaLinux», license notices and /usr/share/almalinux-release/EULA stay intact.
  5. Both editions (Server text and GNOME), the qcow2 and the OVA are covered.
"""
import gzip
import importlib.util
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zlib

HERE = pathlib.Path(__file__).resolve().parents[1]
ROOT = HERE.parent
LOGOS = HERE / "logos"
KIWI = HERE / "images/kiwi"
ANACONDA = HERE / "images/anaconda"

# Canonical 4-row Ledger O paths from web/src/components/layout/brand.tsx (brandv4, 2026-06-10).
CANONICAL_ARC = "M16 5.5A10.5 10.5 0 0 1 16 26.5"
CANONICAL_ROWS = (
    "M8.4 10.5H13.2",
    "M8.4 14.5H15.4",
    "M8.4 18.5H15",
    "M8.4 22.5H13.4",
)
BRAND_ORANGE = "#f08000"

SAMPLE_ALMALINUX_OS_RELEASE = """\
NAME="AlmaLinux"
VERSION="10.3 (Purple Lion)"
ID="almalinux"
ID_LIKE="rhel centos fedora"
VERSION_ID="10.3"
PLATFORM_ID="platform:el10"
PRETTY_NAME="AlmaLinux 10.3 (Purple Lion)"
ANSI_COLOR="0;34"
LOGO="fedora-logo-icon"
CPE_NAME="cpe:/o:almalinux:almalinux:10::baseos"
HOME_URL="https://almalinux.org/"
DOCUMENTATION_URL="https://wiki.almalinux.org/"
VENDOR_NAME="AlmaLinux"
VENDOR_URL="https://almalinux.org/"
BUG_REPORT_URL="https://bugs.almalinux.org/"
"""


def load_json_yaml(path):
    return json.loads(re.sub(r"(?m)^\s*#.*$", "", path.read_text()))


def parse_os_release(text):
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        values[key] = value
    return values


def decode_rgba_png(data):
    """Minimal stdlib PNG decoder for RGBA (color type 6, bit depth 8, filter 0-4) test verification."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    pos = 8
    width = height = 0
    idat = bytearray()
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR":
            width, height, depth, color, comp, filt, interlace = struct.unpack(">IIBBBBB", chunk)
            if (depth, color, comp, filt, interlace) != (8, 6, 0, 0, 0):
                raise ValueError(f"unsupported PNG mode {(depth, color, comp, filt, interlace)}")
        elif ctype == b"IDAT":
            idat.extend(chunk)
        elif ctype == b"IEND":
            break
    raw = zlib.decompress(bytes(idat))
    stride = width * 4
    rows = []
    prev = bytearray(stride)
    idx = 0
    for _ in range(height):
        ftype = raw[idx]
        idx += 1
        scan = bytearray(raw[idx:idx + stride])
        idx += stride
        if ftype == 1:
            for i in range(4, stride):
                scan[i] = (scan[i] + scan[i - 4]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                scan[i] = (scan[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = scan[i - 4] if i >= 4 else 0
                scan[i] = (scan[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = scan[i - 4] if i >= 4 else 0
                b = prev[i]
                c = prev[i - 4] if i >= 4 else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if pa <= pb and pa <= pc else (b if pb <= pc else c)
                scan[i] = (scan[i] + pr) & 0xFF
        elif ftype != 0:
            raise ValueError(f"unsupported PNG filter {ftype}")
        rows.append(bytes(scan))
        prev = scan
    return width, height, rows


def read_newc_cpio_gz(path):
    """Read a gzip-compressed SVR4 newc cpio archive into {path: bytes}."""
    raw = gzip.decompress(pathlib.Path(path).read_bytes())
    entries = {}
    pos = 0
    while pos + 110 <= len(raw):
        magic = raw[pos:pos + 6]
        if magic != b"070701":
            raise ValueError(f"bad cpio newc magic {magic!r} at {pos}")
        fields = [int(raw[pos + 6 + 8 * i:pos + 14 + 8 * i], 16) for i in range(13)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        name_start = pos + 110
        name = raw[name_start:name_start + namesize - 1].decode("utf-8")
        data_start = (name_start + namesize + 3) & ~3
        data_end = data_start + filesize
        pos = (data_end + 3) & ~3
        if name == "TRAILER!!!":
            break
        # Only a leading «./» is a prefix: lstrip("./") would also eat the dot of «.buildstamp».
        entries[name[2:] if name.startswith("./") else name] = (mode, raw[data_start:data_end])
    return entries


class OlivaresLogosPackage(unittest.TestCase):
    """Row 1: own system-logos package with the canonical 4-row Ledger O mark."""

    def test_logos_nfpm_manifest_provides_system_logos_and_replaces_almalinux_logos(self):
        manifest_path = LOGOS / "olivares-logos.yaml"
        self.assertTrue(manifest_path.is_file(), "missing appliance/logos/olivares-logos.yaml")
        manifest = load_json_yaml(manifest_path)
        self.assertEqual(manifest["name"], "olivares-logos")
        self.assertEqual(manifest["arch"], "all")
        self.assertEqual(manifest["license"], "AGPL-3.0-only")
        rpm = manifest.get("overrides", {}).get("rpm", {})
        provides = rpm.get("provides", [])
        self.assertTrue(
            any(p == "system-logos" or p.startswith("system-logos ") for p in provides),
            f"olivares-logos must declare Provides: system-logos (got {provides!r})",
        )
        self.assertTrue(
            any(p == "redhat-logos" or p.startswith("redhat-logos ") for p in provides),
            f"olivares-logos must declare Provides: redhat-logos (got {provides!r})",
        )
        self.assertIn("almalinux-logos", rpm.get("conflicts", []))
        self.assertIn("almalinux-logos", rpm.get("replaces", []))

    def test_logos_manifest_owns_anaconda_gdm_plymouth_gnome_and_favicon_paths(self):
        manifest = load_json_yaml(LOGOS / "olivares-logos.yaml")
        contents = manifest.get("contents", [])
        by_dst = {entry["dst"]: entry for entry in contents}
        required_files = (
            # GDM & Plymouth & general pixmaps
            "/usr/share/pixmaps/system-logo-white.png",
            "/usr/share/pixmaps/fedora-gdm-logo.png",
            "/usr/share/pixmaps/fedora-logo.png",
            "/usr/share/pixmaps/fedora-logo-small.png",
            "/usr/share/pixmaps/fedora-logo-sprite.png",
            "/usr/share/pixmaps/fedora-logo-sprite.svg",
            "/usr/share/pixmaps/fedora-logo.ico",
            "/usr/share/pixmaps/bootloader/bootlogo_128.png",
            "/usr/share/pixmaps/bootloader/bootlogo_256.png",
            # Plymouth charge theme (spinner symlinks to /usr/share/pixmaps/system-logo-white.png)
            "/usr/share/plymouth/themes/charge/watermark.png",
            "/usr/share/plymouth/themes/charge/background-tile.png",
            # Anaconda GUI & boot splash
            "/usr/share/anaconda/pixmaps/sidebar-logo.png",
            "/usr/share/anaconda/pixmaps/sidebar-bg.png",
            "/usr/share/anaconda/pixmaps/topbar-bg.png",
            "/usr/share/anaconda/pixmaps/redhat.css",
            "/usr/share/anaconda/boot/syslinux-splash.png",
            # GNOME Settings / About & hicolor icons
            "/usr/share/icons/hicolor/scalable/apps/olivares-logo-icon.svg",
            "/usr/share/icons/hicolor/scalable/apps/olivares-logo-icon-dark.svg",
            "/usr/share/icons/hicolor/scalable/apps/fedora-logo-icon.svg",
            "/usr/share/icons/hicolor/scalable/apps/system-logo-icon.svg",
            "/usr/share/icons/hicolor/scalable/apps/start-here.svg",
            "/usr/share/icons/hicolor/scalable/apps/org.fedoraproject.AnacondaInstaller.svg",
            "/usr/share/icons/hicolor/scalable/places/start-here.svg",
            "/usr/share/icons/hicolor/48x48/apps/anaconda.png",
            "/usr/share/icons/hicolor/256x256/apps/olivares-logo-icon.png",
            "/usr/share/icons/hicolor/256x256/apps/fedora-logo-icon.png",
            "/usr/share/icons/hicolor/256x256/apps/system-logo-icon.png",
            # Favicon
            "/etc/favicon.png",
            # Package docs & AlmaLinux attribution
            "/usr/share/doc/olivares-logos/LICENSE",
            "/usr/share/doc/olivares-logos/NOTICE",
            "/usr/share/doc/olivares-logos/DISCLAIMER.md",
            "/usr/share/doc/olivares-logos/ATTRIBUTION.txt",
        )
        for dst in required_files:
            with self.subTest(dst=dst):
                self.assertIn(dst, by_dst, f"olivares-logos.yaml lacks {dst}")
                entry = by_dst[dst]
                if entry.get("type") not in ("dir", "symlink"):
                    src = ROOT / entry["src"]
                    self.assertTrue(src.is_file(), f"source file missing for {dst}: {entry['src']}")
        # plymouth-theme-spinner owns /usr/share/plymouth/themes/spinner/watermark.png as a symlink to
        # /usr/share/pixmaps/system-logo-white.png; claiming it here would cause an RPM file conflict.
        self.assertNotIn("/usr/share/plymouth/themes/spinner/watermark.png", by_dst)
        attribution = (ROOT / by_dst["/usr/share/doc/olivares-logos/ATTRIBUTION.txt"]["src"]).read_text()
        self.assertIn("Olivares AI Server", attribution)
        self.assertIn("based on AlmaLinux", attribution)
        self.assertIn("/usr/share/almalinux-release/EULA", attribution)

    def test_logos_assets_match_canonical_four_row_ledger_o_generator(self):
        generator = LOGOS / "generate.py"
        self.assertTrue(generator.is_file(), "missing appliance/logos/generate.py")
        check = subprocess.run([sys.executable, str(generator), "--check"], capture_output=True, text=True, timeout=60)
        self.assertEqual(check.returncode, 0, f"generate.py --check failed:\n{check.stdout}\n{check.stderr}")

        # Verify parity with web/src/components/layout/brand.tsx (4 rows, second row orange, never 3-row cut).
        brand_tsx = (ROOT / "web/src/components/layout/brand.tsx").read_text()
        self.assertIn(CANONICAL_ARC, brand_tsx)
        for row in CANONICAL_ROWS:
            self.assertIn(row, brand_tsx)

        for svg_name in (
            "olivares-mark-dark.svg",
            "olivares-mark-light.svg",
            "olivares-logo-dark.svg",
            "olivares-logo-light.svg",
        ):
            svg_path = LOGOS / "assets" / svg_name
            with self.subTest(svg=svg_name):
                self.assertTrue(svg_path.is_file(), f"missing {svg_path}")
                text = svg_path.read_text()
                self.assertIn(CANONICAL_ARC, text)
                for row in CANONICAL_ROWS:
                    self.assertIn(row, text, f"{svg_name} missing canonical row {row}")
                # Second row must be the orange flagged WRITE stroke (#f08000 / gradient).
                row2_line = next(line for line in text.splitlines() if CANONICAL_ROWS[1] in line)
                self.assertTrue(
                    BRAND_ORANGE in row2_line.lower() or "url(#" in row2_line,
                    f"{svg_name} second row is not orange: {row2_line}",
                )
                self.assertIn(BRAND_ORANGE, text.lower())

        # Pixel-level verification of the 256x256 icon: confirm 4 distinct left-side horizontal rows,
        # with ONLY row 2 orange (R>200, 90<G<170, B<60) and rows 1/3/4 ink (not orange).
        w, h, rows = decode_rgba_png((LOGOS / "assets/icon-256.png").read_bytes())
        self.assertEqual((w, h), (256, 256))
        # ViewBox is "3.5 2 28 28", so y in [10.5, 14.5, 18.5, 22.5] maps to ((y - 2) / 28) * 256;
        # left-side ledger bars span x in [8.4..13.2], so x=10.8 -> ((10.8 - 3.5) / 28) * 256 ~= 67.
        x_sample = int(round(((10.8 - 3.5) / 28.0) * w))
        for idx, y_svg in enumerate((10.5, 14.5, 18.5, 22.5), start=1):
            y_px = int(round(((y_svg - 2.0) / 28.0) * h))
            r, g, b, a = rows[y_px][x_sample * 4:x_sample * 4 + 4]
            self.assertGreater(a, 200, f"row {idx} at ({x_sample},{y_px}) is transparent (missing 4th row?)")
            if idx == 2:
                self.assertGreater(r, 200, f"row 2 must be orange, got {(r, g, b, a)}")
                self.assertTrue(90 <= g <= 170 and b < 60, f"row 2 must be orange, got {(r, g, b, a)}")
            else:
                self.assertFalse(r > 200 and g < 170 and b < 60, f"row {idx} must be ink, not orange: {(r, g, b, a)}")

        # Also verify lockup PNGs exist and decode cleanly as valid RGBA PNGs.
        for png_name in (
            "system-logo-white.png",
            "fedora-gdm-logo.png",
            "fedora-logo.png",
            "fedora-logo-small.png",
            "sidebar-logo.png",
            "watermark.png",
        ):
            with self.subTest(png=png_name):
                pw, ph, _ = decode_rgba_png((LOGOS / "assets" / png_name).read_bytes())
                self.assertGreater(pw, 64)
                self.assertGreater(ph, 24)

    def test_delivery_and_recipes_carry_olivares_logos_instead_of_almalinux_logos(self):
        spec = importlib.util.spec_from_file_location("delivery_check", KIWI / "delivery_check.py")
        delivery = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(delivery)
        self.assertIn("olivares-logos", delivery.PRODUCT)

        qual = (KIWI / "qualification-delivery.sh").read_text()
        self.assertIn("appliance/logos/olivares-logos.yaml", qual)

        taskfile = (HERE / "Taskfile.yml").read_text()
        self.assertIn("appliance/logos/olivares-logos.yaml", taskfile)

        # KIWI config.xml installs olivares-logos on both AlmaLinux editions and never almalinux-logos.
        config_xml = ET.parse(KIWI / "config.xml").getroot()
        for profile in ("almalinux10-server-amd64", "almalinux10-desktop-amd64"):
            pkgs = [
                p.get("name")
                for section in config_xml.iter("packages")
                if section.get("type") == "image" and profile in (section.get("profiles") or "").split(",")
                for p in section.iter("package")
            ]
            self.assertIn("olivares-logos", pkgs, profile)
            self.assertNotIn("almalinux-logos", pkgs, profile)

        # Both Anaconda kickstarts install olivares-logos and exclude almalinux-logos.
        for edition in ("server", "desktop"):
            ks = (ANACONDA / f"{edition}.ks").read_text()
            pkg_lines = [line.strip() for line in ks.split("%packages", 1)[1].split("%end", 1)[0].splitlines()
                         if line.strip() and not line.strip().startswith("#")]
            self.assertIn("olivares-logos", pkg_lines, edition)
            self.assertIn("-almalinux-logos", pkg_lines, edition)
            if edition == "desktop":
                # gnome-desktop comps includes almalinux-backgrounds, which hard-requires almalinux-logos.
                self.assertIn("-almalinux-backgrounds", pkg_lines, edition)


class InstallerGdmPlymouthBranding(unittest.TestCase):
    """Row 2 & Row 4: Anaconda product.img, GDM dconf logo, and Plymouth watermark show Olivares AI Server."""

    def test_product_img_brands_anaconda_as_olivares_ai_server_and_keeps_almalinux_eula(self):
        script = ANACONDA / "product_img.py"
        self.assertTrue(script.is_file(), "missing appliance/images/anaconda/product_img.py")
        for edition, want_variant in (("server", "Server"), ("desktop", "GNOME")):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                out = pathlib.Path(tmp) / "product.img"
                res = subprocess.run(
                    [sys.executable, str(script), str(out), edition, "1.0.0", str(LOGOS / "assets")],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                entries = read_newc_cpio_gz(out)
                self.assertIn(".buildstamp", entries)
                buildstamp = entries[".buildstamp"][1].decode("utf-8")
                self.assertIn("Product=Olivares AI Server\n", buildstamp)
                self.assertIn(f"Variant={want_variant}\n", buildstamp)
                self.assertIn("IsFinal=True\n", buildstamp)

                conf_path = "etc/anaconda/profile.d/olivares-ai-server.conf"
                self.assertIn(conf_path, entries, "Anaconda 40 loads profiles from /etc/anaconda/profile.d/*.conf")
                conf = entries[conf_path][1].decode("utf-8")
                self.assertIn("[Profile]\n", conf)
                self.assertIn("profile_id = olivares-ai-server\n", conf)
                self.assertIn("base_profile = almalinux\n", conf)
                self.assertIn("[Profile Detection]\n", conf)
                self.assertIn("os_id = almalinux\n", conf)
                self.assertIn("eula = /usr/share/almalinux-release/EULA", conf)
                self.assertIn("custom_stylesheet = /usr/share/anaconda/pixmaps/redhat.css", conf)
                # Anaconda 40's AnacondaConfiguration rejects unknown sections in profile.d files.
                self.assertNotIn("[Product]", conf)
                self.assertNotIn("[Base Product]", conf)

                for asset in (
                    "usr/share/anaconda/pixmaps/sidebar-logo.png",
                    "usr/share/anaconda/pixmaps/sidebar-bg.png",
                    "usr/share/anaconda/pixmaps/topbar-bg.png",
                    "usr/share/anaconda/pixmaps/redhat.css",
                    "usr/share/pixmaps/system-logo-white.png",
                ):
                    self.assertIn(asset, entries, f"product.img missing {asset}")
                    self.assertGreater(len(entries[asset][1]), 0, asset)

                # Deterministic output: building a second time produces identical bytes.
                out2 = pathlib.Path(tmp) / "product2.img"
                res2 = subprocess.run(
                    [sys.executable, str(script), str(out2), edition, "1.0.0", str(LOGOS / "assets")],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(res2.returncode, 0, res2.stderr)
                self.assertEqual(out.read_bytes(), out2.read_bytes())

    def test_product_img_refuses_a_version_the_image_version_record_does_not_accept(self):
        script = ANACONDA / "product_img.py"
        for version, want in (("1.0.0", "1.0.0"), ("1.10.0", "1.10.0"), ("1.0.0-rc.4", "1.0.0-rc.4"), ("0.0.0-dev", "0.0.0-dev"),
                              ("", "1.0.0")):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as tmp:
                out = pathlib.Path(tmp) / "product.img"
                res = subprocess.run([sys.executable, str(script), str(out), "server", version, str(LOGOS / "assets")],
                                     capture_output=True, text=True, timeout=30)
                self.assertEqual(res.returncode, 0, res.stderr)
                stamp = read_newc_cpio_gz(out)[".buildstamp"][1].decode("utf-8")
                self.assertIn(f"\nVersion={want}\n", stamp)
        for version in (" 1.0.0", "1.0.0\n", "1.0.0\nIsFinal=False", "1.0.0;reboot", "v1.0.0", "1.0", "01.0.0", "1.0.0-rc.0",
                        "1.0.0~rc.3", "latest", "1.0.0 (based on AlmaLinux)"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as tmp:
                out = pathlib.Path(tmp) / "product.img"
                res = subprocess.run([sys.executable, str(script), str(out), "server", version, str(LOGOS / "assets")],
                                     capture_output=True, text=True, timeout=30)
                self.assertEqual(res.returncode, 2, f"{version!r} must be refused: {res.stderr}")
                self.assertIn("invalid image product version", res.stderr)
                self.assertNotIn("Traceback", res.stderr)
                self.assertFalse(out.exists(), "a refused version writes no image")

    def test_anaconda_build_embeds_and_verifies_product_img(self):
        build = (ANACONDA / "build.sh").read_text()
        self.assertIn("product_img.py", build)
        self.assertIn("/images/product.img", build)
        self.assertIn("-extract /images/product.img", build)
        self.assertIn("--brand-grub", build)
        self.assertIn("--check-grub", build)
        self.assertIn("/EFI/BOOT/grub.cfg", build)
        self.assertIn("/boot/grub2/grub.cfg", build)

    def test_product_img_rebrands_iso_grub_menus_without_changing_stage2_volume_label(self):
        script = ANACONDA / "product_img.py"
        sample_efi = (
            'set default="1"\n'
            "search --no-floppy --set=root -l 'AlmaLinux-10-3-x86_64-dvd'\n"
            "menuentry 'Install AlmaLinux 10.3' --class fedora --class gnu-linux --class gnu --class os {\n"
            "\tlinuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd quiet\n"
            "\tinitrdefi /images/pxeboot/initrd.img\n"
            "}\n"
            "menuentry 'Test this media & install AlmaLinux 10.3' --class fedora --class gnu-linux --class gnu --class os {\n"
            "\tlinuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd rd.live.check quiet\n"
            "\tinitrdefi /images/pxeboot/initrd.img\n"
            "}\n"
            "menuentry 'Install AlmaLinux 10.3 in FIPS mode' --class fedora --class gnu-linux --class gnu --class os {\n"
            "\tlinuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd quiet fips=1\n"
            "\tinitrdefi /images/pxeboot/initrd.img\n"
            "}\n"
            "submenu 'Troubleshooting -->' {\n"
            "\tmenuentry 'Install AlmaLinux 10.3 in basic graphics mode' --class fedora --class gnu-linux {\n"
            "\t\tlinuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd nomodeset quiet\n"
            "\t\tinitrdefi /images/pxeboot/initrd.img\n"
            "\t}\n"
            "\tmenuentry 'Rescue an AlmaLinux system' --class fedora --class gnu-linux {\n"
            "\t\tlinuxefi /images/pxeboot/vmlinuz inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd inst.rescue quiet\n"
            "\t\tinitrdefi /images/pxeboot/initrd.img\n"
            "\t}\n"
            "}\n"
        )
        sample_bios = sample_efi.replace("linuxefi", "linux").replace("initrdefi", "initrd")
        for edition, want_title in (("server", "Olivares AI Server"), ("desktop", "Olivares AI Server GNOME")):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                efi = pathlib.Path(tmp) / "efi-grub.cfg"
                bios = pathlib.Path(tmp) / "bios-grub.cfg"
                efi.write_text(sample_efi)
                bios.write_text(sample_bios)
                unbranded_check = subprocess.run(
                    [sys.executable, str(script), "--check-grub", edition, str(efi), str(bios)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertNotEqual(unbranded_check.returncode, 0, "unbranded AlmaLinux menuentry must fail --check-grub")

                brand = subprocess.run(
                    [sys.executable, str(script), "--brand-grub", edition, str(efi), str(bios)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(brand.returncode, 0, brand.stderr)
                for cfg_path in (efi, bios):
                    cfg = cfg_path.read_text()
                    self.assertIn(f"menuentry 'Install {want_title}'", cfg)
                    self.assertIn(f"menuentry 'Test this media & install {want_title}'", cfg)
                    self.assertIn(f"menuentry 'Install {want_title} in FIPS mode'", cfg)
                    self.assertIn(f"menuentry 'Install {want_title} in basic graphics mode'", cfg)
                    self.assertIn("menuentry 'Rescue an Olivares AI Server system'", cfg)
                    # Stage2 volume label must stay untouched so mkksiso and dracut mount the ISO.
                    self.assertIn("search --no-floppy --set=root -l 'AlmaLinux-10-3-x86_64-dvd'", cfg)
                    self.assertIn("inst.stage2=hd:LABEL=AlmaLinux-10-3-x86_64-dvd", cfg)
                    # No menuentry title may still say AlmaLinux.
                    titles = re.findall(r"menuentry '([^']*)'", cfg)
                    self.assertEqual(len(titles), 5)
                    self.assertFalse([t for t in titles if "AlmaLinux" in t], titles)
                    # boot-check.py's top-level entry parser still extracts all 3 top-level entries cleanly.
                    top_entries = re.findall(r"^menuentry '[^']*'[^{\n]*\{\n(.*?)^\}", cfg, re.M | re.S)
                    self.assertEqual(len(top_entries), 3)

                branded_check = subprocess.run(
                    [sys.executable, str(script), "--check-grub", edition, str(efi), str(bios)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(branded_check.returncode, 0, branded_check.stderr)

    def test_desktop_gdm_branding_configures_olivares_logo_on_desktop_only(self):
        overlay_branding = KIWI / "almalinux10-desktop-amd64/etc/dconf/db/gdm.d/00-olivares-branding"
        self.assertTrue(overlay_branding.is_file(), "desktop KIWI overlay lacks gdm branding drop-in")
        text = overlay_branding.read_text()
        self.assertIn("[org/gnome/login-screen]", text)
        self.assertIn("logo='/usr/share/pixmaps/fedora-gdm-logo.png'", text)
        self.assertFalse((KIWI / "almalinux10-server-amd64/etc/dconf/db/gdm.d/00-olivares-branding").exists())

        desktop_ks = (ANACONDA / "desktop.ks").read_text()
        self.assertIn("/etc/dconf/db/gdm.d/00-olivares-branding", desktop_ks)
        self.assertIn("logo='/usr/share/pixmaps/fedora-gdm-logo.png'", desktop_ks)


VARIANT_SCRIPT = LOGOS / "os-release-variant"
VARIANT_PROGRAM = "/usr/libexec/olivares-logos/os-release-variant"
VARIANT_ACTION = "/etc/dnf/plugins/post-transaction-actions.d/olivares-os-release.action"


class OsReleaseVariantKept(unittest.TestCase):
    """The variant survives almalinux-release updates. /usr/lib/os-release is almalinux-release's, with no config flag: an
    update or reinstall replaces it and drops VARIANT (measured in an AlmaLinux 10 container). olivares-logos ships ONE
    apply script, which the image builds run, and a dnf post-transaction action that runs it after every dnf transaction
    (dnf, dnf-automatic): once per transaction, cheap when nothing changed, and it also repairs a plain rpm -U at the next
    transaction."""

    def run_variant(self, os_release, *args, image=None):
        cmd = ["bash", str(VARIANT_SCRIPT), "--os-release", str(os_release)]
        if image is not None:
            cmd += ["--image", str(image)]
        return subprocess.run(cmd + list(args), capture_output=True, text=True, timeout=30)

    def test_the_script_brands_and_a_second_run_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            os_release = pathlib.Path(tmp) / "os-release"
            os_release.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
            res = self.run_variant(os_release, "--variant-id", "olivares-server")
            self.assertEqual(res.returncode, 0, res.stderr)
            first = os_release.read_text()
            parsed = parse_os_release(first)
            self.assertEqual((parsed.get("ID"), parsed.get("ID_LIKE")), ("almalinux", "rhel centos fedora"))
            self.assertEqual((parsed.get("VARIANT"), parsed.get("VARIANT_ID")), ("Olivares AI Server", "olivares-server"))
            self.assertIn("based on AlmaLinux", parsed.get("PRETTY_NAME", ""))
            stamp = os_release.stat().st_mtime_ns
            res = self.run_variant(os_release, "--variant-id", "olivares-server")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(os_release.read_text(), first, "a second run must leave the file as it is")
            self.assertEqual(os_release.stat().st_mtime_ns, stamp, "a run with nothing to change writes nothing")

    def failing_variant(self, os_release, shims=(), file_size_limit=None):
        """Runs the script with commands on PATH replaced by shims ({name: script}) and, if asked, with no room to write:
        the file size limit makes the next write fail with EFBIG, as a full disk would."""
        env = dict(os.environ)
        if shims:
            bindir = pathlib.Path(tempfile.mkdtemp(prefix="variant-shims-"))
            self.addCleanup(shutil.rmtree, bindir, True)
            for name, body in shims.items():
                (bindir / name).write_text("#!/bin/bash\n" + body + "\n")
                (bindir / name).chmod(0o755)
            env["PATH"] = f"{bindir}:{env.get('PATH', '/usr/bin:/bin')}"

        def no_room():
            import resource
            import signal
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_size_limit, file_size_limit))

        return subprocess.run(["bash", str(VARIANT_SCRIPT), "--os-release", str(os_release), "--variant-id",
                               "olivares-server"], capture_output=True, text=True, timeout=30, env=env,
                              preexec_fn=no_room if file_size_limit is not None else None)

    def assert_untouched(self, directory, os_release, res):
        self.assertNotEqual(res.returncode, 0, "a failed replacement is an error")
        self.assertEqual(os_release.read_text(), SAMPLE_ALMALINUX_OS_RELEASE, "the original stays as it was")
        self.assertEqual(sorted(p.name for p in directory.iterdir()), [os_release.name], "no temp file is left")

    def test_a_write_that_fails_half_way_leaves_the_original_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            os_release = pathlib.Path(tmp) / "os-release"
            os_release.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
            self.assert_untouched(pathlib.Path(tmp), os_release, self.failing_variant(os_release, file_size_limit=0))

    def test_a_refused_rename_or_label_leaves_the_original_intact(self):
        for label, shims in (("mv refused", {"mv": "exit 1"}),
                             ("label refused", {"selinuxenabled": "exit 0", "chcon": "exit 1"})):
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                os_release = pathlib.Path(tmp) / "os-release"
                os_release.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
                self.assert_untouched(pathlib.Path(tmp), os_release, self.failing_variant(os_release, shims))

    def test_the_file_is_replaced_by_rename_with_the_originals_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            os_release = root / "usr/lib/os-release"
            os_release.parent.mkdir(parents=True)
            os_release.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
            os_release.chmod(0o600)
            (root / "etc").mkdir()
            (root / "etc/os-release").symlink_to("../usr/lib/os-release")
            inode = os_release.stat().st_ino
            calls = root / "chcon.calls"
            res = self.failing_variant(root / "etc/os-release", {
                "selinuxenabled": "exit 0",
                "chcon": f'printf "%s\\n" "$*" >> {calls}'})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((root / "etc/os-release").is_symlink(), "the link stays a link")
            self.assertEqual(parse_os_release(os_release.read_text()).get("VARIANT_ID"), "olivares-server")
            self.assertNotEqual(os_release.stat().st_ino, inode, "a new file renamed over the original, not a rewrite")
            self.assertEqual(os_release.stat().st_mode & 0o777, 0o644)
            self.assertEqual(sorted(p.name for p in os_release.parent.iterdir()), ["os-release"])
            chcon = calls.read_text().split()
            self.assertEqual(chcon[0], f"--reference={os_release.resolve()}", chcon)
            self.assertEqual(pathlib.Path(chcon[-1]).parent, os_release.resolve().parent,
                             "the temp file is in the same directory")

    def test_without_selinux_no_label_is_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            os_release = pathlib.Path(tmp) / "os-release"
            os_release.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
            marker = pathlib.Path(tmp).parent / (pathlib.Path(tmp).name + ".chcon")
            self.addCleanup(lambda: marker.unlink(missing_ok=True))
            res = self.failing_variant(os_release, {"selinuxenabled": "exit 1", "chcon": f"touch {marker}; exit 1"})
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(marker.exists(), "no chcon while SELinux is disabled (a build root, a container)")
            self.assertEqual(parse_os_release(os_release.read_text()).get("VARIANT_ID"), "olivares-server")

    def test_without_an_id_the_variant_follows_the_declared_image(self):
        for marker, want in (("almalinux10-desktop-amd64\n", "olivares-server-gnome"),
                             ("almalinux10-server-amd64\n", "olivares-server"), (None, "olivares-server")):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as tmp:
                os_release, image = pathlib.Path(tmp) / "os-release", pathlib.Path(tmp) / "image"
                os_release.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
                if marker is not None:
                    image.write_text(marker)
                res = self.run_variant(os_release, image=image)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(parse_os_release(os_release.read_text()).get("VARIANT_ID"), want)

    def test_the_package_ships_the_script_and_a_once_per_transaction_action(self):
        manifest = json.loads(re.sub(r"(?m)^\s*#.*$", "", (LOGOS / "olivares-logos.yaml").read_text()))
        dst = {c["dst"]: c for c in manifest["contents"]}
        self.assertEqual(dst[VARIANT_PROGRAM]["src"], "appliance/logos/os-release-variant")
        self.assertEqual(dst[VARIANT_PROGRAM]["file_info"]["mode"], 0o755)
        action = dst[VARIANT_ACTION]
        self.assertEqual((LOGOS / pathlib.Path(action["src"]).name).read_text().split("\n")[-2:],
                         ["*:any:" + VARIANT_PROGRAM, ""],
                         "one line, no substitution variable: the plugin runs it once per transaction, after any")
        self.assertIn("python3-dnf-plugin-post-transaction-actions", manifest["overrides"]["rpm"]["depends"])

    def test_the_image_builds_run_the_same_script(self):
        for path in (ANACONDA / "server.ks", ANACONDA / "desktop.ks", HERE / "images/kiwi/config.sh"):
            with self.subTest(path=path.name):
                text = path.read_text()
                self.assertIn(VARIANT_PROGRAM, text)
                self.assertIn("--system-release /etc/system-release", text)
                self.assertNotIn("new_os_release", text, "no copy of the apply logic beside the script")

    def test_os_release_variant_brands_system_release_for_plymouth_without_touching_almalinux_release(self):
        # AlmaLinux 10's Plymouth text splash (libply-splash-core.so.5) reads /etc/system-release, which is a symlink
        # to almalinux-release. Replacing /etc/system-release with a regular file brands Plymouth while keeping
        # /etc/almalinux-release and /etc/redhat-release -> almalinux-release intact.
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            os_release = root / "usr/lib/os-release"
            os_release.parent.mkdir(parents=True)
            os_release.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
            etc = root / "etc"
            etc.mkdir()
            alma_rel = etc / "almalinux-release"
            alma_rel.write_text("AlmaLinux release 10.3 (Purple Lion)\n")
            redhat_rel = etc / "redhat-release"
            redhat_rel.symlink_to("almalinux-release")
            sys_rel = etc / "system-release"
            sys_rel.symlink_to("almalinux-release")

            res = subprocess.run(
                [
                    "bash", str(VARIANT_SCRIPT),
                    "--variant-id", "olivares-server",
                    "--os-release", str(os_release),
                    "--system-release", str(sys_rel),
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(sys_rel.is_symlink(), "/etc/system-release must become its own regular file")
            self.assertEqual(sys_rel.read_text(), "Olivares AI Server (based on AlmaLinux 10.3 (Purple Lion))\n")
            self.assertEqual(alma_rel.read_text(), "AlmaLinux release 10.3 (Purple Lion)\n")
            self.assertTrue(redhat_rel.is_symlink())
            self.assertEqual(redhat_rel.read_text(), "AlmaLinux release 10.3 (Purple Lion)\n")

            stamp = sys_rel.stat().st_mtime_ns
            res2 = subprocess.run(
                [
                    "bash", str(VARIANT_SCRIPT),
                    "--variant-id", "olivares-server",
                    "--os-release", str(os_release),
                    "--system-release", str(sys_rel),
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertEqual(sys_rel.stat().st_mtime_ns, stamp, "idempotent second run must not rewrite /etc/system-release")


class OsReleaseBranding(unittest.TestCase):
    """Row 3, Row 4 & Row 5: /etc/os-release keeps ID/ID_LIKE, sets VARIANT/VARIANT_ID, keeps AlmaLinux attribution."""

    def load_module(self, name, path):
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def assert_branded_os_release(self, os_release_path, eula_path, want_variant_id):
        self.assertTrue(os_release_path.exists(), f"{os_release_path} missing")
        parsed = parse_os_release(os_release_path.read_text())
        # Compatibility: ID and ID_LIKE stay AlmaLinux's own.
        self.assertEqual(parsed.get("ID"), "almalinux")
        self.assertEqual(parsed.get("ID_LIKE"), "rhel centos fedora")
        # Product variant fields.
        self.assertEqual(parsed.get("VARIANT"), "Olivares AI Server")
        self.assertEqual(parsed.get("VARIANT_ID"), want_variant_id)
        self.assertEqual(parsed.get("LOGO"), "olivares-logo-icon")
        # User-facing OS name shows Olivares AI Server with AlmaLinux attribution.
        pretty = parsed.get("PRETTY_NAME", "")
        self.assertIn("Olivares AI Server", pretty)
        self.assertIn("based on AlmaLinux", pretty)
        # Upstream EULA stays intact.
        self.assertTrue(eula_path.is_file(), "AlmaLinux EULA must remain intact")
        self.assertEqual(eula_path.read_text(), "AlmaLinux EULA\n")

    def test_kiwi_config_sh_sets_os_release_variant_and_preserves_id_and_almalinux_attribution(self):
        comp = self.load_module("recipe_comp_branding", HERE / "test/test_recipe_composition.py")
        for profile, want_variant_id in (
            ("almalinux10-server-amd64", "olivares-server"),
            ("almalinux10-desktop-amd64", "olivares-server-gnome"),
        ):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory(prefix="branding-kiwi-") as tmp:
                root = pathlib.Path(tmp)
                contexts = root / "etc/selinux/targeted/contexts/files/file_contexts"
                contexts.parent.mkdir(parents=True)
                contexts.write_text("/.* system_u:object_r:default_t:s0\n")
                usr_os = root / "usr/lib/os-release"
                usr_os.parent.mkdir(parents=True, exist_ok=True)
                usr_os.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
                (root / "etc/os-release").symlink_to("../usr/lib/os-release")
                alma_rel = root / "etc/almalinux-release"
                alma_rel.write_text("AlmaLinux release 10.3 (Purple Lion)\n")
                (root / "etc/system-release").symlink_to("almalinux-release")
                grub_default = root / "etc/default/grub"
                grub_default.parent.mkdir(parents=True, exist_ok=True)
                grub_default.write_text('GRUB_TIMEOUT=3\nGRUB_DISTRIBUTOR="AlmaLinux"\nGRUB_ENABLE_BLSCFG=true\n')
                bls_entry = root / "boot/loader/entries/0123456789abcdef-6.12.0-55.el10.x86_64.conf"
                bls_entry.parent.mkdir(parents=True, exist_ok=True)
                bls_entry.write_text("title      AlmaLinux 10.3 (Purple Lion)\nversion    6.12.0-55.el10.x86_64\nlinux      /vmlinuz-6.12.0-55.el10.x86_64\n")
                eula = root / "usr/share/almalinux-release/EULA"
                eula.parent.mkdir(parents=True, exist_ok=True)
                eula.write_text("AlmaLinux EULA\n")

                result = comp.run_config_sh(root, [profile], programs=["setfiles"], packages=("olivares", "olivares-logos"))
                self.assertEqual(result.returncode, 0, result.stderr[-2000:])
                self.assertTrue((root / "etc/os-release").is_symlink(), "/etc/os-release symlink should stay intact")
                self.assert_branded_os_release(usr_os, eula, want_variant_id)
                self.assertFalse((root / "etc/system-release").is_symlink())
                self.assertIn("Olivares AI Server", (root / "etc/system-release").read_text())
                self.assertEqual(alma_rel.read_text(), "AlmaLinux release 10.3 (Purple Lion)\n")
                self.assertIn('GRUB_DISTRIBUTOR="Olivares AI Server"', grub_default.read_text())
                self.assertIn("title      Olivares AI Server (based on AlmaLinux 10.3 (Purple Lion))\n", bls_entry.read_text())

    def test_kiwi_config_sh_refuses_missing_olivares_logos_or_installed_almalinux_logos(self):
        comp = self.load_module("recipe_comp_branding_refuse", HERE / "test/test_recipe_composition.py")
        for label, packages in (
            ("missing olivares-logos", ("olivares",)),
            ("almalinux-logos installed", ("olivares", "olivares-logos", "almalinux-logos")),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory(prefix="branding-refuse-") as tmp:
                root = pathlib.Path(tmp)
                contexts = root / "etc/selinux/targeted/contexts/files/file_contexts"
                contexts.parent.mkdir(parents=True)
                contexts.write_text("/.* system_u:object_r:default_t:s0\n")
                usr_os = root / "usr/lib/os-release"
                usr_os.parent.mkdir(parents=True, exist_ok=True)
                usr_os.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
                (root / "etc/os-release").symlink_to("../usr/lib/os-release")
                eula = root / "usr/share/almalinux-release/EULA"
                eula.parent.mkdir(parents=True, exist_ok=True)
                eula.write_text("AlmaLinux EULA\n")

                result = comp.run_config_sh(root, ["almalinux10-server-amd64"], programs=["setfiles"], packages=packages)
                self.assertNotEqual(result.returncode, 0, f"config.sh should refuse {label}")
                self.assertIn("logos", result.stderr.lower())

    def test_anaconda_post_sets_os_release_variant_and_preserves_id_and_almalinux_attribution(self):
        for edition, want_variant_id in (("server", "olivares-server"), ("desktop", "olivares-server-gnome")):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory(prefix="branding-ks-") as tmp:
                root = pathlib.Path(tmp)
                etc = root / "etc"
                etc.mkdir(parents=True)
                (etc / "hostname").write_text("olivares-server\n")
                (etc / "avahi/services").mkdir(parents=True)
                usr_os = root / "usr/lib/os-release"
                usr_os.parent.mkdir(parents=True, exist_ok=True)
                usr_os.write_text(SAMPLE_ALMALINUX_OS_RELEASE)
                (etc / "os-release").symlink_to("../usr/lib/os-release")
                alma_rel = etc / "almalinux-release"
                alma_rel.write_text("AlmaLinux release 10.3 (Purple Lion)\n")
                (etc / "system-release").symlink_to("almalinux-release")
                grub_default = etc / "default/grub"
                grub_default.parent.mkdir(parents=True, exist_ok=True)
                grub_default.write_text('GRUB_TIMEOUT=5\nGRUB_DISTRIBUTOR="$(sed \'s, release .*$,,g\' /etc/system-release)"\nGRUB_ENABLE_BLSCFG=true\n')
                bls_dir = root / "boot/loader/entries"
                bls_dir.mkdir(parents=True, exist_ok=True)
                bls_entry = bls_dir / "0123456789abcdef-6.12.0-55.el10.x86_64.conf"
                bls_entry.write_text("title      AlmaLinux 10.3 (Purple Lion)\nversion    6.12.0-55.el10.x86_64\nlinux      /vmlinuz-6.12.0-55.el10.x86_64\n")
                bls_rescue = bls_dir / "0123456789abcdef-0-rescue.conf"
                bls_rescue.write_text("title      AlmaLinux 10.3 (Purple Lion) (0-rescue)\nversion    0-rescue\nlinux      /vmlinuz-0-rescue\n")
                eula = root / "usr/share/almalinux-release/EULA"
                eula.parent.mkdir(parents=True, exist_ok=True)
                eula.write_text("AlmaLinux EULA\n")

                commands = root / "bin"
                commands.mkdir()
                calls = root / "calls"
                for name in ("systemctl", "firewall-offline-cmd", "dconf", "dracut", "rpmkeys"):
                    (commands / name).write_text(f'#!/bin/sh\nprintf "{name} %s\\n" "$*" >>"$CALLS"\n')
                    (commands / name).chmod(0o755)
                # The installer root's coreutils and python3 the %post and os-release-variant use.
                for name in ("cat", "chmod", "chown", "install", "ln", "mkdir", "mktemp", "mv", "python3", "readlink", "rm"):
                    (commands / name).symlink_to(shutil.which(name))

                kickstart = (ANACONDA / f"{edition}.ks").read_text()
                script = kickstart.split("%post --erroronfail", 1)[1].split("%end", 1)[0]
                script = script.replace(VARIANT_PROGRAM, "%s %s" % (shutil.which("bash"), VARIANT_SCRIPT))
                script = script.replace("/usr/lib/os-release", str(usr_os))
                script = script.replace("/boot/loader/entries", str(bls_dir))
                script = script.replace("/etc/", str(etc) + "/")
                result = subprocess.run(
                    [shutil.which("bash"), "-euc", script],
                    env=dict(os.environ, PATH=str(commands), CALLS=str(calls)),
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((etc / "os-release").is_symlink(), "/etc/os-release symlink should stay intact")
                self.assert_branded_os_release(usr_os, eula, want_variant_id)
                self.assertFalse((etc / "system-release").is_symlink())
                self.assertEqual((etc / "system-release").read_text(), "Olivares AI Server (based on AlmaLinux 10.3 (Purple Lion))\n")
                self.assertEqual(alma_rel.read_text(), "AlmaLinux release 10.3 (Purple Lion)\n")
                self.assertIn('GRUB_DISTRIBUTOR="Olivares AI Server"', grub_default.read_text())
                self.assertIn("title      Olivares AI Server (based on AlmaLinux 10.3 (Purple Lion))\n", bls_entry.read_text())
                self.assertIn("title      Olivares AI Server (based on AlmaLinux 10.3 (Purple Lion)) (0-rescue)\n", bls_rescue.read_text())
                recorded_calls = calls.read_text().splitlines()
                self.assertIn(
                    f"rpmkeys --import {etc}/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository",
                    recorded_calls,
                )
                self.assertIn("dracut -f --regenerate-all", recorded_calls)
                if edition == "desktop":
                    branding = etc / "dconf/db/gdm.d/00-olivares-branding"
                    self.assertTrue(branding.is_file(), "desktop %post must write gdm branding drop-in")
                    self.assertIn("logo='/usr/share/pixmaps/fedora-gdm-logo.png'", branding.read_text())
                else:
                    self.assertFalse((etc / "dconf/db/gdm.d/00-olivares-branding").exists())

    def test_ova_envelope_and_formats_declare_olivares_ai_server_based_on_almalinux(self):
        ova_sh = (HERE / "images/formats/ova.sh").read_text()
        self.assertIn("based on AlmaLinux 10", ova_sh)
        formats = json.loads(re.sub(r"(?m)^\s*//.*$", "", (HERE / "images/formats/formats.json").read_text()))
        self.assertEqual(formats["product"], "Olivares AI Server")
        self.assertEqual(sorted({a["edition"] for a in formats["artifacts"] if a["format"] == "ova"}), ["desktop", "server"])
        self.assertEqual(sorted({a["edition"] for a in formats["artifacts"] if a["format"] == "qcow2"}), ["desktop", "server"])


if __name__ == "__main__":
    unittest.main()
