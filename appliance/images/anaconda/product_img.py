#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
"""Build a deterministic Anaconda /images/product.img and rebrand installer ISO GRUB menus.

Anaconda's dracut module automatically unpacks /images/product.img from the installer medium
into the installer root, applying:
  * /.buildstamp: sets Product=Olivares AI Server and Variant=Server|GNOME so the TUI and GUI
    headers and completion messages name Olivares AI Server.
  * /etc/anaconda/profile.d/olivares-ai-server.conf: defines the Anaconda 40 profile on top of
    AlmaLinux (`base_profile = almalinux`, `os_id = almalinux`) and keeps AlmaLinux's EULA at
    /usr/share/almalinux-release/EULA as required by its trademark policy, while applying the
    Olivares AI Server GTK stylesheet.
  * /usr/share/anaconda/pixmaps/* and /usr/share/pixmaps/*: 4-row Ledger O branding assets.
  * /usr/share/anaconda/addons/org_olivares_erase/: the text installer's erase confirmation (addons/ beside this
    file), a mandatory spoke of the Installation Summary that names each disk the storage plan erases and completes
    only when the person types that disk's name.

Usage:
  python3 product_img.py OUTPUT.img server|desktop VERSION ASSETS_DIR
  python3 product_img.py --brand-grub server|desktop GRUB_CFG...
  python3 product_img.py --check-grub server|desktop GRUB_CFG...

VERSION is a product version in the image version record's form (1.0, 1.0-rc.3, 0.0.0-dev), or empty for 1.0; any other
text is refused with exit 2 and no image written.
"""
import gzip
import hashlib
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "kiwi"))
from image_version import convert_version  # noqa: E402

VARIANTS = {"server": "Server", "desktop": "GNOME"}
# Anaconda's add-ons: each directory below this one is copied to /usr/share/anaconda/addons, where Anaconda collects
# an add-on's spokes from <add-on>/tui/spokes.
ADDONS = Path(__file__).resolve().parent / "addons"
ADDONS_TARGET = "usr/share/anaconda/addons"
EDITION_TITLES = {"server": "Olivares AI Server", "desktop": "Olivares AI Server GNOME"}

PROFILE_CONF = """\
# Anaconda configuration file for Olivares AI Server (based on AlmaLinux).

[Profile]
profile_id = olivares-ai-server
base_profile = almalinux

[Profile Detection]
os_id = almalinux

[License]
eula = /usr/share/almalinux-release/EULA

[User Interface]
custom_stylesheet = /usr/share/anaconda/pixmaps/redhat.css
"""

ASSET_MAP = (
    ("usr/share/anaconda/pixmaps/sidebar-logo.png", "sidebar-logo.png"),
    ("usr/share/anaconda/pixmaps/sidebar-bg.png", "sidebar-bg.png"),
    ("usr/share/anaconda/pixmaps/topbar-bg.png", "topbar-bg.png"),
    ("usr/share/anaconda/pixmaps/redhat.css", "redhat.css"),
    ("usr/share/pixmaps/system-logo-white.png", "system-logo-white.png"),
    ("usr/share/pixmaps/fedora-gdm-logo.png", "fedora-gdm-logo.png"),
    ("usr/share/pixmaps/fedora-logo.png", "fedora-logo.png"),
    ("usr/share/pixmaps/fedora-logo-small.png", "fedora-logo-small.png"),
    ("usr/share/pixmaps/fedora-logo-sprite.png", "fedora-logo-sprite.png"),
    ("usr/share/pixmaps/fedora-logo-sprite.svg", "olivares-mark-light.svg"),
)


def cpio_record(ino, mode, nlink, name, payload):
    name_bytes = name.encode("utf-8") + b"\x00"
    header = (
        f"070701"
        f"{ino:08X}"
        f"{mode:08X}"
        f"{0:08X}"  # uid
        f"{0:08X}"  # gid
        f"{nlink:08X}"
        f"{0:08X}"  # mtime (deterministic)
        f"{len(payload):08X}"
        f"{0:08X}"  # devmajor
        f"{0:08X}"  # devminor
        f"{0:08X}"  # rdevmajor
        f"{0:08X}"  # rdevminor
        f"{len(name_bytes):08X}"
        f"{0:08X}"  # check
    ).encode("ascii")
    out = bytearray(header)
    out.extend(name_bytes)
    out.extend(b"\x00" * (-len(out) % 4))
    out.extend(payload)
    out.extend(b"\x00" * (-len(out) % 4))
    return bytes(out)


def buildstamp_version(version):
    """The Version= line of .buildstamp: a product version in the form the image's version record accepts (1.0, 1.0-rc.3,
    0.0.0-dev), or 1.0 when the build names none. Anything else (a space, a newline that would add a line to the stamp, any
    other text) is refused: ValueError."""
    if version == "":
        return "1.0.0"
    convert_version(version)
    return version


def build_product_img(output, edition, version, assets_dir):
    if edition not in VARIANTS:
        raise ValueError(f"unknown edition: {edition}")
    variant = VARIANTS[edition]
    display_version = buildstamp_version(version)
    uuid_hex = hashlib.sha256(f"olivares-ai-server:{edition}:{display_version}".encode("utf-8")).hexdigest()[:16]
    buildstamp = (
        "[Main]\n"
        "Product=Olivares AI Server\n"
        f"Version={display_version}\n"
        f"Variant={variant}\n"
        "BugURL=https://github.com/olivaresai/olivares/issues\n"
        "IsFinal=True\n"
        f"UUID={uuid_hex}.x86_64\n"
    ).encode("utf-8")

    assets = Path(assets_dir)
    files = {
        ".buildstamp": buildstamp,
        "etc/anaconda/profile.d/olivares-ai-server.conf": PROFILE_CONF.encode("utf-8"),
    }
    for dst, src_name in ASSET_MAP:
        src = assets / src_name
        if not src.is_file():
            raise FileNotFoundError(f"missing branding asset for product.img: {src}")
        files[dst] = src.read_bytes()
    for src in sorted(ADDONS.rglob("*.py")):
        if "__pycache__" not in src.parts:
            files[f"{ADDONS_TARGET}/{src.relative_to(ADDONS).as_posix()}"] = src.read_bytes()

    dirs = set()
    for rel in files:
        parts = rel.split("/")[:-1]
        for depth in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:depth]))

    archive = bytearray()
    ino = 1
    for directory in sorted(dirs):
        archive.extend(cpio_record(ino, 0o040755, 2, directory, b""))
        ino += 1
    for rel in sorted(files):
        archive.extend(cpio_record(ino, 0o100644, 1, rel, files[rel]))
        ino += 1
    archive.extend(cpio_record(0, 0, 1, "TRAILER!!!", b""))

    output_path = Path(output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(gzip.compress(bytes(archive), compresslevel=9, mtime=0))


def brand_grub_text(text, edition):
    if edition not in EDITION_TITLES:
        raise ValueError(f"unknown edition: {edition}")
    want_title = EDITION_TITLES[edition]
    updated = text.replace(
        "menuentry 'Rescue an AlmaLinux system'",
        "menuentry 'Rescue an Olivares AI Server system'",
    )
    return re.sub(
        r"(menuentry '[^']*?)AlmaLinux(?:\s+[0-9][0-9A-Za-z._-]*)?([^']*')",
        lambda match: f"{match.group(1)}{want_title}{match.group(2)}",
        updated,
    )


def verify_grub_text(text, edition, path):
    if edition not in EDITION_TITLES:
        raise ValueError(f"unknown edition: {edition}")
    want_title = EDITION_TITLES[edition]
    titles = re.findall(r"menuentry '([^']*)'", text)
    if not titles:
        raise RuntimeError(f"{path}: no GRUB menuentry titles found")
    leftover = [title for title in titles if "almalinux" in title.lower()]
    if leftover:
        raise RuntimeError(f"{path}: unbranded AlmaLinux menuentry title(s): {leftover!r}")
    if f"Install {want_title}" not in titles:
        raise RuntimeError(f"{path}: missing expected 'Install {want_title}' menuentry (got {titles!r})")


def main(argv):
    if len(argv) >= 2 and argv[1] in ("--brand-grub", "--check-grub"):
        if len(argv) < 4:
            print(f"usage: {argv[0]} {argv[1]} server|desktop GRUB_CFG...", file=sys.stderr)
            return 2
        mode, edition, paths = argv[1], argv[2], argv[3:]
        try:
            for raw_path in paths:
                cfg_path = Path(raw_path)
                text = cfg_path.read_text(encoding="utf-8")
                if mode == "--brand-grub":
                    branded = brand_grub_text(text, edition)
                    verify_grub_text(branded, edition, cfg_path)
                    cfg_path.write_text(branded, encoding="utf-8")
                else:
                    verify_grub_text(text, edition, cfg_path)
        except ValueError as error:
            print(f"{argv[0]}: {error}", file=sys.stderr)
            return 2
        except (OSError, RuntimeError) as error:
            print(f"{argv[0]}: {error}", file=sys.stderr)
            return 1
        return 0

    if len(argv) != 5:
        print(f"usage: {argv[0]} OUTPUT.img server|desktop VERSION ASSETS_DIR", file=sys.stderr)
        return 2
    try:
        build_product_img(argv[1], argv[2], argv[3], argv[4])
    except ValueError as error:
        print(f"{argv[0]}: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
