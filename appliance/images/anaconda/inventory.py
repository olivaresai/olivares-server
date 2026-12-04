#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Record installer RPMs and refuse a base package that differs from the KIWI input lock."""
import argparse
import json
import re
from pathlib import Path
import subprocess
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "kiwi"))
from image_version import convert_version, native_build_version  # noqa: E402
from rpm_identity import file_digest  # noqa: E402


def inventory(media, lock):
    packages = []
    for rpm in sorted(media.rglob('*.rpm')):
        fields = subprocess.check_output([
            'rpm', '-qp', '--qf', '%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}|%{SOURCERPM}|%{LICENSE}',
            str(rpm)], text=True).split('|', 6)
        name, epoch, version, release, arch, source, license = fields
        nevra = f'{name}-' + (epoch + ':' if epoch != '0' else '') + f'{version}-{release}.{arch}'
        digest = file_digest(rpm)
        locked = lock['image_packages'].get(name)
        if locked and (locked['nevra'], locked['sha256']) != (nevra, digest):
            raise ValueError(f'{nevra}: differs from the committed image package lock')
        packages.append(dict(name=name, epoch=epoch, version=version, release=release, arch=arch,
                             nevra=nevra, sha256=digest, sourcerpm=source, license=license,
                             path=str(rpm.relative_to(media))))
    if not packages:
        raise ValueError('installer media contains no RPMs')
    return packages


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('media', type=Path)
    parser.add_argument('lock', type=Path)
    parser.add_argument('expected', nargs='?', default='')
    parser.add_argument('product_commit', nargs='?', default='')
    parser.add_argument('--recipe-commit', default='')
    parser.add_argument('--release-file', type=Path)
    parser.add_argument('--rpm-readback', type=Path)
    args = parser.parse_args()
    media, lock_path, expected, commit = args.media, args.lock, args.expected, args.product_commit
    if any(sha and not re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (commit, args.recipe_commit)):
        sys.exit("expected full product and recipe commits")
    packages = inventory(media, json.loads(lock_path.read_text()))
    versions = {}
    for name in ("olivares", "olivares-appliance-base", "olivares-logos"):
        headers = [row["version"] for row in packages if row["name"] == name]
        if len(headers) != 1:
            sys.exit(f"expected one {name} RPM, found {len(headers)}")
        versions[name] = convert_version(headers[0], from_rpm=True)
    product = versions["olivares"]
    if versions["olivares-appliance-base"] != product or versions["olivares-logos"] != product or (expected and product != expected):
        sys.exit(f"expected {expected!r}, built {versions!r}")
    native_build_version(product, release_file=args.release_file)
    record = {"version": product, "input_lock_sha256": file_digest(lock_path), "packages": packages}
    if "-rc." in product:
        if not commit or not args.recipe_commit or not args.rpm_readback:
            sys.exit("a candidate requires the product and recipe commits and a readback of the packaged executable")
        readback = json.loads(args.rpm_readback.read_text())
        rpm_hash = next(row['sha256'] for row in packages if row['name'] == 'olivares')
        if readback != dict(version=product, source_commit=commit, rpm_sha256=rpm_hash):
            sys.exit("the RPM on the installer differs from the product executable that was verified")
    if commit:
        record["source_commit"] = commit
    if args.recipe_commit:
        record["recipe_commit"] = args.recipe_commit
    (media / "package-lock.json").write_text(json.dumps(record, indent=2) + "\n")
