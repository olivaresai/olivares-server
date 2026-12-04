#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Describe the installer payload and its opaque, checksum-pinned upstream boot image."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path

BOOT_NAME = 'AlmaLinux-10.3-x86_64-boot.iso'
BOOT_URL = 'https://repo.almalinux.org/almalinux/10.3/isos/x86_64/' + BOOT_NAME
# The clearsigned CHECKSUM of the 10.3 isos/x86_64 directory, its signature good by the AlmaLinux 10 key
# EE6DB7B98F5BF5EDD9DA0DE5DEE5C11CC2A1E572 (gpgv, 2026-11-16): 953014272 bytes.
BOOT_SHA256 = 'd842df0dca98a3bf79c84cfcce49505ba7a7f56f03dcb02639b8377410154f4d'


def documents(name, digest, lock, edition, epoch):
    created = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    def package(identifier, name, sha256, source, download='NOASSERTION'):
        return {'SPDXID': identifier, 'name': name, 'downloadLocation': download,
                'filesAnalyzed': False, 'checksums': [{'algorithm': 'SHA256', 'checksumValue': sha256}],
                'licenseConcluded': 'NOASSERTION', 'licenseDeclared': 'NOASSERTION',
                'copyrightText': 'NOASSERTION', 'sourceInfo': source}
    image = package('SPDXRef-Installer', name, digest,
                    'Anaconda ' + edition + ' installer; input lock SHA256 ' + lock['input_lock_sha256'])
    boot = package('SPDXRef-BootImage', BOOT_NAME, BOOT_SHA256,
                   'Upstream boot image. Its component NEVRAs and source RPM inventory are not available in this document.',
                   BOOT_URL)
    packages, sources = [image, boot], set()
    for row in sorted(lock['packages'], key=lambda p: (p['nevra'], p['sha256'])):
        source = row['sourcerpm']
        if source and source != '(none)':
            sources.add(source)
            description = 'Built from source RPM ' + source
        else:
            description = 'The RPM header does not declare a source RPM.'
        entry = package('SPDXRef-RPM-' + row['sha256'], row['name'], row['sha256'], description)
        entry['versionInfo'] = row['epoch'] + ':' + row['version'] + '-' + row['release']
        entry['comment'] = 'RPM architecture: ' + row['arch'] + '; RPM license: ' + row['license']
        packages.append(entry)
    sbom = {'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0', 'SPDXID': 'SPDXRef-DOCUMENT',
            'name': name, 'documentNamespace': 'https://images.olivares.ai/spdx/installer/' + digest,
            'creationInfo': {'creators': ['Tool: olivares-anaconda-artifacts'], 'created': created},
            'documentComment': 'RPM inventory covers the on-media repositories. The upstream boot image is represented as one component; its internal package inventory is not asserted.',
            'packages': packages,
            'relationships': [{'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES',
                               'relatedSpdxElement': 'SPDXRef-Installer'},
                              {'spdxElementId': 'SPDXRef-Installer', 'relationshipType': 'GENERATED_FROM',
                               'relatedSpdxElement': 'SPDXRef-BootImage'}] +
                             [{'spdxElementId': 'SPDXRef-Installer', 'relationshipType': 'CONTAINS',
                               'relatedSpdxElement': row['SPDXID']} for row in packages[2:]]}
    return sbom, sorted(sources)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('iso', type=Path)
    parser.add_argument('edition', choices=('server', 'desktop'))
    parser.add_argument('--epoch', type=int, required=True)
    options = parser.parse_args()
    lock = json.loads(Path(str(options.iso) + '.package-lock.json').read_text())
    digest = hashlib.sha256()
    with options.iso.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    sbom, sources = documents(options.iso.name, digest.hexdigest(), lock, options.edition, options.epoch)
    Path(str(options.iso) + '.spdx.json').write_text(json.dumps(sbom, indent=2) + '\n')
    Path(str(options.iso) + '.source-nevras.txt').write_text(
        '# On-media RPM sources only; upstream boot image source NEVRAs are not inventoried.\n' +
        '\n'.join(sources) + '\n')


if __name__ == '__main__':
    main()
