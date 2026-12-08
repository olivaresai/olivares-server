# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Read the candidate CLI from the product RPM that will be installed."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from image_version import convert_version, native_build_version  # noqa: E402

# The same pinned root used by the installer builder. The CLI only receives its own read-only binary.
# The payload names the executable as ./usr/bin/olivares (rpmbuild) or /usr/bin/olivares (nfpm, the product-dev package
# qualification-delivery.sh builds, which a Server candidate's delivery takes as PRODUCT_RPM).
ENGINE_MEMBERS = ('./usr/bin/olivares', 'usr/bin/olivares', '/usr/bin/olivares')
IMAGE = 'almalinux:10@sha256:ba31c3299856068f77bc10574cad51b0a4f6a3dafb882668656e1639bee63db6'


def file_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def executable_identity(package):
    with tempfile.TemporaryDirectory() as tmp:
        executable = Path(tmp) / 'olivares'
        with executable.open('wb') as output, subprocess.Popen(['rpm2cpio', str(package)], stdout=subprocess.PIPE) as rpm:
            try:
                subprocess.run(['cpio', '--quiet', '-i', '--to-stdout', *ENGINE_MEMBERS],
                               stdin=rpm.stdout, stdout=output, check=True)
            finally:
                rpm.stdout.close()
            # rpm2cpio exits 1 on an nfpm-built package whose payload it writes in full (rpm2cpio of rpm 4, measured on the build host): cpio's own status says whether the archive it read was complete.
            rpm.wait()
            if not output.tell():
                raise ValueError('the product RPM does not contain a readable /usr/bin/olivares')
        executable.chmod(0o555)
        raw = subprocess.check_output(['docker', 'run', '--rm', '--network=none', '--read-only', '--cap-drop=ALL',
                '--security-opt=no-new-privileges', '--user=65534:65534', '--pids-limit=32', '--memory=384m',
                '-v', f'{executable}:/olivares:ro', '--entrypoint', '/usr/bin/timeout', IMAGE,
                '20', '/olivares', 'version', '-o', 'json'], text=True)
        return json.loads(raw)


def read_product(directory, expected, commit):
    products = []
    for package in sorted(directory.glob('*.rpm')):
        fields = subprocess.check_output(['rpm', '-qp', '--qf', '%{NAME}|%{VERSION}', str(package)], text=True)
        name, version = fields.split('|')
        if name == 'olivares':
            products.append((package, convert_version(version, from_rpm=True)))
    if len(products) != 1:
        raise ValueError(f'expected one product RPM, found {len(products)}')
    package, product = products[0]
    if expected and product != expected:
        raise ValueError(f'product RPM identifies {product!r}, expected {expected!r}')
    native_build_version(product)
    record = {'version': product, 'rpm_sha256': file_digest(package)}
    if '-rc.' in product:
        if not re.fullmatch(r'[0-9a-f]{40}', commit):
            raise ValueError('a candidate requires the full reviewed product commit')
        answer = executable_identity(package)
        if (answer.get('version'), answer.get('commit')) != (product, commit):
            raise ValueError('the packaged executable differs from the requested candidate or product commit')
        record.update(version=answer['version'], source_commit=answer['commit'])
    return record


if __name__ == '__main__':
    try:
        print(json.dumps(read_product(Path(sys.argv[1]), *sys.argv[2:])))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
