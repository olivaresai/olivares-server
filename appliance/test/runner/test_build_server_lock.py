# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The Server build consumes its committed pins without regenerating them."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]


class CommittedLock(unittest.TestCase):
    def test_build_keeps_pins_and_runs_the_installer_after_the_battery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / 'bin'
            tools.mkdir()
            work = root / 'work'
            (work / 'evidence').mkdir(parents=True)
            pins = ['appliance/images/toolchain/almalinux10/input-lock.json',
                    'appliance/images/toolchain/almalinux10/bootstrap.sh',
                    'appliance/images/kiwi/almalinux-repositories.json']
            for name in pins:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('committed bytes\n')
            scripts = {
                'git': '#!/bin/sh\necho "unexpected git write" >&2; exit 42\n',
                'python3': '''#!/bin/sh
[ "$1" = -I ] && shift
case "$1" in
  *read_trees.py) echo "read $2" >> "$CALLS";;
  *relock*) echo "unexpected relock" >&2; exit 42;;
  *attempt.py) echo "battery $* metadata=$APPLIANCE_TREE_METADATA" >> "$CALLS"; exit 1;;
  *boot-check.py) echo "boot $*" >> "$CALLS";;
  *) exit 43;;
esac
''',
                'bash': '''#!/bin/sh
case "$1" in
  *qualification-delivery.sh)
    echo "delivery ${EVIDENCE_OVERLAY:-none} metadata=$APPLIANCE_TREE_METADATA" >> "$CALLS"
    mkdir -p "$2/packages"
    echo '{}' > "$2/packages/delivery.json"
    echo qualification > "$2/qualification-key.fingerprint";;
  *anaconda/build.sh) echo "installer $CHANNEL $CHANNEL_KEY metadata=$APPLIANCE_TREE_METADATA" >> "$CALLS"; echo iso > "$4";;
  *) exit 43;;
esac
'''}
            for name, body in scripts.items():
                (tools / name).write_text(body)
                (tools / name).chmod(0o755)
            calls = root / 'calls'
            result = subprocess.run(['/bin/bash', str(ROOT / 'appliance/images/ci/build-server.sh'),
                                     str(work), str(root / 'verified.rpm')], cwd=root,
                                    env={**os.environ, 'PATH': str(tools) + ':' + os.environ['PATH'],
                                         'CALLS': str(calls), 'EVIDENCE_OVERLAY': str(root / 'stray.tar.gz')}, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual([line.split()[0] for line in calls.read_text().splitlines()],
                             ['read', 'delivery', 'battery', 'installer', 'boot'])
            # The Community Server trusts the release channel's key in both images, and its boot proves it.
            key = 'appliance/images/kiwi/channel-keys/release.asc'
            read, delivery, battery, installer, boot = calls.read_text().splitlines()
            # One read of the AlmaLinux trees, and every step that takes their metadata takes that copy.
            metadata = ' metadata=%s/tree-metadata' % work
            self.assertEqual(read, 'read %s/tree-metadata' % work)
            self.assertTrue(battery.endswith(metadata), battery)
            # No overlay argument: an EVIDENCE_OVERLAY of the caller's environment never reaches the delivery.
            self.assertEqual(delivery, 'delivery none' + metadata)
            self.assertIn('--channel release --channel-key ' + key, battery)
            self.assertEqual(installer, 'installer release ' + key + metadata)
            self.assertIn('--channel-key ' + key, boot)
            self.assertEqual((work / 'evidence/kiwi-status.txt').read_text(), '1\n')
            for name in pins:
                self.assertEqual((root / name).read_text(), 'committed bytes\n')


class EvidenceOverlay(unittest.TestCase):
    def test_the_third_argument_is_the_delivery_s_evidence_and_its_digest_is_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools = root / 'bin'
            tools.mkdir()
            work = root / 'work'
            (work / 'evidence').mkdir(parents=True)
            overlay = root / 'olivares-evidence-1.0.0-rc.4-eeeeeeeeeeee-linux-amd64.tar.gz'
            overlay.write_bytes(b'sealed overlay\n')
            (tools / 'python3').write_text('#!/bin/sh\nexit 0\n')
            (tools / 'bash').write_text('''#!/bin/sh
case "$1" in
  *qualification-delivery.sh)
    echo "$EVIDENCE_OVERLAY" > "$CALLS"
    mkdir -p "$2/packages"; echo '{}' > "$2/packages/delivery.json"; echo q > "$2/qualification-key.fingerprint";;
  *anaconda/build.sh) echo iso > "$4";;
esac
''')
            for name in ('python3', 'bash'):
                (tools / name).chmod(0o755)
            calls = root / 'calls'
            script = str(ROOT / 'appliance/images/ci/build-server.sh')
            env = {**os.environ, 'PATH': str(tools) + ':' + os.environ['PATH'], 'CALLS': str(calls)}
            result = subprocess.run(['/bin/bash', script, str(work), str(root / 'verified.rpm'), str(overlay)], cwd=root,
                                    env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(calls.read_text(), f'{overlay}\n')
            self.assertEqual((work / 'evidence/installed-evidence.sha256').read_text().split()[0],
                             hashlib.sha256(b'sealed overlay\n').hexdigest())
            link = root / 'link.tar.gz'
            link.symlink_to(overlay)
            for args in ([str(link)], [str(root / 'absent.tar.gz')], [str(overlay), 'one-too-many']):
                with self.subTest(args=args):
                    result = subprocess.run(['/bin/bash', script, str(work), str(root / 'verified.rpm'), *args],
                                            cwd=root, env=env, capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
