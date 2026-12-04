#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Install the committed installer tool NEVRAs from retained snapshot metadata.

--record-lock only resolves and writes a candidate builder-lock.json for review.
Normal builds never update that lock, and refuse a different set of tools: other roots or another transaction.
Record the repository file's hash for provenance. The image build relocks the AlmaLinux pins when repository
metadata changes; that relock (relock-almalinux.py) moves this lock's NEVRAs forward with the trees, so the same
roots resolve to the same transaction. A refusal names the NEVRAs that differ.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOTS = ('lorax', 'lorax-lmc-novirt', 'xorriso', 'isomd5sum', 'createrepo_c', 'dnf-plugins-core')


def validate_lock(locked, resolved):
    if (locked['roots'], locked['transaction']) != (resolved['roots'], resolved['transaction']):
        differs = []
        for key in ('roots', 'transaction'):
            lacks = sorted(set(locked[key]) - set(resolved[key]))
            adds = sorted(set(resolved[key]) - set(locked[key]))
            if lacks or adds:
                differs.append(f"{key}: the lock's {', '.join(lacks) or 'nothing more'}; resolved {', '.join(adds) or 'nothing more'}")
            elif locked[key] != resolved[key]:
                differs.append(f'{key}: the same NEVRAs in another order')
        raise ValueError('installer tool resolution differs from builder-lock.json (' + '; '.join(differs) + '); a relock moves '
                         'its NEVRAs with the trees, and a dependency that appeared or went is recorded again with '
                         '--record-lock in a reviewed change')
    if not locked['transaction']:
        raise ValueError('installer tool transaction is empty')


def main():
    import dnf
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record-lock', action='store_true')
    options = parser.parse_args()
    with dnf.Base() as base:
        base.conf.reposdir = ['/work/pinned']
        base.conf.install_weak_deps = False
        base.read_all_repos()
        base.fill_sack()
        roots = []
        for name in ROOTS:
            candidates = list(base.sack.query().available().filter(name=name, arch=['x86_64', 'noarch']).latest())
            if len(candidates) != 1:
                raise SystemExit(f'{name}: expected one tool in the committed repository snapshot')
            roots.append(str(candidates[0]))
        for nevra in roots:
            base.install(nevra, strict=True)
        base.resolve()
        transaction = sorted(str(package) for package in base.transaction.install_set)
    resolved = {'repositories_sha256': hashlib.sha256(Path('/work/kiwi/almalinux-repositories.json').read_bytes()).hexdigest(),
                'roots': roots, 'transaction': transaction}
    if options.record_lock:
        Path('/work/out/builder-lock.json').write_text(json.dumps(resolved, indent=2) + '\n')
        return
    locked = json.loads(Path(__file__).with_name('builder-lock.json').read_text())
    validate_lock(locked, resolved)
    subprocess.run(['dnf', '-y', '--setopt=reposdir=/work/pinned', '--setopt=install_weak_deps=False',
                    'install', *locked['transaction']], check=True)
    Path('/work/out/builder-nevras.json').write_text(json.dumps(locked, indent=2) + '\n')


if __name__ == '__main__':
    main()
