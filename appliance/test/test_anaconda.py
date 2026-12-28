# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The native Anaconda recipe keeps destructive and identity choices with the operator."""
import json
import gzip
import hashlib
import importlib.util
import xml.etree.ElementTree as ET
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parents[1]
# NetworkManager keyfiles as Anaconda writes them for Network & Host Name: an interface left on DHCP, one given a static
# IPv4 address (gateway and DNS in their own keys), and one with two IPv4 addresses and an IPv6 one (the gateways in the
# older address1=ADDRESS,GATEWAY form NetworkManager also reads).
DHCP_KEYFILE = """[connection]
id=enp1s0
uuid=3c1f2a52-0d6e-4b79-9f0a-6a5b1c2d3e4f
type=ethernet
interface-name=enp1s0

[ethernet]

[ipv4]
method=auto

[ipv6]
addr-gen-mode=eui64
method=auto
"""
STATIC_KEYFILE = """[connection]
id=enp1s0
uuid=3c1f2a52-0d6e-4b79-9f0a-6a5b1c2d3e4f
type=ethernet
interface-name=enp1s0

[ethernet]

[ipv4]
address1=192.0.2.10/24
dns=192.0.2.53;192.0.2.54;
dns-search=example.test;
gateway=192.0.2.1
method=manual

[ipv6]
addr-gen-mode=eui64
method=auto
"""
DUAL_KEYFILE = """[connection]
id=enp1s0
type=ethernet
interface-name=enp1s0

[ipv4]
address2=192.0.2.11/24
address1=192.0.2.10/24,192.0.2.1
method=manual

[ipv6]
address1=2001:db8::10/64,2001:db8::1
method=manual
"""


def builder_script():
    """The script build.sh runs in the installer builder container: the single-quoted argument of its `bash -c`."""
    build = (HERE / "images/anaconda/build.sh").read_text()
    return re.search(r"bash -c 'set -euo pipefail\n(.*?)'\n", build, re.S).group(1)


class ShellScriptsParse(unittest.TestCase):
    """An installer build once stopped at «build.sh: line 111: unexpected EOF while looking for matching
    `"'»: an apostrophe in a message closed the single-quoted script build.sh hands the builder container. The tests read
    the file as text and never parsed it. Every shell script of the image recipes parses, and so does the container script
    inside build.sh, which the outer parse sees only as one quoted word."""

    def parses(self, text, name):
        result = subprocess.run(["bash", "-n"], input=text, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, "%s does not parse: %s" % (name, result.stderr.strip()))

    def test_every_image_shell_script_parses(self):
        scripts = sorted((HERE / "images").rglob("*.sh"))
        self.assertTrue(scripts)
        for script in scripts:
            with self.subTest(script=str(script.relative_to(HERE))):
                self.parses(script.read_text(), script.relative_to(HERE))

    def test_the_container_script_of_the_installer_build_parses(self):
        self.parses(builder_script(), "the container script of images/anaconda/build.sh")


class InstallerBuilderCommands(unittest.TestCase):
    """An installer build once stopped at `cmp: command not found` (exit 127). The builder is
    the pinned almalinux:10 image plus builder.py's locked tool transaction; a command outside them fails only at the
    very end of the build. Each command the container script starts is one of those."""

    # The pinned image's base (bash, coreutils, curl, python3) and what builder.py's roots install (lorax's mkksiso, xorriso).
    BUILDER = {"python3", "bash", "curl", "printf", "sha256sum", "mkksiso", "xorriso", "rm", "cp", "chown", "stat", "echo", "exit"}

    def test_every_command_of_the_container_script_is_in_the_builder(self):
        script = builder_script()
        lines = [line.strip() for line in script.splitlines() if line.strip() and not line.strip().startswith("#")]
        started = set()
        for line in lines:
            if line.startswith("--"):
                continue  # a continued argument list
            for part in re.split(r"\|\||&&|\||\{|;", line):
                words = part.strip().lstrip("[").split()
                if words and words[0] in ("for", "do", "done"):
                    words = words[1:] if words[0] == "do" else []  # a shell keyword starts no program; `do` runs the next word
                if words and re.fullmatch(r"[a-z][a-z0-9_-]*", words[0]):
                    started.add(words[0])
        self.assertEqual(sorted(started - self.BUILDER), [], "commands the installer builder does not carry")

    def test_the_embedded_lock_check_refuses_another_lock_and_passes_the_same(self):
        check = next(line.strip() for line in builder_script().splitlines() if "/work/embedded-lock.json" in line and "sha256sum" in line)
        with tempfile.TemporaryDirectory() as temp:
            media, embedded = pathlib.Path(temp, "media.json"), pathlib.Path(temp, "embedded.json")
            line = check.replace("/work/media/package-lock.json", str(media)).replace("/work/embedded-lock.json", str(embedded))
            for same, data in ((True, b'{"a": 1}\n'), (False, b'{"a": 2}\n')):
                media.write_bytes(b'{"a": 1}\n')
                embedded.write_bytes(data)
                done = subprocess.run(["bash", "-c", "set -euo pipefail\n" + line], capture_output=True, text=True)
                self.assertEqual(done.returncode == 0, same, done.stderr)
                if not same:
                    self.assertIn("another package lock", done.stderr)


class MediaRepository(unittest.TestCase):
    """media.sh copies the signed delivery into the installer's olivares repository and re-indexes it with createrepo_c
    (Docker's RPMs join it). The delivery's repomd.xml.asc signs the delivery's repomd.xml, not the re-indexed one: an
    administrator with no network who uses /olivares as a local repository with repo_gpgcheck met «Bad PGP signature»."""

    STUBS = {
        # createrepo_c rewrites repodata/repomd.xml and, like the real tool, leaves other files of repodata/ in place.
        "createrepo_c": 'for a; do d=$a; done; mkdir -p "$d/repodata"; echo "<repomd>reindexed $d</repomd>" > "$d/repodata/repomd.xml"\n',
        # dnf downloads one package, which repoquery finds in the olivares repository (media.sh then drops the copy)
        "dnf": 'for a; do case $a in --downloaddir=*) d=${a#*=}; mkdir -p "$d"; touch "$d/olivares-1.0-1.x86_64.rpm";; esac; done\n'
               'case " $* " in *" --repo olivares "*) echo olivares-1.0-1.x86_64.rpm;; esac\n',
        "unshare": 'shift; exec "$@"\n',
        "rpm": 'exit 0\n',
    }

    def test_the_media_repository_carries_no_signature_of_other_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            bin_ = tmp / "bin"
            bin_.mkdir()
            for name, body in self.STUBS.items():
                (bin_ / name).write_text("#!/bin/bash\n" + body)
                (bin_ / name).chmod(0o755)
            delivery = tmp / "delivery"
            (delivery / "repodata").mkdir(parents=True)
            (delivery / "olivares-1.0-1.x86_64.rpm").write_bytes(b"rpm")
            (delivery / "repodata/repomd.xml").write_text("<repomd>signed delivery</repomd>\n")
            (delivery / "repodata/repomd.xml.asc").write_text("-----BEGIN PGP SIGNATURE-----\nsigned delivery\n")
            pinned = tmp / "pinned"
            for tree in ("almalinux-baseos", "almalinux-appstream"):
                (pinned / tree / "repodata").mkdir(parents=True)
                (pinned / tree / "repodata/comps.xml").write_text("<comps/>")
                (pinned / tree / "repodata/repomd.xml").write_text(
                    '<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="group">'
                    '<location href="repodata/comps.xml"/></data></repomd>')
            ks = tmp / "server.ks"
            ks.write_text("%packages\n@core\n%end\n")
            script = tmp / "media.sh"
            script.write_text((HERE / "images/anaconda/media.sh").read_text().replace("pinned=/work/pinned", "pinned=%s" % pinned))
            media = tmp / "media"
            result = subprocess.run(["bash", str(script), str(ks), str(delivery), str(media)], capture_output=True, text=True,
                                    env=dict(os.environ, PATH="%s:%s" % (bin_, os.environ["PATH"])))
            self.assertEqual(result.returncode, 0, result.stderr)
            repodata = media / "olivares/repodata"
            self.assertEqual((repodata / "repomd.xml").read_text().split(">")[1].split("<")[0], "reindexed %s" % (media / "olivares"))
            self.assertFalse((repodata / "repomd.xml.asc").exists(),
                             "the media keeps the delivery's signature of other metadata")
            # the delivery itself stays as delivered
            self.assertTrue((delivery / "repodata/repomd.xml.asc").exists())


# A channel is one thing: its key, its repository and its licensing endpoint (appliance/images/kiwi/package-repository-key.json).
CHANNEL_FINGERPRINTS = {"release": "AE27B5B818C9BCFE485B4D8B155E5EC6550A6EF8", "rc-test": "26CC3DEBB937AA6C3576087E99FB18A1B60F80BC"}
CHANNEL_ROUTES = {"release": ("https://packages.olivares.ai/stable/rpm/x86_64", "-"),
                  "rc-test": ("https://licenses-sandbox.olivares.ai/dnf/v1/", "https://licenses-sandbox.olivares.ai")}
# appliance/layer/base/almalinux/olivares.repo as this tree ships it: a release install keeps it byte for byte.
MAIN_PUBLIC_REPO_SHA256 = "01612732e113843b07082dfd591296760523f2e434df928749fc23bcb8314eaf"


class AnacondaRecipe(unittest.TestCase):
    PACKAGES = ("firewalld", "cockpit-ws", "cockpit-system", "cockpit-storaged", "cockpit-packagekit")

    def test_install_source_is_on_media(self):
        for edition in ("server", "desktop"):
            text = (HERE / f"images/anaconda/{edition}.ks").read_text()
            commands = [line for line in text.split("%packages", 1)[0].splitlines()
                        if line and not line.startswith("#")]
            self.assertIn("url --url=file:///run/install/repo/BaseOS", commands)
            self.assertIn("repo --name=AppStream --baseurl=file:///run/install/repo/AppStream", commands)
            self.assertFalse(any("http://" in line or "https://" in line or "mirrorlist" in line
                                 for line in commands))

    def test_snapshot_retains_verified_primary_and_comps_without_rereading(self):
        spec = importlib.util.spec_from_file_location("snapshot", HERE / "images/anaconda/snapshot.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        primary = b'<metadata xmlns="http://linux.duke.edu/metadata/common"><package><location href="Packages/a.rpm"/></package></metadata>'
        packed = gzip.compress(primary, mtime=0)
        comps = b'<comps><group><id>core</id></group></comps>'
        def record(kind, href, data, opened=None):
            value = f'<data type="{kind}"><location href="{href}"/><checksum type="sha256">{hashlib.sha256(data).hexdigest()}</checksum><size>{len(data)}</size>'
            if opened is not None:
                value += f'<open-checksum type="sha256">{hashlib.sha256(opened).hexdigest()}</open-checksum><open-size>{len(opened)}</open-size>'
            return value + '</data>'
        repomd = ('<repomd xmlns="http://linux.duke.edu/metadata/repo">' +
                  record('primary', 'repodata/primary.xml.gz', packed, primary) +
                  record('group', 'repodata/comps.xml', comps) + '</repomd>').encode()
        pin = {"baseurl": "https://example.test/", "repomd_sha256": hashlib.sha256(repomd).hexdigest(),
               "primary_sha256": hashlib.sha256(packed).hexdigest()}
        files = {"repodata/repomd.xml": repomd, "repodata/primary.xml.gz": packed, "repodata/comps.xml": comps}
        reads = []
        def fetch(url):
            self.assertNotIn(url, reads)
            reads.append(url)
            return files[url.removeprefix(pin["baseurl"])]
        with tempfile.TemporaryDirectory() as tmp:
            target = pathlib.Path(tmp)
            module.retain(pin, target, fetch)
            self.assertEqual((target / 'repodata/comps.xml').read_bytes(), comps)
            root = ET.fromstring(gzip.decompress((target / 'repodata/primary.xml.gz').read_bytes()))
            location = root.find(module.COMMON + 'package').find(module.COMMON + 'location')
            self.assertEqual(location.get('{http://www.w3.org/XML/1998/namespace}base'), pin['baseurl'])
            # libdnf reads only unprefixed default-namespace roots: an ns0: prefix is "Bad repomd file".
            self.assertTrue((target / 'repodata/repomd.xml').read_bytes().split(b'?>', 1)[1].lstrip().startswith(b'<repomd xmlns="http://linux.duke.edu/metadata/repo"'))
            self.assertIn(b'<metadata xmlns="http://linux.duke.edu/metadata/common"', gzip.decompress((target / 'repodata/primary.xml.gz').read_bytes()))
            reads.clear()
            wrong = dict(pin, primary_sha256="0" * 64)
            with self.assertRaisesRegex(ValueError, 'SHA256 differs'):
                module.retain(wrong, target, fetch)
            reads.clear()
            files['repodata/primary.xml.gz'] = b'changed'
            with self.assertRaisesRegex(ValueError, 'SHA256 differs'):
                module.retain(pin, target, fetch)
            reads.clear()
            files['repodata/repomd.xml'] = b'changed'
            with self.assertRaisesRegex(ValueError, 'SHA256 differs'):
                module.retain(pin, target, fetch)
            self.assertEqual(reads, [pin['baseurl'] + 'repodata/repomd.xml'])

    def test_snapshot_takes_the_metadata_the_job_kept_and_asks_no_network(self):
        spec = importlib.util.spec_from_file_location("snapshot", HERE / "images/anaconda/snapshot.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            key = tmp / "key"
            key.write_bytes(b"key")
            pins = {"key": {"path": str(key), "sha256": hashlib.sha256(b"key").hexdigest()}, "repositories": {}}
            for alias, short in (("almalinux-baseos", "baseos"), ("almalinux-appstream", "appstream")):
                primary = gzip.compress(b'<metadata xmlns="http://linux.duke.edu/metadata/common"/>', mtime=0)
                opened = hashlib.sha256(gzip.decompress(primary)).hexdigest()
                comps = b"<comps>%s</comps>" % short.encode()
                repomd = ('<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><location '
                          'href="repodata/primary.xml.gz"/><checksum type="sha256">%s</checksum><size>1</size><open-checksum '
                          'type="sha256">%s</open-checksum><open-size>1</open-size></data><data type="group"><location '
                          'href="repodata/comps.xml"/><checksum type="sha256">%s</checksum></data></repomd>'
                          % (hashlib.sha256(primary).hexdigest(), opened, hashlib.sha256(comps).hexdigest())).encode()
                for path, data in ((short + "/repomd.xml", repomd), (short + "/primary.xml.gz", primary),
                                   ("complete/" + short + "/comps.xml", comps)):
                    (tmp / "kept" / path).parent.mkdir(parents=True, exist_ok=True)
                    (tmp / "kept" / path).write_bytes(data)
                pins["repositories"][alias] = {"baseurl": "https://example.test/" + short,
                                               "repomd_sha256": hashlib.sha256(repomd).hexdigest(),
                                               "primary_sha256": hashlib.sha256(primary).hexdigest()}
            (tmp / "pins.json").write_text(json.dumps(pins))

            def snapshot(out):
                with mock.patch.object(module.sys, "argv", ["snapshot.py", str(tmp / "pins.json"), str(out), str(tmp / "kept")]), \
                     mock.patch.object(module.urllib.request, "urlopen", side_effect=AssertionError("a second read of a tree")):
                    module.main()
            snapshot(tmp / "pinned")
            for alias, short in (("almalinux-baseos", "baseos"), ("almalinux-appstream", "appstream")):
                self.assertEqual((tmp / "pinned" / alias / "repodata/comps.xml").read_text(), "<comps>%s</comps>" % short)
                self.assertIn((tmp / "pinned" / alias).as_uri(), (tmp / "pinned" / (alias + ".repo")).read_text())
            (tmp / "kept/complete/appstream/comps.xml").unlink()
            with self.assertRaisesRegex(FileNotFoundError, "almalinux-appstream: comps.xml is not in the metadata the job kept"):
                snapshot(tmp / "lost")
            (tmp / "kept/baseos/repomd.xml").write_bytes(b"another read")
            with self.assertRaisesRegex(ValueError, "SHA256 differs"):
                snapshot(tmp / "moved")

    def test_the_installer_build_hands_the_kept_metadata_to_its_snapshot_and_refuses_a_missing_one(self):
        build = (HERE / "images/anaconda/build.sh").read_text()
        block = re.search(r"(?ms)^tree_metadata=\(\)\n.*?^fi\n", build).group(0)
        call = next(line.strip() for line in builder_script().splitlines() if "snapshot.py" in line)
        self.assertIn('"${tree_metadata[@]}" "$image"', build)
        with tempfile.TemporaryDirectory() as tmp:
            def ask(script, **env):
                base = {k: v for k, v in os.environ.items() if k not in ("APPLIANCE_TREE_METADATA", "TREE_METADATA")}
                return subprocess.run(["bash", "-c", "set -euo pipefail\n" + script], capture_output=True, text=True, env=dict(base, **env))
            shown = block + 'printf "%s\\n" "${tree_metadata[@]}"\n'
            self.assertEqual(ask(shown).stdout.strip(), "")
            self.assertEqual(ask(shown, APPLIANCE_TREE_METADATA=tmp).stdout.splitlines(),
                             ["-v", os.path.realpath(tmp) + ":/work/tree-metadata:ro", "-e", "TREE_METADATA=/work/tree-metadata"])
            missing = ask(shown, APPLIANCE_TREE_METADATA=tmp + "/absent")
            self.assertEqual((missing.returncode, missing.stdout), (2, ""))
            self.assertIn("names no directory", missing.stderr)
            words = call.replace("python3 ", 'printf "%s\\n" ', 1)
            pinned = ["/work/anaconda/snapshot.py", "/work/kiwi/almalinux-repositories.json", "/work/pinned"]
            self.assertEqual(ask(words).stdout.splitlines(), pinned)
            self.assertEqual(ask(words, TREE_METADATA="/work/tree-metadata").stdout.splitlines(), pinned + ["/work/tree-metadata"])

    def test_offline_vm_blocks_outbound_but_keeps_local_portal_probe(self):
        spec = importlib.util.spec_from_file_location("boot_check", HERE / "images/anaconda/boot-check.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for offline in (False, True):
            with self.subTest(offline=offline), tempfile.TemporaryDirectory() as tmp:
                with mock.patch.object(module.subprocess, "run") as run, mock.patch.object(module.shutil, "copy"), \
                     mock.patch.object(module.socket, "socket", side_effect=RuntimeError("stop after qemu")):
                    with self.assertRaisesRegex(RuntimeError, "stop after qemu"):
                        module.VM(pathlib.Path(tmp), pathlib.Path(tmp) / "server.iso", 18443, offline=offline)
                command = run.call_args_list[-1].args[0]
                network = command[command.index("-nic") + 1]
                self.assertEqual("restrict=on" in network, offline)
                self.assertIn("hostfwd=tcp:127.0.0.1:18443-:8443", network)

    def test_media_inventory_refuses_a_different_locked_nevra_or_payload(self):
        spec = importlib.util.spec_from_file_location("inventory", HERE / "images/anaconda/inventory.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "kernel.rpm").write_bytes(b"rpm fixture")
            pin = {"nevra": "kernel-1-2.x86_64", "sha256": hashlib.sha256(b"rpm fixture").hexdigest()}
            lock = {"image_packages": {"kernel": pin}}
            with mock.patch.object(module.subprocess, "check_output", return_value="kernel|0|1|2|x86_64|kernel-1-2.src.rpm|GPL-2.0-only"):
                self.assertEqual(module.inventory(root, lock)[0]["nevra"], pin["nevra"])
                pin["nevra"] = "kernel-1-3.x86_64"
                with self.assertRaisesRegex(ValueError, "committed image package lock"):
                    module.inventory(root, lock)
                pin["nevra"] = "kernel-1-2.x86_64"
                (root / "kernel.rpm").write_bytes(b"different bytes")
                with self.assertRaisesRegex(ValueError, "committed image package lock"):
                    module.inventory(root, lock)

    def test_offline_boot_requires_exact_base_inventory(self):
        spec = importlib.util.spec_from_file_location("boot_check", HERE / "images/anaconda/boot-check.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        lock = {"packages": [dict(name="kernel", epoch="0", version="1", release="2", arch="x86_64", path="BaseOS/kernel.rpm"),
                             dict(name="olivares", epoch="0", version="1", release="1", arch="x86_64", path="olivares/olivares.rpm")]}
        compare = module.compare_base_packages
        self.assertTrue(compare("kernel|0|1|2|x86_64\nolivares|0|1|1|x86_64\ngpg-pubkey|0|1|1|noarch", lock)["equal"])
        for inventory in (None, "", "kernel|0|1|3|x86_64", "kernel|0|1|2|x86_64\nextra|0|1|1|noarch"):
            self.assertFalse(compare(inventory, lock)["equal"], inventory)
        self.assertFalse(compare("", {"packages": []})["equal"])

    def test_builder_refuses_a_changed_nevra_set_and_admits_relocked_metadata(self):
        spec = importlib.util.spec_from_file_location("builder", HERE / "images/anaconda/builder.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        locked = {"repositories_sha256": "a" * 64, "roots": ["lorax-1-1.x86_64"],
                  "transaction": ["lorax-1-1.x86_64", "dependency-1-1.noarch"]}
        module.validate_lock(locked, dict(locked))
        # The image job's own relock rewrites the repository file when the trees' metadata moved; the same tools
        # resolve from it, and they are what the lock holds.
        module.validate_lock(locked, dict(locked, repositories_sha256="b" * 64))
        for changed in (dict(locked, roots=["lorax-2-1.x86_64"]),
                        dict(locked, transaction=["lorax-1-1.x86_64", "dependency-2-1.noarch"])):
            with self.assertRaisesRegex(ValueError, "differs from builder-lock"):
                module.validate_lock(locked, changed)
        # The refusal names what differs: the image job's log is where a moved or new dependency is read.
        with self.assertRaisesRegex(ValueError, r"transaction: the lock's dependency-1-1\.noarch; resolved dependency-2-1\.noarch"):
            module.validate_lock(locked, dict(locked, transaction=["lorax-1-1.x86_64", "dependency-2-1.noarch"]))
        with self.assertRaisesRegex(ValueError, "empty"):
            module.validate_lock(dict(locked, transaction=[]), dict(locked, transaction=[]))

    def test_installer_documents_describe_payload_and_boot_image_separately(self):
        spec = importlib.util.spec_from_file_location("installer_artifacts", HERE / "images/anaconda/artifacts.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        package = dict(name="kernel", epoch="0", version="1", release="2", arch="x86_64",
                       nevra="kernel-1-2.x86_64", sha256="a" * 64, sourcerpm="kernel-1-2.src.rpm",
                       license="GPL-2.0-only", path="BaseOS/kernel.rpm")
        lock = {"input_lock_sha256": "b" * 64, "packages": [package]}
        sbom, sources = module.documents("server.iso", "c" * 64, lock, "server", 0)
        self.assertEqual({p["name"] for p in sbom["packages"]},
                         {"server.iso", "AlmaLinux-10.3-x86_64-boot.iso", "kernel"})
        kernel = next(p for p in sbom["packages"] if p["name"] == "kernel")
        self.assertEqual(kernel["checksums"], [{"algorithm": "SHA256", "checksumValue": "a" * 64}])
        self.assertIn("kernel-1-2.src.rpm", kernel["sourceInfo"])
        boot = next(p for p in sbom["packages"] if p["name"].startswith("AlmaLinux"))
        self.assertIn("not available", boot["sourceInfo"])
        self.assertEqual(sources, ["kernel-1-2.src.rpm"])
        self.assertEqual(module.documents("server.iso", "c" * 64, lock, "server", 0),
                         (sbom, sources))

    def test_summary_owns_disk_and_administrator_choices(self):
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition):
                kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
                self.assertIn("clearpart --none", kickstart)
                self.assertNotIn("clearpart --all", kickstart)
                # Root and the first administrator stay the installer's choice, in the User Creation spoke: rootpw --lock
                # would hide the Root Account screen, and a user command would preselect the administrator.
                self.assertNotIn("rootpw", kickstart)
                self.assertNotIn("\nuser ", kickstart)
                self.assertIn("console=ttyS0,115200n8", kickstart)
                self.assertIn("%post --erroronfail", kickstart)
                self.assertIn('"ssh_authorized_keys": []', kickstart)
                # The Appliance Console's group and record are gone with it: the spoke's administrator is a wheel member.
                for gone in ("olivares-admins", "/etc/userdb/olivares.user", "defer-administrator", "olivares-appliance-portal"):
                    self.assertNotIn(gone, kickstart)
        build = (HERE / "images/anaconda/build.sh").read_text()
        self.assertIn("mkksiso --ks", build)
        self.assertIn("sha256sum -c", build)

    def run_post(self, edition, root, executable=True, hostname="olivares-server\n", service_file=None, localtime=None,
                 connections=None):
        etc = root / "etc"
        etc.mkdir(parents=True)
        (etc / "hostname").write_text(hostname)
        # The NetworkManager profiles Anaconda writes for Network & Host Name (one DHCP interface when none is given).
        keyfiles = etc / "NetworkManager/system-connections"
        keyfiles.mkdir(parents=True)
        for name, text in (connections if connections is not None else {"enp1s0": DHCP_KEYFILE}).items():
            (keyfiles / (name + ".nmconnection")).write_text(text)
        # The time zone database of the installed system, and the link Time & Date left (none when unanswered).
        for zone in ("UTC", "Europe/Madrid"):
            (root / "usr/share/zoneinfo" / zone).parent.mkdir(parents=True, exist_ok=True)
            (root / "usr/share/zoneinfo" / zone).write_text("TZif\n")
        if localtime is not None:
            (etc / "localtime").symlink_to(localtime)
        services = etc / "avahi/services"
        services.mkdir(parents=True)
        if service_file is not None:
            (services / service_file).write_text("<service-group/>")
        commands = root / "bin"
        commands.mkdir()
        calls = root / "calls"
        for name in ("systemctl", "firewall-offline-cmd", "dconf", "os-release-variant", "dracut", "rpmkeys"):
            (commands / name).write_text(f'#!/bin/sh\nprintf "{name} %s\\n" "$*" >>"$CALLS"\n')
        for command in commands.iterdir():
            command.chmod(0o755 if executable else 0o644)
        # PATH holds only this directory: a stub that cannot run fails the script instead of reaching the host's command.
        for name in ("cat", "chmod", "install", "ln", "mkdir", "readlink", "python3"):
            (commands / name).symlink_to(shutil.which(name))
        kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
        script = kickstart.split("%post --erroronfail", 1)[1].split("%end", 1)[0]
        script = script.replace("/usr/libexec/olivares-logos/os-release-variant", str(commands / "os-release-variant"))
        script = script.replace("/usr/lib/os-release", str(root / "usr/lib/os-release"))
        script = script.replace("/boot/loader/entries", str(root / "boot/loader/entries"))
        script = script.replace("/etc/", str(etc) + "/")
        script = script.replace("/usr/share/zoneinfo/", str(root / "usr/share/zoneinfo") + "/")
        result = subprocess.run([shutil.which("bash"), "-x", "-c", script],
                                env=dict(os.environ, PATH=str(commands), CALLS=str(calls)),
                                capture_output=True, text=True)
        return result, etc, calls

    def test_post_records_the_network_the_person_set(self):
        # The answers said DHCP whatever Network & Host Name held, so a static address went unrecorded and first boot
        # verified nothing of it. They now record each interface the person gave a manual address family, as Anaconda
        # wrote it for NetworkManager, and first boot's validator accepts them.
        go = shutil.which("go")
        self.assertIsNotNone(go, "this case builds the answers validator first boot uses: it needs go")
        static = {"mode": "static", "interfaces": [
            {"name": "enp1s0", "ipv4": {"addresses": ["192.0.2.10/24"], "gateway": "192.0.2.1"}}],
            "dns": {"servers": ["192.0.2.53", "192.0.2.54"], "search": ["example.test"]}}
        dual = {"mode": "static", "interfaces": [
            {"name": "enp1s0", "ipv4": {"addresses": ["192.0.2.10/24", "192.0.2.11/24"], "gateway": "192.0.2.1"},
             "ipv6": {"addresses": ["2001:db8::10/64"], "gateway": "2001:db8::1"}}]}
        with tempfile.TemporaryDirectory() as tools:
            validator = pathlib.Path(tools) / "appliance-answers"
            subprocess.run([go, "build", "-o", str(validator), "./cmd/appliance-answers"], cwd=HERE, check=True)
            for edition in ("server", "desktop"):
                for label, connections, expected in (
                        ("DHCP", {"enp1s0": DHCP_KEYFILE}, {"mode": "dhcp"}),
                        ("no profile", {}, {"mode": "dhcp"}),
                        ("static", {"enp1s0": STATIC_KEYFILE}, static),
                        ("two addresses and IPv6", {"enp1s0": DUAL_KEYFILE}, dual),
                        ("static beside DHCP", {"enp1s0": STATIC_KEYFILE, "enp2s0": DHCP_KEYFILE.replace("enp1s0", "enp2s0")},
                         static)):
                    with self.subTest(edition=edition, network=label), tempfile.TemporaryDirectory() as tmp:
                        result, etc, _ = self.run_post(edition, pathlib.Path(tmp), connections=connections)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        document = etc / "olivares-appliance/answers.json"
                        self.assertEqual(json.loads(document.read_text())["host"]["network"], expected)
                        checked = subprocess.run([str(validator), "validate", "--input", str(document)],
                                                 capture_output=True, text=True)
                        self.assertEqual(checked.returncode, 0, "first boot refuses these answers: " + checked.stderr)

    def test_post_stops_on_a_static_profile_it_cannot_name(self):
        # A manual profile bound to no interface name and to no MAC address of this machine cannot be recorded: the
        # install stops rather than record DHCP for a host that has a fixed address.
        unbound = STATIC_KEYFILE.replace("interface-name=enp1s0\n", "")
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                result, etc, _ = self.run_post(edition, pathlib.Path(tmp), connections={"wired": unbound})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("wired.nmconnection binds no interface", result.stderr)
                self.assertFalse((etc / "olivares-appliance/answers.json").exists())

    def test_post_refuses_a_service_installed_by_another_package(self):
        for edition in ("server", "desktop"):
            for name in ("ssh.service", ".unexpected.service"):
                with self.subTest(edition=edition, name=name), tempfile.TemporaryDirectory() as tmp:
                    result, _, calls = self.run_post(edition, pathlib.Path(tmp), service_file=name)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f"avahi would announce a service: {tmp}/etc/avahi/services/{name}", result.stderr)
                    self.assertNotIn("avahi-daemon.service", calls.read_text() if calls.exists() else "")

    def test_post_keeps_machine_checks_off_guests(self):
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                result, etc, _ = self.run_post(edition, pathlib.Path(tmp))
                self.assertEqual(result.returncode, 0, result.stderr)
                dropin = etc / "systemd/system/mcelog.service.d/10-virtualization.conf"
                self.assertEqual(dropin.read_text(), "[Unit]\nConditionVirtualization=no\n")

    def test_the_media_carries_what_anaconda_adds_for_its_bootloader(self):
        # media.sh downloads the closure of %packages alone. Anaconda's GRUB2 bootloader adds grub2-tools-extra to the
        # install; with no mirror reachable the install stopped at «missing packages: grub2-tools-extra».
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition):
                kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
                packages = kickstart.split("%packages", 1)[1].split("%end", 1)[0].split()
                for name in ("grub2-tools", "grub2-tools-extra", "grub2-efi-x64", "shim-x64", "grub2-pc"):
                    self.assertIn(name, packages)

    def test_the_media_carries_what_anaconda_adds_for_the_disk_it_installs_on(self):
        # Anaconda's storage library adds the disk's own tools to the install: nvme-cli on an NVMe disk, the default disk
        # of VMware Workstation and of NVMe servers. media.sh downloads the closure of %packages alone, so the ISO
        # stopped at «Installing the software» with «missing packages: nvme-cli» (2026-12-02, VMware Workstation, NVMe).
        # Multipath and iSCSI disks add theirs the same way.
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition):
                kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
                packages = kickstart.split("%packages", 1)[1].split("%end", 1)[0].split()
                for name in ("nvme-cli", "device-mapper-multipath", "iscsi-initiator-utils"):
                    self.assertIn(name, packages)
                    self.assertNotIn(f"-{name}", packages)

    def test_packs_administrator_shell_tools_and_replaces_misleading_cockpit_motd(self):
        # The installed appliance carries the same administrator shell tools as the KIWI images (including vi and vim),
        # and SSH logins advertise the Olivares AI console address on 8443/443 instead of Cockpit's firewalled 9090.
        expected = (
            "git-core", "vim-enhanced", "vim-minimal", "net-tools", "which", "tree",
            "procps-ng", "lsof", "tcpdump", "rsync", "bash-completion", "man-db", "man-pages",
        )
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
                packages = kickstart.split("%packages", 1)[1].split("%end", 1)[0].split()
                for name in expected:
                    self.assertIn(name, packages)
                    self.assertNotIn(f"-{name}", packages)
                result, etc, _ = self.run_post(edition, pathlib.Path(tmp), hostname="olivares\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                cockpit_issue = etc / "issue.d/cockpit.issue"
                self.assertTrue(cockpit_issue.is_symlink())
                self.assertEqual(os.readlink(cockpit_issue), "/dev/null")
                cockpit_motd = etc / "motd.d/cockpit"
                self.assertTrue(cockpit_motd.is_symlink())
                self.assertEqual(os.readlink(cockpit_motd), "/dev/null")
                olivares_motd = (etc / "motd.d/olivares.motd").read_text()
                self.assertIn("https://olivares.local:8443", olivares_motd)
                self.assertNotIn("9090", olivares_motd)

    def test_installs_and_enables_cockpit_and_firewalld_with_the_olivares_default_zone(self):
        # Host administration and the host firewall are AlmaLinux's own, as on the KIWI images (config.sh):
        # Cockpit's socket and firewalld enabled, and the base package's olivares zone, which does not admit Cockpit, the
        # default. The firewall command enables firewalld with SSH; the Appliance Console is not installed.
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
                packages = kickstart.split("%packages", 1)[1].split("%end", 1)[0].split()
                for name in self.PACKAGES:
                    self.assertIn(name, packages)
                self.assertNotIn("olivares-appliance-portal", packages)
                firewall = [line.split() for line in kickstart.splitlines() if line.split()[:1] == ["firewall"]]
                self.assertEqual(firewall, [["firewall", "--enabled", "--service=ssh"]])
                result, _, calls = self.run_post(edition, pathlib.Path(tmp))
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = calls.read_text().splitlines()
                self.assertIn("systemctl enable cockpit.socket firewalld.service", lines)
                self.assertIn("firewall-offline-cmd --set-default-zone=olivares", lines)
                self.assertFalse([line for line in lines if "cockpit" in line and "firewall-offline-cmd" in line],
                                 "Cockpit is never added to a zone here: only the olivares-management zone admits it")

    def test_post_starts_journalds_audit_socket_for_the_cockpit_session_ledger(self):
        # The ledger's Cockpit sessions come from the audit records journald stores, which it collects only through its
        # audit socket; AlmaLinux leaves it off, so %post adds it to sockets.target (whatever the unit's [Install] says).
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                result, _, calls = self.run_post(edition, pathlib.Path(tmp))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("systemctl add-wants sockets.target systemd-journald-audit.socket", calls.read_text().splitlines())

    def test_tty1_keeps_the_distributions_login(self):
        # The repair console is no longer installed or enabled: getty on the server's tty1, gdm on the desktop's.
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
                for gone in ("olivares-repair-console", "getty@tty1", "olivares-tty1-banner", "plymouth"):
                    self.assertNotIn(gone, kickstart)
                result, etc, calls = self.run_post(edition, pathlib.Path(tmp))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("mask", calls.read_text())
                self.assertFalse((etc / "systemd/system/gdm.service.d").exists())

    def test_post_gives_first_boot_the_default_hostname_when_the_summary_left_none(self):
        # Anaconda writes an empty /etc/hostname when Network & Host Name is cleared; first boot refuses an empty
        # host.hostname. The kickstart offers olivares-server in that spoke, and %post writes it when none is left.
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
                self.assertRegex(kickstart, r"(?m)^network .*--hostname=olivares-server( |$)")
                result, etc, _ = self.run_post(edition, pathlib.Path(tmp), hostname="\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                answers = json.loads((etc / "olivares-appliance/answers.json").read_text())
                self.assertEqual(answers["host"]["hostname"], "olivares-server")
                self.assertEqual((etc / "hostname").read_text(), "olivares-server\n")
                self.assertEqual(answers["product"]["public_console_url"], "https://olivares-server.local:8443")

    def test_post_records_the_time_zone_the_person_chose_and_utc_when_unanswered(self):
        # Time & Date offers UTC (the timezone line) and the person may pick another zone: answers.json records the
        # zone /etc/localtime names and the host keeps it (first boot verifies it). Unanswered, or a link that does
        # not name a zone of the database, is UTC.
        cases = (
            (None, "UTC", "zoneinfo/UTC"),
            ("../usr/share/zoneinfo/UTC", "UTC", "zoneinfo/UTC"),
            ("../usr/share/zoneinfo/Europe/Madrid", "Europe/Madrid", "zoneinfo/Europe/Madrid"),
            ("../usr/share/zoneinfo/../../../etc/shadow", "UTC", "zoneinfo/UTC"),
            ("../usr/share/zoneinfo/Mars/Olympus_Mons", "UTC", "zoneinfo/UTC"),
        )
        for edition in ("server", "desktop"):
            kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
            self.assertRegex(kickstart, r"(?m)^timezone UTC --utc$")
            for localtime, zone, link in cases:
                with self.subTest(edition=edition, localtime=localtime), tempfile.TemporaryDirectory() as tmp:
                    result, etc, _ = self.run_post(edition, pathlib.Path(tmp), localtime=localtime)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    answers = json.loads((etc / "olivares-appliance/answers.json").read_text())
                    self.assertEqual(answers["host"]["time"]["timezone"], zone)
                    self.assertTrue(os.readlink(etc / "localtime").endswith(link), os.readlink(etc / "localtime"))

    def test_post_declares_the_desktop_image(self):
        for edition in ("desktop", "server"):
            with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                result, etc, calls = self.run_post(edition, pathlib.Path(tmp))
                self.assertEqual(result.returncode, 0, result.stderr)
                image = etc / "olivares-appliance/image"
                # Both installers declare their image, as the KIWI overlays do: the engine gates the Server's own parts on
                # it (isApplianceImage: the Cockpit session ledger, host administration, the DR console's appliance mode),
                # and a Server ISO without it never started the ledger.
                self.assertTrue(image.is_file(), "the %s installer must declare its image" % edition)
                self.assertEqual(image.read_text(), "almalinux10-%s-amd64\n" % edition)
                self.assertEqual(image.stat().st_mode & 0o777, 0o644)
                # The growth unit was the Appliance Console package's; a %post that names a unit no package installed
                # fails the installation.
                self.assertNotIn("olivares-grow-data", calls.read_text())

    def test_post_never_reaches_a_host_command_when_a_stub_cannot_run(self):
        # A noexec TMPDIR refuses every stub exactly as a mode 0644 file does; the host's systemctl must not run instead.
        with tempfile.TemporaryDirectory() as host, tempfile.TemporaryDirectory() as tmp:
            reached = pathlib.Path(host) / "reached"
            (pathlib.Path(host) / "systemctl").write_text(f'#!/bin/sh\nprintf "systemctl %s\\n" "$*" >>"{reached}"\n')
            (pathlib.Path(host) / "systemctl").chmod(0o755)
            with mock.patch.dict(os.environ, PATH=f"{host}:{os.environ['PATH']}"):
                result, _, _ = self.run_post("server", pathlib.Path(tmp), executable=False)
            self.assertNotEqual(result.returncode, 0, result.stderr)
            self.assertFalse(reached.exists(), "the host's systemctl ran: " + (reached.read_text() if reached.exists() else ""))

    def test_installer_gets_what_the_kiwi_images_get(self):
        # The KIWI overlay gave the image its repository file, automatic updates and docker; an Anaconda install got none.
        # Both paths now take them from the base package, the delivered key and the same locked docker RPMs.
        manifest = (HERE.parent / "packaging/nfpm/olivares-appliance-base.yaml").read_text()
        base = json.loads("".join(line for line in manifest.splitlines(True) if not line.startswith("#")))
        shipped = {c["dst"]: c for c in base["contents"] if c.get("packager") == "rpm"}
        for dst in ("/etc/yum.repos.d/olivares.repo", "/etc/dnf/olivares-automatic.conf", "/etc/docker/daemon.json",
                    "/usr/lib/systemd/system/dnf-automatic-install.service.d/10-olivares.conf",
                    "/usr/lib/systemd/system/dnf-automatic-install.timer.d/10-olivares-window.conf",
                    "/usr/lib/systemd/system-preset/10-olivares-appliance.preset"):
            self.assertIn(dst, shipped)
        for edition in ("server", "desktop"):
            kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
            packages = kickstart.split("%packages", 1)[1].split("%end", 1)[0].split()
            # The ISO carries exactly the RPMs the lock pins (build.sh stages them), so the kickstart names those and no others.
            locked = json.loads((HERE / "images/toolchain/almalinux10/input-lock.json").read_text())["container_runtime"]["packages"]
            self.assertEqual(sorted(locked), ["containerd.io", "docker-ce", "docker-ce-cli", "docker-compose-plugin"])
            for name in ("dnf-automatic", *locked):
                self.assertIn(name, packages, edition)
            self.assertIn(
                "systemctl preset dnf-automatic-install.timer docker.service avahi-daemon.service "
                "olivares-entitled-repo.path olivares-entitled-repo.timer",
                kickstart,
                edition,
            )
            with tempfile.TemporaryDirectory() as tmp:
                result, _, calls = self.run_post(edition, pathlib.Path(tmp))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    "systemctl preset dnf-automatic-install.timer docker.service avahi-daemon.service "
                    "olivares-entitled-repo.path olivares-entitled-repo.timer",
                    calls.read_text().splitlines(),
                )
            self.assertIn("/mnt/sysroot/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository", kickstart, edition)
        self.assertIn("container_runtime", (HERE / "images/anaconda/build.sh").read_text())

    def run_nochroot_post(self, edition, media, sysroot):
        """The kickstart's %post --nochroot as Anaconda runs it, with the medium (/run/install/repo) at MEDIA and the
        installed system (/mnt/sysroot) at SYSROOT."""
        kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
        script = kickstart.split("%post --nochroot --erroronfail", 1)[1].split("%end", 1)[0]
        script = script.replace("/run/install/repo/", str(media) + "/").replace("/mnt/sysroot/", str(sysroot) + "/")
        return subprocess.run([shutil.which("bash"), "-euc", script], capture_output=True, text=True, timeout=30)

    def channel_medium(self, media, channel, record=None):
        """What build.sh puts at the ISO's root for CHANNEL: its checked key, the record, the check and, for a channel that
        names a licensing endpoint, its repository file. RECORD replaces the record's text."""
        kiwi = HERE / "images/kiwi"
        key = (kiwi / "channel-keys" / (channel + ".asc")).read_bytes()
        baseurl, endpoint = CHANNEL_ROUTES[channel]
        media.mkdir(parents=True, exist_ok=True)
        (media / "RPM-GPG-KEY-olivares-package-repository").write_bytes(key)
        (media / "olivares-channel").write_text(record if record is not None else "%s %s %s %s %s\n" % (
            channel, CHANNEL_FINGERPRINTS[channel], hashlib.sha256(key).hexdigest(), baseurl, endpoint))
        shutil.copy2(kiwi / "channel_route.sh", media / "olivares-channel-route.sh")
        if endpoint != "-":
            shutil.copy2(kiwi / "channel-repos" / (channel + ".repo"), media / "olivares-channel.repo")
        return key

    def installed_system(self, sysroot):
        """The installed system before %post: olivares-appliance-base's public repository file."""
        (sysroot / "etc/yum.repos.d").mkdir(parents=True)
        shutil.copy2(HERE / "layer/base/almalinux/olivares.repo", sysroot / "etc/yum.repos.d/olivares.repo")

    def test_the_installed_system_trusts_the_channel_key_on_the_medium_never_the_deliverys(self):
        # build.sh puts the channel's checked key at the ISO's root; the delivery's own key stays in olivares/ for the
        # build-time check alone. With channel X, the installed trust file holds key X.
        for channel in ("release", "rc-test"):
            for edition in ("server", "desktop"):
                with self.subTest(channel=channel, edition=edition), tempfile.TemporaryDirectory() as tmp:
                    media, sysroot = pathlib.Path(tmp) / "repo", pathlib.Path(tmp) / "sysroot"
                    (media / "olivares").mkdir(parents=True)
                    (media / "olivares/olivares-package-repository.asc").write_text("the delivery's key\n")
                    channel_key = self.channel_medium(media, channel)
                    self.installed_system(sysroot)
                    result = self.run_nochroot_post(edition, media, sysroot)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    trusted = sysroot / "etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository"
                    self.assertEqual(trusted.read_bytes(), channel_key)
                    self.assertEqual(trusted.stat().st_mode & 0o777, 0o644)
                    (media / "RPM-GPG-KEY-olivares-package-repository").unlink()
                    trusted.unlink()
                    self.assertNotEqual(self.run_nochroot_post(edition, media, sysroot).returncode, 0,
                                        "a medium without the channel key fails the install")

    def test_the_installed_system_names_its_channels_repository_and_licensing_endpoint(self):
        # release: the public repository as its package ships it, byte for byte, and no licensing endpoint file (the
        # product's default). rc-test: the sandbox's repository, disabled and signed, and the sandbox origin.
        public = (HERE / "layer/base/almalinux/olivares.repo").read_bytes()
        self.assertEqual(hashlib.sha256(public).hexdigest(), MAIN_PUBLIC_REPO_SHA256)
        for channel in ("release", "rc-test"):
            for edition in ("server", "desktop"):
                with self.subTest(channel=channel, edition=edition), tempfile.TemporaryDirectory() as tmp:
                    media, sysroot = pathlib.Path(tmp) / "repo", pathlib.Path(tmp) / "sysroot"
                    self.channel_medium(media, channel)
                    self.installed_system(sysroot)
                    result = self.run_nochroot_post(edition, media, sysroot)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    repo = (sysroot / "etc/yum.repos.d/olivares.repo").read_bytes()
                    endpoint = sysroot / "etc/olivares-appliance/licensing-endpoint"
                    if channel == "release":
                        self.assertEqual(repo, public)
                        self.assertFalse(endpoint.exists())
                    else:
                        self.assertEqual(repo, (HERE / "images/kiwi/channel-repos/rc-test.repo").read_bytes())
                        for line in (b"baseurl=https://licenses-sandbox.olivares.ai/dnf/v1/", b"enabled=0", b"gpgcheck=1",
                                     b"repo_gpgcheck=1"):
                            self.assertIn(line, repo.splitlines())
                        self.assertEqual(endpoint.read_text(), "https://licenses-sandbox.olivares.ai\n")
                        self.assertEqual(endpoint.stat().st_mode & 0o777, 0o644)

    def test_an_install_whose_repository_or_endpoint_disagrees_with_its_channel_fails(self):
        rc_test = CHANNEL_ROUTES["rc-test"]
        for label, channel, record, edit in (
                ("no record", "rc-test", None, lambda media, sysroot: (media / "olivares-channel").unlink()),
                ("a record of three fields", "rc-test", "rc-test %s %s\n" % (CHANNEL_FINGERPRINTS["rc-test"], "0" * 64), None),
                ("the record of another key", "rc-test", "rc-test %s %s %s %s\n" % (
                    CHANNEL_FINGERPRINTS["rc-test"], "0" * 64, rc_test[0], rc_test[1]), None),
                ("a repository not under its origin", "rc-test", None, lambda media, sysroot: (media / "olivares-channel").write_text(
                    (media / "olivares-channel").read_text().replace(rc_test[0], CHANNEL_ROUTES["release"][0]))),
                ("the candidate's repository enabled", "rc-test", None, lambda media, sysroot: (media / "olivares-channel.repo")
                 .write_text((media / "olivares-channel.repo").read_text().replace("enabled=0", "enabled=1"))),
                ("no candidate repository", "rc-test", None, lambda media, sysroot: (media / "olivares-channel.repo").unlink()),
                ("a release system that names an endpoint", "release", None, lambda media, sysroot: (
                    (sysroot / "etc/olivares-appliance").mkdir(parents=True),
                    (sysroot / "etc/olivares-appliance/licensing-endpoint").write_text(rc_test[1] + "\n"))),
                ("a release system without the public repository", "release", None, lambda media, sysroot: (
                    sysroot / "etc/yum.repos.d/olivares.repo").write_text("[olivares]\nbaseurl=https://example.invalid/\n"))):
            for edition in ("server", "desktop"):
                with self.subTest(label, edition=edition), tempfile.TemporaryDirectory() as tmp:
                    media, sysroot = pathlib.Path(tmp) / "repo", pathlib.Path(tmp) / "sysroot"
                    self.channel_medium(media, channel, record)
                    self.installed_system(sysroot)
                    if edit:
                        edit(media, sysroot)
                    result = self.run_nochroot_post(edition, media, sysroot)
                    self.assertNotEqual(result.returncode, 0, label)
                    self.assertIn("channel_route.sh", result.stderr + result.stdout, label)

    def test_the_build_puts_the_checked_channel_files_at_the_iso_root_the_kickstart_reads(self):
        build = (HERE / "images/anaconda/build.sh").read_text()
        self.assertIn('channel_route=$(python3 -I "$kiwi/channel_key.py" "$channel" "$channel_key")', build)
        self.assertIn('-v "$channel_files:/work/channel:ro"', build)
        self.assertIn('[ "$(python3 -I "$kiwi/channel_key.py" "$channel" "$trusted")" = "$channel_route" ]', build)
        self.assertIn('trusted=$channel_files/RPM-GPG-KEY-olivares-package-repository', build)
        self.assertIn('> "$channel_files/olivares-channel"', build)
        self.assertIn('cp "$kiwi/channel_route.sh" "$channel_files/olivares-channel-route.sh"', build)
        self.assertIn('cp "$channel_repository" "$channel_files/olivares-channel.repo"', build)
        self.assertIn('channel_files+=(--add "/work/media/${file##*/}")', build)
        self.assertIn('--add /work/media/package-lock.json "${channel_files[@]}" /work/out/boot.iso', build)
        # read back from the ISO it wrote, as the package lock is
        self.assertIn('-extract "/${file##*/}" "/work/embedded-${file##*/}"', build)
        self.assertIn('[ "$(sha256sum < "$file")" = "$(sha256sum < "/work/embedded-${file##*/}")" ]', build)
        for edition in ("server", "desktop"):
            kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
            self.assertNotIn("olivares-package-repository.asc", kickstart, edition)
            self.assertIn("bash /run/install/repo/olivares-channel-route.sh install /mnt/sysroot/etc /run/install/repo/\n",
                          kickstart, edition)

    def test_the_build_refuses_a_missing_unknown_or_foreign_channel_key_before_any_container(self):
        keys = HERE / "images/kiwi/channel-keys"
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp)
            (folder / "repo").mkdir()
            (folder / "bin").mkdir()
            calls = folder / "calls"
            for name in ("docker", "mkksiso", "xorriso"):
                (folder / "bin" / name).write_text('#!/bin/sh\necho "$0" >> "%s"\n' % calls)
                (folder / "bin" / name).chmod(0o755)
            (folder / "both.asc").write_bytes((keys / "rc-test.asc").read_bytes() + (keys / "release.asc").read_bytes())
            for label, env, code in (("no channel", {}, 2), ("unknown channel", {"CHANNEL": "production",
                                                                                  "CHANNEL_KEY": str(keys / "release.asc")}, 2),
                                     ("no key", {"CHANNEL": "rc-test"}, 2),
                                     ("absent key", {"CHANNEL": "rc-test", "CHANNEL_KEY": str(folder / "absent.asc")}, 2),
                                     ("release with the rehearsal key", {"CHANNEL": "release", "CHANNEL_KEY": str(keys / "rc-test.asc")}, 1),
                                     ("rc-test with the production key", {"CHANNEL": "rc-test", "CHANNEL_KEY": str(keys / "release.asc")}, 1),
                                     ("both keys at once", {"CHANNEL": "rc-test", "CHANNEL_KEY": str(folder / "both.asc")}, 1)):
                with self.subTest(label):
                    base = {k: v for k, v in os.environ.items() if k not in ("CHANNEL", "CHANNEL_KEY")}
                    result = subprocess.run(["bash", str(HERE / "images/anaconda/build.sh"), "server", str(folder / "repo"),
                                             str(folder / "out/installer.iso")], capture_output=True, text=True, timeout=60,
                                            env=dict(base, PATH=str(folder / "bin") + os.pathsep + base["PATH"], **env))
                    self.assertEqual(result.returncode, code, result.stderr)
                    self.assertIn("channel", result.stderr)
                    self.assertFalse(calls.exists(), "no container runs for a build without its channel key")
                    self.assertFalse((folder / "out").exists())

    def test_kiwi_desktop_ships_gnome_initial_setup(self):
        self.assertIn("gnome-initial-setup", (HERE / "images/kiwi/config.xml").read_text())

    def test_answers_say_the_installer_made_the_administrator(self):
        # The User Creation spoke makes the administrator before the installation begins, so no branch defers it.
        go = shutil.which("go")
        self.assertIsNotNone(go, "this case builds the answers validator first boot uses: it needs go")
        with tempfile.TemporaryDirectory() as tools:
            validator = pathlib.Path(tools) / "appliance-answers"
            subprocess.run([go, "build", "-o", str(validator), "./cmd/appliance-answers"], cwd=HERE, check=True)
            for edition in ("server", "desktop"):
                with self.subTest(edition=edition), tempfile.TemporaryDirectory() as tmp:
                    result, etc, _ = self.run_post(edition, pathlib.Path(tmp))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    document = etc / "olivares-appliance/answers.json"
                    answers = json.loads(document.read_text())
                    self.assertEqual(answers["schema_version"], "appliance-answers/v1")
                    # No cloud-init seed on an Anaconda install: the appliance owns the host settings.
                    self.assertEqual((answers["host"]["owner"], answers["host"]["ssh_authorized_keys"]), ("local", []))
                    self.assertEqual(answers["host"]["administrator"], "installed")
                    self.assertFalse((etc / "userdb").exists())
                    self.assertFalse((etc / "olivares-appliance/defer-administrator").exists())
                    checked = subprocess.run([str(validator), "validate", "--input", str(document)],
                                             capture_output=True, text=True)
                    self.assertEqual(checked.returncode, 0, "first boot refuses these answers: " + checked.stderr)

    def test_answers_declare_the_product_console_address_people_open(self):
        # first boot turns product.public_console_url into OLIVARES_PUBLIC_URL, the product's one WebAuthn origin
        # (README, "The product console on 443"). It must be the product's own listener, the one setup prints,
        # not the Appliance Console's loopback 9443: a passkey at https://<name>:8443 fails any other origin, and
        # the portal cannot correct an address the deployment set (409 address_set_by_deployment).
        port = re.search(r'ProductConsolePort = "(\d+)/tcp"', (HERE / "layer/base/seams.go").read_text()).group(1)
        go = shutil.which("go")
        self.assertIsNotNone(go, "this case reads the address through the answers tool first boot uses: it needs go")
        with tempfile.TemporaryDirectory() as tools:
            planner = pathlib.Path(tools) / "appliance-answers"
            subprocess.run([go, "build", "-o", str(planner), "./cmd/appliance-answers"], cwd=HERE, check=True)
            for edition in ("server", "desktop"):
                for hostname, address in (("olivares.example.test\n", "olivares.example.test"), ("\n", "olivares-server")):
                    with self.subTest(edition=edition, hostname=address), tempfile.TemporaryDirectory() as tmp:
                        result, etc, _ = self.run_post(edition, pathlib.Path(tmp), hostname=hostname)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        planned = subprocess.run([str(planner), "plan", "--input", str(etc / "olivares-appliance/answers.json")],
                                                 capture_output=True, text=True)
                        self.assertEqual(planned.returncode, 0, "first boot refuses these answers: " + planned.stderr)
                        # A single-label host name can hold no passkey: it declares its mDNS name, <host>.local, which the
                        # banner gives (a declared name of this machine keeps the machine's other names in the
                        # certificate, so the bare name and the LAN address stay reachable).
                        self.assertEqual(json.loads(planned.stdout)["answers"]["product"]["public_console_url"],
                                         f"https://{address}:{port}" if "." in address else f"https://{address}.local:{port}")

    def test_desktop_uses_native_gnome(self):
        kickstart = (HERE / "images/anaconda/desktop.ks").read_text()
        self.assertIn("clearpart --none", kickstart)
        self.assertIn("gnome-initial-setup", kickstart)
        self.assertIn("systemctl set-default graphical.target", kickstart)
        self.assertIn("systemctl enable gdm.service sshd.service", kickstart)
        self.assertNotIn("defer-administrator", kickstart)
        self.assertNotIn("\ntext\n", kickstart)

    def test_desktop_kickstart_gives_partitioning_so_summary_opens_without_kickstart_insufficient(self):
        # Graphical Anaconda keeps clearpart --none and autopart without zerombr so no disk is initialized
        # or erased unasked (on a blank disk, Installation Destination asks the operator to confirm the disk).
        kickstart = (HERE / "images/anaconda/desktop.ks").read_text()
        commands = [line.strip() for line in kickstart.split("%packages", 1)[0].splitlines()
                    if line.strip() and not line.lstrip().startswith("#")]
        verbs = [line.split()[0] for line in commands]
        self.assertIn("clearpart --none", commands)
        self.assertNotIn("clearpart --all", kickstart)
        self.assertNotIn("zerombr", verbs, "zerombr silently destroys whole-disk filesystems and unpartitioned second disks")
        self.assertIn("autopart", verbs)
        for conflicting in ("part", "partition", "reqpart", "logvol", "volgroup", "raid"):
            self.assertNotIn(conflicting, verbs, "autopart cannot be combined with manual partitioning commands")
        validator = shutil.which("ksvalidator")
        if validator:
            for edition in ("server", "desktop"):
                with self.subTest(ksvalidator=edition):
                    checked = subprocess.run([validator, "-v", "RHEL10", str(HERE / f"images/anaconda/{edition}.ks")],
                                             capture_output=True, text=True)
                    self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)

    def test_kickstarts_cannot_silently_initialize_an_unpartitioned_or_second_disk(self):
        # Security requirement: neither kickstart may silently initialize a disk with an unrecognized or
        # absent partition table (such as a second disk holding a whole-disk filesystem, LVM PV, or ZFS member).
        for edition in ("server", "desktop"):
            with self.subTest(edition=edition):
                kickstart = (HERE / f"images/anaconda/{edition}.ks").read_text()
                active_lines = [line.strip() for line in kickstart.splitlines()
                                if line.strip() and not line.lstrip().startswith("#")]
                for line in active_lines:
                    tokens = line.split()
                    self.assertNotEqual(tokens[0], "zerombr", f"{edition}.ks must not run zerombr: {line}")
                    if tokens[0] == "clearpart":
                        self.assertEqual(line, "clearpart --none", f"{edition}.ks clearpart must stay --none: {line}")
                        self.assertNotIn("--initlabel", tokens, f"{edition}.ks must not pass --initlabel: {line}")
                self.assertIn("clearpart --none", active_lines)
        guide = (HERE / "INSTALL.md").read_text()
        self.assertNotIn("sets `zerombr`", guide)
        self.assertIn("no disk or existing partition is initialized or removed unless you decide it", guide)

    def test_kickstart_header_comments_match_installer_user_creation_spoke(self):
        # AlmaLinux 10 pre-checks the administrator box in User Creation; the old "Make this user administrator" label
        # led people to click and uncheck it, leaving Begin Installation disabled.
        desktop = (HERE / "images/anaconda/desktop.ks").read_text()
        server = (HERE / "images/anaconda/server.ks").read_text()
        for edition, text in (("desktop", desktop), ("server", server)):
            self.assertNotIn("Make this user administrator", text, edition)
        self.assertIn("Add administrative privileges to this user account (wheel group membership)", desktop)
        self.assertIn('"Administrator"', server)

    def test_install_guide_matches_gnome_installation_destination_spoke(self):
        guide = (HERE / "INSTALL.md").read_text()
        self.assertIn("desktop.ks", guide)
        self.assertIn("autopart", guide)
        self.assertIn("Kickstart insufficient", guide)
        self.assertNotIn("no «Kickstart insufficient» warning", guide)
        self.assertIn("omit `zerombr`", guide)
        self.assertIn("sudo olivares license install --data-dir /var/lib/olivares ./customer.license", guide)

    def test_desktop_post_configures_gdm_setup_banner_for_short_and_fqdn_hostnames(self):
        # gdm's login screen must carry the setup address in the installed root (org/gnome/login-screen),
        # using <host>.local for a short host name and <fqdn> (never <fqdn>.local) for a dotted host name.
        for hostname, want_url, forbidden in (
            ("\n", "https://olivares-server.local:8443/setup", "olivares-server.local.local"),
            ("workstation\n", "https://workstation.local:8443/setup", "workstation.local.local"),
            ("host-01.lan\n", "https://host-01.lan:8443/setup", "host-01.lan.local"),
        ):
            with self.subTest(hostname=hostname.strip()):
                with tempfile.TemporaryDirectory() as tmp:
                    result, etc, calls = self.run_post("desktop", pathlib.Path(tmp), hostname=hostname)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    profile = etc / "dconf/profile/gdm"
                    self.assertTrue(profile.is_file(), "gdm dconf profile missing from desktop root")
                    self.assertIn("system-db:gdm", profile.read_text().splitlines())
                    banner = etc / "dconf/db/gdm.d/01-olivares-setup-banner"
                    self.assertTrue(banner.is_file(), "gdm setup banner drop-in missing from desktop root")
                    text = banner.read_text()
                    self.assertIn("[org/gnome/login-screen]", text)
                    self.assertIn("banner-message-enable=true", text)
                    self.assertIn("banner-message-text=", text)
                    self.assertIn(want_url, text)
                    self.assertNotIn(forbidden, text)
                    self.assertIn("dconf update", calls.read_text().splitlines())
        with tempfile.TemporaryDirectory() as tmp:
            result, etc, calls = self.run_post("server", pathlib.Path(tmp))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((etc / "dconf/db/gdm.d/01-olivares-setup-banner").exists())
            self.assertNotIn("dconf update", calls.read_text().splitlines())

    def test_the_server_installer_disables_plymouth_on_its_boot_command_line(self):
        # plymouth-start.service races simpledrm teardown when bochs-drm claims card0 on the headless Server ISO boot;
        # passing plymouth.enable=0 rd.plymouth=0 via mkksiso -c skips plymouth-start.service cleanly on Server only.
        build = (HERE / "images/anaconda/build.sh").read_text()
        match = re.search(r"(?ms)^    boot_cmdline=\(\).*?mkksiso [^\n]+", build)
        self.assertIsNotNone(match, "build.sh must pass edition-specific boot_cmdline to mkksiso")
        with tempfile.TemporaryDirectory() as tmp:
            recorded = pathlib.Path(tmp) / "mkksiso.json"
            stub = pathlib.Path(tmp) / "mkksiso"
            stub.write_text(
                "#!/usr/bin/env python3\nimport json, sys\nopen(%r, 'w').write(json.dumps(sys.argv[1:]))\n" % str(recorded)
            )
            stub.chmod(0o755)
            snippet = "set -euo pipefail\nchannel_files=(--add /work/media/olivares-channel)\n" + match.group(0) + "\n"
            for edition, want_prefix in (
                ("server", ["--ks", "/work/olivares.ks", "-c", "plymouth.enable=0 rd.plymouth=0"]),
                ("desktop", ["--ks", "/work/olivares.ks", "--add", "/work/media/BaseOS"]),
            ):
                with self.subTest(edition=edition):
                    subprocess.run(["bash", "-c", snippet], check=True, timeout=30,
                                   env=dict(os.environ, EDITION=edition, PATH=str(tmp) + os.pathsep + os.environ["PATH"]))
                    argv = json.loads(recorded.read_text())
                    self.assertEqual(argv[:len(want_prefix)], want_prefix)
                    if edition == "desktop":
                        self.assertNotIn("plymouth.enable=0", " ".join(argv))


if __name__ == "__main__":
    unittest.main()
