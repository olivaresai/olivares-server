#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The KIWI and Anaconda builder containers are not privileged and their /proc is read-only (#6739, row 1): host/confine.sh
makes the /proc mount read-only, reads back through a bind of it (what KIWI does for the image root) that it is, and
refuses to run the build otherwise; confined-builder.sh lists exactly the capabilities the toolchain lock names."""
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOST = ROOT / "appliance/images/host"
CONFINE = HOST / "confine.sh"
LOCK = ROOT / "appliance/images/toolchain/almalinux10/input-lock.json"

# A mount(8) stand-in. `-o remount,bind,ro P` makes P read-only unless FAKE_MOUNT_REMOUNT_FAILS; `--bind SRC DST` adds a
# mount-table line for DST that is read-only only when SRC is, unless FAKE_MOUNT_BIND_IGNORES_RO (a kernel whose binds do
# not inherit the flag). Every call is recorded.
FAKE_MOUNT = """#!/bin/sh
echo "mount $*" >> "$FAKE_CALLS"
case "$*" in
  "-o remount,bind,ro "*)
    [ -z "${FAKE_MOUNT_REMOUNT_FAILS:-}" ] || exit 32
    touch "$FAKE_STATE/ro" ;;
  "-n --bind "*)
    shift 3
    options=rw
    [ ! -e "$FAKE_STATE/ro" ] || [ -n "${FAKE_MOUNT_BIND_IGNORES_RO:-}" ] || options=ro,relatime
    echo "36 35 0:5 / $1 $options,nosuid shared:1 - proc proc rw" >> "$FAKE_MOUNTINFO" ;;
  *) exit 64 ;;
esac
"""


class Confine(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="confine-"))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.work)])
        bin_dir = self.work / "bin"
        bin_dir.mkdir()
        for name, text in (("mount", FAKE_MOUNT), ("umount", "#!/bin/sh\necho \"umount $*\" >> \"$FAKE_CALLS\"\n")):
            (bin_dir / name).write_text(text)
            (bin_dir / name).chmod(0o755)
        (self.work / "state").mkdir()
        self.mountinfo = self.work / "mountinfo"
        self.mountinfo.write_text("")
        self.calls = self.work / "calls"
        self.ran = self.work / "ran"
        self.env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", FAKE_CALLS=str(self.calls),
                        FAKE_STATE=str(self.work / "state"), FAKE_MOUNTINFO=str(self.mountinfo),
                        OLIVARES_CONFINE_PROC="/proc", OLIVARES_CONFINE_MOUNTINFO=str(self.mountinfo))

    def confine(self, *command, **env):
        return subprocess.run(["sh", str(CONFINE), *(command or ("touch", str(self.ran)))],
                              env=dict(self.env, **env), capture_output=True, text=True)

    def test_the_command_runs_after_proc_is_read_only_and_a_bind_of_it_is_too(self):
        got = self.confine()
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertTrue(self.ran.exists())
        calls = self.calls.read_text().splitlines()
        self.assertEqual(calls[0], "mount -o remount,bind,ro /proc")
        self.assertTrue(calls[1].startswith("mount -n --bind /proc "), calls)
        self.assertTrue(calls[2].startswith("umount "), calls)

    def test_the_commands_own_status_is_kept(self):
        self.assertEqual(self.confine("sh", "-c", "exit 7").returncode, 7)

    def test_control_a_kernel_whose_binds_stay_writable_is_refused_and_nothing_runs(self):
        got = self.confine(FAKE_MOUNT_BIND_IGNORES_RO="1")
        self.assertEqual(got.returncode, 1)
        self.assertIn("a bind mount of /proc is writable", got.stderr)
        self.assertFalse(self.ran.exists())

    def test_control_a_failed_remount_is_refused_and_nothing_runs(self):
        got = self.confine(FAKE_MOUNT_REMOUNT_FAILS="1")
        self.assertEqual(got.returncode, 1)
        self.assertIn("cannot make /proc read-only", got.stderr)
        self.assertFalse(self.ran.exists())

    def test_a_missing_command_is_a_usage_error(self):
        got = subprocess.run(["sh", str(CONFINE)], env=self.env, capture_output=True, text=True)
        self.assertEqual(got.returncode, 2)


class ContainerOptions(unittest.TestCase):
    def options(self):
        out = subprocess.run(["bash", "-c", f'. "{HOST}/confined-builder.sh"; printf "%s\\n" "${{CONFINED_BUILDER_ARGS[@]}}" '
                              f'"${{CONFINED_BUILDER_DISK_ARGS[@]}}"'], capture_output=True, text=True, check=True)
        return out.stdout.splitlines()

    def test_the_capabilities_are_the_ones_the_toolchain_lock_requires_and_no_more(self):
        options = self.options()
        caps = {options[i + 1] for i, option in enumerate(options) if option == "--cap-add"}
        self.assertEqual(caps, set(json.loads(LOCK.read_text())["invocation"]["required_capabilities"]))

    def test_no_builder_and_no_lock_holds_audit_control(self):
        # The kernel takes audit status and rule messages only from its initial PID namespace (kernel/audit.c,
        # audit_netlink_ok, before it looks at the capability) and loginuid writes go through /proc, which confine.sh
        # makes read-only: a builder in its own PID namespace can use AUDIT_CONTROL for nothing, so none is given it.
        self.assertNotIn("AUDIT_CONTROL", self.options())
        for lock in (LOCK, ROOT / "appliance/images/toolchain/input-lock.json"):
            with self.subTest(lock=str(lock.relative_to(ROOT))):
                self.assertNotIn("AUDIT_CONTROL", json.loads(lock.read_text())["invocation"]["required_capabilities"])

    def test_the_runtimes_default_seccomp_profile_stays(self):
        # The nested image build runs in chroot isolation, so nothing asks for a looser profile: no seccomp option at all.
        for option in self.options():
            self.assertNotIn("seccomp", option)

    def test_no_builder_container_is_privileged(self):
        for script in ("appliance/images/kiwi/build.sh", "appliance/images/anaconda/build.sh"):
            text = (ROOT / script).read_text()
            code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
            self.assertNotIn("--privileged", code, script)
            self.assertIn("confined-builder.sh", code, script)
            self.assertIn('"$CONFINED_BUILDER_ENTRY"', code, script)

    def test_the_installer_build_takes_the_loop_devices_only_and_kiwi_the_disk_options(self):
        # mkksiso's mkefiboot attaches a loop device for the EFI boot image: the installer build gets
        # the host's /dev and the loop and loop-control devices, and none of KIWI's further capabilities or devices.
        anaconda = (ROOT / "appliance/images/anaconda/build.sh").read_text()
        self.assertNotIn("CONFINED_BUILDER_DISK_ARGS", anaconda)
        self.assertIn('"${CONFINED_BUILDER_LOOP_ARGS[@]}"', anaconda)
        self.assertIn("CONFINED_BUILDER_DISK_ARGS", (ROOT / "appliance/images/kiwi/build.sh").read_text())
        out = subprocess.run(["bash", "-c", f'. "{HOST}/confined-builder.sh"; printf "%s\\n" "${{CONFINED_BUILDER_LOOP_ARGS[@]}}"'],
                             capture_output=True, text=True, check=True).stdout.splitlines()
        self.assertEqual(out, ["--volume", "/dev:/dev", "--device-cgroup-rule", "b 7:* rwm", "--device-cgroup-rule", "c 10:237 rwm"])
        self.assertNotIn("--cap-add", out)


class LockNote(unittest.TestCase):
    """Both toolchain locks describe the invocation confined-builder.sh makes, not the privileged one it replaced."""

    LOCKS = (ROOT / "appliance/images/toolchain/input-lock.json", LOCK)

    def test_each_locks_note_describes_the_confined_invocation(self):
        code = "\n".join(line for line in (HOST / "confined-builder.sh").read_text().splitlines()
                         if not line.lstrip().startswith("#"))
        run = (HOST / "run.sh").read_text()
        caps = set(re.findall(r"--cap-add (\S+)", code))
        for lock in self.LOCKS:
            with self.subTest(lock=lock.name if lock == LOCK else "debian13"):
                invocation = json.loads(lock.read_text())["invocation"]
                note = invocation["invocation_note"]
                self.assertNotRegex(note, r"\bis privileged\b|through sudo")
                self.assertIn("is not privileged", note)
                self.assertNotIn("--privileged", code)
                self.assertIn("appliance/images/host/confined-builder.sh", note)
                self.assertEqual(set(invocation["required_capabilities"]), caps)
                self.assertIn("seccomp", note)
                self.assertNotIn("seccomp", code)
                self.assertIn("apparmor=unconfined", code)
                self.assertIn("label=disable", code)
                self.assertIn("/proc read-only (confine.sh)", note)
                self.assertIn('CONFINED_BUILDER_ENTRY=/olivares-confine', code)
                self.assertIn("own PID namespace", note)
                self.assertIn("sysctl-guard.sh", note)
                self.assertIn('"$here/sysctl-guard.sh" compare', run)

    def test_no_builder_and_not_the_toolbox_gets_the_hosts_pid_namespace(self):
        # AUDIT_CONTROL reaches the host's audit status and rules only from the host's PID namespace (kernel/audit.c,
        # audit_netlink_ok): a builder or the toolbox started with --pid host would carry it there.
        for script in ("appliance/images/host/confined-builder.sh", "appliance/images/host/run.sh",
                       "appliance/images/kiwi/build.sh", "appliance/images/anaconda/build.sh"):
            text = (ROOT / script).read_text()
            code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
            with self.subTest(script=script):
                self.assertNotRegex(code, r"--pid[= ]|--pid\b")


if __name__ == "__main__":
    unittest.main()
