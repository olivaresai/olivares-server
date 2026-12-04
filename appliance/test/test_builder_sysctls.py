#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The image build leaves the host's kernel.* sysctls as it found them (#6739): host/run.sh snapshots them before the
privileged toolbox runs and compares after; a change fails the step and names the key with its value before and after."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOST = ROOT / "appliance/images/host"
GUARD = HOST / "sysctl-guard.sh"
RUN = HOST / "run.sh"

# A docker stand-in for run.sh: `info` answers, `run` does what FAKE_DOCKER_RUN says to the fake /proc/sys.
FAKE_DOCKER = """#!/bin/sh
case $1 in
  info) exit 0 ;;
  run) [ -z "${FAKE_DOCKER_RUN:-}" ] || sh -c "$FAKE_DOCKER_RUN"; exit "${FAKE_DOCKER_STATUS:-0}" ;;
  *) echo "fake docker: $*" >&2; exit 64 ;;
esac
"""


class SysctlGuard(unittest.TestCase):
    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="sysctl-guard-"))
        self.addCleanup(subprocess.run, ["rm", "-rf", str(self.work)])
        self.root = self.work / "sys"
        for key, value in {
            "kernel/apparmor_restrict_unprivileged_userns": "0",
            "kernel/printk": "4\t4\t1\t7",
            "kernel/random/uuid": "1",
            "kernel/ns_last_pid": "100",
        }.items():
            path = self.root / key
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value + "\n")
        self.env = dict(os.environ, OLIVARES_SYSCTL_ROOT=str(self.root))
        self.before = self.work / "before"

    def guard(self, *args):
        return subprocess.run(["bash", str(GUARD), *args], env=self.env, capture_output=True, text=True)

    def test_an_unchanged_host_passes(self):
        self.assertEqual(self.guard("snapshot", str(self.before)).returncode, 0)
        self.assertIn("kernel.apparmor_restrict_unprivileged_userns\t0", self.before.read_text())
        self.assertEqual(self.guard("compare", str(self.before)).returncode, 0)

    def test_a_changed_key_fails_and_is_named_with_both_values(self):
        self.guard("snapshot", str(self.before))
        (self.root / "kernel/apparmor_restrict_unprivileged_userns").write_text("1\n")
        got = self.guard("compare", str(self.before))
        self.assertEqual(got.returncode, 1)
        self.assertIn("kernel.apparmor_restrict_unprivileged_userns from '0' to '1'", got.stderr)

    def test_keys_the_kernel_moves_by_itself_and_new_keys_are_not_compared(self):
        self.guard("snapshot", str(self.before))
        (self.root / "kernel/random/uuid").write_text("2\n")
        (self.root / "kernel/ns_last_pid").write_text("200\n")
        (self.root / "kernel/new_module_key").write_text("1\n")
        self.assertEqual(self.guard("compare", str(self.before)).returncode, 0, self.before.read_text())

    def test_usage(self):
        self.assertEqual(self.guard("compare").returncode, 2)

    def run_sh(self, docker_run="", status="0"):
        bin_dir = self.work / "bin"
        bin_dir.mkdir(exist_ok=True)
        docker = bin_dir / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        env = dict(self.env, PATH=f"{bin_dir}:/usr/bin:/bin", FAKE_DOCKER_RUN=docker_run, FAKE_DOCKER_STATUS=status,
                   GOROOT="")
        return subprocess.run(["bash", str(RUN), "--image", "toolbox", "--", "true"], env=env, cwd=self.work,
                              capture_output=True, text=True)

    def test_run_sh_passes_a_build_that_leaves_the_host_alone(self):
        got = self.run_sh()
        self.assertEqual(got.returncode, 0, got.stderr)

    def test_control_run_sh_fails_a_build_that_changes_a_host_sysctl(self):
        key = self.root / "kernel/apparmor_restrict_unprivileged_userns"
        got = self.run_sh(docker_run=f"echo 1 > '{key}'")
        self.assertEqual(got.returncode, 4, got.stderr)
        self.assertIn("kernel.apparmor_restrict_unprivileged_userns from '0' to '1'", got.stderr)

    def test_run_sh_keeps_the_builds_own_failure_status(self):
        key = self.root / "kernel/apparmor_restrict_unprivileged_userns"
        got = self.run_sh(docker_run=f"echo 1 > '{key}'", status="7")
        self.assertEqual(got.returncode, 7, got.stderr)
        self.assertIn("kernel.apparmor_restrict_unprivileged_userns", got.stderr)


if __name__ == "__main__":
    unittest.main()
