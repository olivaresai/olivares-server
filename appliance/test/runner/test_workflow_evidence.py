# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class WorkflowEvidence(unittest.TestCase):
    def test_actual_wrapper_finalizes_every_status_under_errexit(self):
        for code in (0, 1, 2, 143):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as tmp:
                # This calls the same wrapper as Actions under its actual shell options.
                program = ("import sys;sys.path.insert(0," + repr(str(HERE)) + ");import workflow;"
                           "sys.exit(workflow.execute(" + repr(tmp) + ",[sys.executable,'-c',"
                           + repr("import sys; print('observed'); sys.exit("+str(code)+")") + "]))")
                result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", '"$@"',
                                         "wrapper", sys.executable, "-c", program], capture_output=True, text=True, timeout=5)
                # Exit zero without a real collector receipt must never qualify.
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(json.loads((Path(tmp)/"workflow-result.json").read_text())["collector_exit"], code)
                self.assertTrue((Path(tmp)/"receipt.json").is_file())
                self.assertIn("receipt.json", (Path(tmp)/"SHA256SUMS").read_text())
                self.assertLessEqual((Path(tmp)/"preflight.log").stat().st_size, 262144)

    def test_real_signal_leaves_incomplete_evidence(self):
        import workflow
        with tempfile.TemporaryDirectory() as tmp:
            code = workflow.execute(tmp, [sys.executable, "-c", "import os,signal;os.kill(os.getpid(),signal.SIGTERM)"])
            self.assertEqual(code, 1)
            outcome = json.loads((Path(tmp)/"workflow-result.json").read_text())
            self.assertEqual(outcome["collector_exit"], -15)
            self.assertFalse(outcome["receipt_classification_matches"])
            self.assertTrue((Path(tmp)/"SHA256SUMS").exists())

    def test_a_valid_receipt_preserves_classified_exit(self):
        import importlib
        workflow = importlib.import_module("workflow")
        for code in (0, 1, 2):
            with tempfile.TemporaryDirectory() as tmp:
                program = "import json,pathlib,sys;pathlib.Path("+repr(tmp)+",'receipt.json').write_text(json.dumps({'judgement':{'state':"+repr({0:'eligible',1:'defect',2:'unavailable'}[code])+"}}));sys.exit("+str(code)+")"
                self.assertEqual(workflow.execute(tmp,[sys.executable,"-c",program]), code)


class PublicQualification(unittest.TestCase):
    def setUp(self):
        import yaml
        self.root = HERE.parents[2]
        spec = self.root / "appliance/server-repo/.github/workflows/qualification.yml"
        if not spec.exists():
            spec = self.root / ".github/workflows/qualification.yml"
        self.spec = yaml.safe_load(spec.read_text())
        self.job = self.spec["jobs"]["server"]
        self.steps = self.job["steps"]
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def run_step(self, step, version="0.9"):
        import os
        shell = step.get("shell", self.job.get("defaults", self.spec.get("defaults", {})).get("run", {}).get("shell"))
        argv = ["bash", "--noprofile", "--norc", "-eo", "pipefail"] if shell == "bash" else ["bash", "-e"]
        return subprocess.run([*argv, "-c", step["run"]], cwd=self.work, capture_output=True, text=True,
                              env={**os.environ, "RUNNER_TEMP": str(self.work), "VERSION": version}, timeout=5)

    def script(self, name, body):
        path = self.work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)

    def test_failed_checks_and_boot_verdict_fail_the_actual_tee_steps(self):
        for name in ("appliance/images/ci/prepare-host.sh", "appliance/images/ci/fetch-community.sh",
                     "appliance/images/host/run.sh"):
            self.script(name, "echo rejected; exit 41\n")
        self.script("server/community/product.sha256", "preexisting checksum\n")
        (self.work / "server/evidence").mkdir()
        for step in self.steps:
            if "| tee" in step.get("run", ""):
                with self.subTest(step=step["name"]):
                    self.assertEqual(self.run_step(step).returncode, 41)

    def test_release_input_is_checked_by_the_first_run_step(self):
        validator = self.root / "appliance/images/ci/validate-community-release.sh"
        if validator.exists():
            self.script("appliance/images/ci/validate-community-release.sh", validator.read_text())
        self.script("appliance/images/ci/prepare-host.sh", "exit 0\n")
        first = next(step for step in self.steps if "run" in step)
        self.assertEqual(self.run_step(first).returncode, 0)
        for value in ("main", "", "0.9/../../main", "01.2"):
            with self.subTest(version=value):
                self.assertNotEqual(self.run_step(first, value).returncode, 0)

    def test_moved_source_tag_is_rejected_before_copying_modules(self):
        import os
        step = next(step for step in self.steps if "git clone" in step.get("run", ""))
        self.script("server/community/release-commit.txt", "a" * 40 + "\n")
        (self.work / "server/evidence").mkdir()
        for module in ("core", "sdk"):
            self.script("product-source/" + module + "/go.mod", "module example.invalid/" + module)
        self.script("bin/git", "#!/bin/sh\ncase \"$*\" in *rev-parse*) printf '%040d\\n' 1;; esac\n")
        (self.work / "bin/git").chmod(0o755)
        from unittest.mock import patch
        with patch.dict(os.environ, {"PATH": str(self.work / "bin") + ":" + os.environ["PATH"]}):
            result = self.run_step(step)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.work / "core").exists())
