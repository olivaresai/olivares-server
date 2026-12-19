# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Checks the opt-in olivares_airgap_tpm boolean and its minimal TPM 2.0 device grant."""
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def read_file(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as f:
        return f.read()


class AirgapTPMBoolean(unittest.TestCase):
    def test_boolean_declared_off_by_default_in_product_module(self):
        te = read_file("olivares.te")
        self.assertIn("gen_tunable(olivares_airgap_tpm, false)", te)
        self.assertNotIn("gen_tunable(olivares_airgap_tpm, true)", te)

    def test_only_minimal_chr_file_perms_gated_by_boolean(self):
        te = read_file("olivares.te")
        # Must never grant unconditional access to tpm_device_t.
        self.assertIsNone(
            re.search(r"^allow\s+.*\btpm_device_t\b", te, re.M),
            "tpm_device_t must not be granted unconditionally",
        )
        m = re.search(
            r"tunable_policy\(`olivares_airgap_tpm',`\s*([^']+)'\)",
            te,
        )
        self.assertIsNotNone(m, "missing tunable_policy block for olivares_airgap_tpm")
        body = " ".join(m.group(1).split())
        self.assertEqual(
            body,
            "allow olivares_t tpm_device_t:chr_file { open read write };",
        )
        # Never broader permissions such as ioctl, append, lock, or getattr unless measured.
        for extra in ("ioctl", "append", "lock", "getattr", "execute", "setattr"):
            self.assertNotIn(extra, body)

    def test_denied_table_blocks_tpm_when_boolean_is_off(self):
        denied = read_file("denied.tsv")
        for row_id, perm in (
            ("N-PROD-TPM-OPEN", "open"),
            ("N-PROD-TPM-READ", "read"),
            ("N-PROD-TPM-WRITE", "write"),
        ):
            with self.subTest(row=row_id):
                self.assertIn(
                    f"{row_id}\tolivares_t\ttpm_device_t\tchr_file\t{perm}\tolivares_airgap_tpm=true\t",
                    denied,
                )


if __name__ == "__main__":
    unittest.main()
