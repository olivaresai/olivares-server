# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""PID 1 watches only a public notification, never the private licence or store, and the engine alone publishes it."""
import pathlib
import re
import unittest
import generate
import test_manifest

HERE = pathlib.Path(__file__).parent
PUBLIC = "olivares_engine_public_t"
PRIVATE = "olivares_var_lib_t"
PUBLIC_PATH = "/var/lib/olivares/public(/.*)?"
# The engine opens the directory itself as an os.Root to read and replace the edition switch's status (PROD-82): it
# lists only what it publishes there.
PUBLISH_DIRECTORY = {"add_name", "create", "getattr", "open", "read", "remove_name", "search", "setattr", "write"}
# os.CreateTemp opens the staging file O_RDWR even though publication only writes it; os.Rename lstats the copy it
# replaces (the regression).
PUBLISH_FILE = {"create", "getattr", "open", "read", "rename", "setattr", "unlink", "write"}
READ_FILE = {"getattr", "open", "read"}


def granted(rows, source, target, objclass):
    return {perm for row in rows
            if (row["kind"], row["source"], row["target"], row["class"]) == ("allow", source, target, objclass)
            for perm in row["perms"].split()}


def generated_grants(policy, source, target, objclass):
    pattern = r"allow %s %s:%s (?:\{([^}]+)\}|([a-z_]+));" % (source, target, objclass)
    return {perm for group, single in re.findall(pattern, policy) for perm in (group or single).split()}


class LicenseWatch(unittest.TestCase):
    def test_watch_is_readable_without_private_engine_access(self):
        unit = (HERE.parent / "layer/entitled/units/olivares-entitled-repo.path").read_text()
        watched = re.search(r"^PathChanged=(.+)$", unit, re.M).group(1)
        contexts = generate.read_table(str(HERE / "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        public = next(row for row in contexts if row["id"] == "C62")
        self.assertRegex(watched, "^" + public["path"] + "$")
        self.assertEqual(watched, "/var/lib/olivares/public/license.changed")
        rows = generate.read_table(str(HERE / "access.tsv"), generate.ACCESS_COLUMNS)
        self.assertIn("read", granted(rows, "init_t", public["type"], "file"))
        manifest = generate.read_table(str(HERE / "manifest.tsv"), test_manifest.MANIFEST_COLUMNS)
        self.assertTrue(any(row["path"] == watched and row["domain"] == "init_t"
                            and row["perms"] == "read" and row["rows"] == "PROD-51"
                            for row in manifest))
        self.assertFalse({"open", "read"} & granted(rows, "init_t", PRIVATE, "file"))

    def test_public_directory_is_created_by_tmpfiles_before_the_command_line_writes(self):
        config = (HERE.parent / "layer/entitled/units/tmpfiles.d/olivares-entitled.conf").read_text()
        self.assertIn("d /var/lib/olivares/public 0755 olivares olivares - -", config.splitlines())


class PublicEngineCredential(unittest.TestCase):
    def test_only_the_public_directory_and_its_staging_files_get_the_public_label(self):
        contexts = generate.read_table(str(HERE / "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        public = [c for c in contexts if c["type"] == PUBLIC]
        self.assertEqual([(c["path"], c["file_type"], c["entry"], c["declare"]) for c in public],
                         [(PUBLIC_PATH, "all", "module", "files_type")])
        for path in ("/var/lib/olivares/public", "/var/lib/olivares/public/license.changed",
                     "/var/lib/olivares/public/.olivares-cert-stage"):
            self.assertRegex(path, "^" + PUBLIC_PATH + "$")
        for path in ("/var/lib/olivares/tls.crt", "/var/lib/olivares/tls.key",
                     "/var/lib/olivares/olivares.db", "/var/lib/olivares/public-other/tls.crt"):
            self.assertNotRegex(path, "^" + PUBLIC_PATH + "$")
        self.assertIn(PUBLIC_PATH + "\tgen_context(system_u:object_r:" + PUBLIC + ",s0)\n",
                      (HERE / "olivares.fc").read_text(encoding="utf-8"))

    def test_table_allows_atomic_publication_and_pid1_read_without_private_reads(self):
        rows = generate.read_table(str(HERE / "access.tsv"), generate.ACCESS_COLUMNS)
        transitions = [r for r in rows if r["kind"] == "type_transition" and r["perms"].split()[0] == PUBLIC]
        self.assertEqual([(r["source"], r["target"], r["class"], r["perms"]) for r in transitions],
                         [("olivares_t", PRIVATE, "dir", PUBLIC + ' "public"')])
        self.assertEqual(granted(rows, "olivares_t", PUBLIC, "dir"), PUBLISH_DIRECTORY)
        self.assertEqual(granted(rows, "olivares_t", PUBLIC, "file"), PUBLISH_FILE)
        self.assertEqual(granted(rows, "init_t", PUBLIC, "dir"), {"getattr", "search"})
        self.assertEqual(granted(rows, "init_t", PUBLIC, "file"), READ_FILE)
        self.assertIn("search", granted(rows, "init_t", PRIVATE, "dir"))
        self.assertEqual(granted(rows, "init_t", PRIVATE, "file"), set())

    def test_generated_policy_keeps_publication_and_private_reads_separate(self):
        policy = (HERE / "olivares.te").read_text(encoding="utf-8")
        self.assertIn('type_transition olivares_t olivares_var_lib_t:dir ' + PUBLIC + ' "public";', policy)
        self.assertEqual(generated_grants(policy, "olivares_t", PUBLIC, "dir"), PUBLISH_DIRECTORY)
        self.assertEqual(generated_grants(policy, "olivares_t", PUBLIC, "file"), PUBLISH_FILE)
        self.assertEqual(generated_grants(policy, "init_t", PUBLIC, "dir"), {"getattr", "search"})
        self.assertEqual(generated_grants(policy, "init_t", PUBLIC, "file"), READ_FILE)
        self.assertIn("search", generated_grants(policy, "init_t", PRIVATE, "dir"))
        self.assertEqual(generated_grants(policy, "init_t", PRIVATE, "file"), set())

    def test_manifest_covers_each_publication_grant_and_denial(self):
        manifest, rows, denied = test_manifest.repository()
        expected = {"PROD-38", "PROD-39", "PROD-49", "PROD-50", "PROD-51"}
        held = {rid for m in manifest if m["kind"] == "grant" for rid in m["rows"].split(";")}
        self.assertEqual(expected - held, set())
        refused = {m["rows"] for m in manifest if m["kind"] == "deny"}
        self.assertEqual({"N-PID1-ENGINE-OPEN", "N-PID1-ENGINE-READ", "N-PID1-ENGINE-PUBLIC-WRITE"} - refused, set())
        self.assertEqual(test_manifest.manifest_failures(manifest, rows, denied), [])


if __name__ == "__main__":
    unittest.main()
