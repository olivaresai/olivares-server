# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""manifest.tsv lists the accesses the enforcing image must show. Each grant must be held by the rows of access.tsv it
names, on the label it expects; each deny must be a denied.tsv row that no row of access.tsv grants. So deleting a
row a grant needs, or granting what a deny forbids, fails here before any image is built. Every row and denial of
the local API is in the manifest.

Run: python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)

import compare_rules  # noqa: E402
import generate  # noqa: E402
from test_engine_scratch import label_of  # noqa: E402

MANIFEST_COLUMNS = ("id", "source", "domain", "path", "class", "perms", "expected_label", "label_basis", "rows",
                    "kind", "reason")


def _raise(error):
    raise error


def named_like(root, program):
    """Paths under root, git and node_modules apart, with a file or directory name that starts with program. It walks
    the files, so it reads the same tree in a checkout, in the archived tree the enterprise CI builds and in a source
    archive, and untracked files count. A root or a directory it cannot read raises: an empty answer must mean that
    the walk saw the whole tree."""
    found = []
    for top, dirs, files in os.walk(root, onerror=_raise):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        found += [os.path.join(top, n) for n in dirs + files if n.startswith(program)]
    return sorted(found)


def entered(rows, login, entry_type):
    """The domains the rows make login enter by executing entry_type: interface calls and type_transition rows."""
    out = []
    for r in rows:
        if r["kind"] == "interface" and r["perms"] == "unconfined_run_to":
            _, transitions, _, _ = compare_rules.interface_rules(r)
            out += [new for s, t, c, _, new in transitions if (s, t, c) == (login, entry_type, "process")]
        elif r["kind"] == "type_transition" and (r["source"], r["target"], r["class"]) == (login, entry_type, "process"):
            out.append(r["perms"].split(" ", 1)[0])
    return out


def login_failures(m, rows):
    """entry: a login (domain) running the program (path) runs in the expected context, made by the interface row
    and admitted by the portal's rows after it; no-entry: a copy labeled bin_t keeps the login's context, and no row
    lets the portal read /proc of the login's domain; transition: sesearch shows exactly one transition to the type."""
    by_id = {r["id"]: r for r in rows}
    login, want = m["domain"], m["expected_label"].split(":")[2] if m["expected_label"].count(":") >= 3 else ""
    if m["kind"] == "transition":
        call = by_id.get(m["rows"].split(";")[0])
        found = []
        for rid in m["rows"].split(";"):
            step = by_id.get(rid)
            if step:
                found += entered(rows, login, step["target"])
        want = set(m["expected_label"].split())
        if (len(want) == 1 and found != [m["expected_label"]]) or (len(want) > 1 and set(found) != want):
            return [f"{m['id']}: {login} has {len(found)} transitions on {call['target'] if call else '?'}:process, "
                    f"not one to {m['expected_label']}"]
        return []
    if m["kind"] == "no-entry":
        out = []
        if want != login or entered(rows, login, "bin_t"):
            out.append(f"{m['id']}: a copy labeled bin_t does not stay in {login}")
        out += [f"{m['id']}: row {r['id']} lets the portal read /proc of {login}, so it would admit the copy"
                for r in rows if r["kind"] == "allow" and r["source"] == "olivares_portal_t" and r["target"] == login]
        return out
    ids = m["rows"].split(";")
    call = by_id.get(ids[0])
    if call is None or call["kind"] != "interface" or want not in entered([call], login, call["target"]):
        return [f"{m['id']}: row {ids[0]} does not enter {want} from {login} on {m['path']}"]
    out = []
    for rid in ids[1:]:
        r = by_id.get(rid)
        if r is None or (r["kind"], r["source"], r["target"], r["condition"]) != ("allow", "olivares_portal_t", want, ""):
            out.append(f"{m['id']}: row {rid} is not the portal's unconditional read of /proc of {want}")
    return out


def manifest_failures(manifest, rows, denied):
    failures, seen = [], set()
    by_id = {r["id"]: r for r in rows}
    denied_by_id = {d["id"]: d for d in denied}
    for m in manifest:
        if m["id"] in seen:
            failures.append(f"{m['id']}: repeated manifest id")
        seen.add(m["id"])
        wanted = set(m["perms"].split())
        if m["kind"] == "grant":
            held = set()
            for rid in m["rows"].split(";"):
                r = by_id.get(rid)
                if r is None:
                    failures.append(f"{m['id']}: row {rid} is not in access.tsv")
                    continue
                if (r["kind"], r["source"], r["target"], r["class"], r["condition"]) != (
                        "allow", m["domain"], m["expected_label"], m["class"], ""):
                    failures.append(f"{m['id']}: row {rid} is not an unconditional allow of {m['domain']} on "
                                    f"{m['expected_label']}:{m['class']}")
                    continue
                held |= set(r["perms"].split())
            if wanted - held:
                failures.append(f"{m['id']}: {m['path']} needs {' '.join(sorted(wanted - held))} on "
                                f"{m['expected_label']}:{m['class']}, which its rows do not hold")
        elif m["kind"] == "deny":
            d = denied_by_id.get(m["rows"])
            if d is None or (d["source"], d["target"], d["class"], d["perm"]) != (
                    m["domain"], m["expected_label"], m["class"], m["perms"]):
                failures.append(f"{m['id']}: denied.tsv has no row {m['rows']} for {m['domain']} "
                                f"{m['perms']} on {m['expected_label']}:{m['class']}")
            for r in rows:
                if (r["kind"] == "allow" and r["source"] == m["domain"] and r["target"] == m["expected_label"]
                        and r["class"] == m["class"] and wanted & set(r["perms"].split())):
                    failures.append(f"{m['id']}: row {r['id']} grants what {m['rows']} denies")
        elif m["kind"] in ("entry", "no-entry", "transition"):
            failures += login_failures(m, rows)
        elif m["kind"] == "role":
            # The expected context's role must hold the domain, or the kernel refuses every exec that computes it
            # (security_compute_sid invalid_context): a role row, not an allow, makes it valid.
            parts = m["expected_label"].split(":")
            r = by_id.get(m["rows"])
            if len(parts) < 4 or parts[2] != m["domain"] or r is None or (r["kind"], r["source"], r["target"]) != (
                    "role", parts[1], m["domain"]):
                failures.append(f"{m['id']}: row {m['rows']} does not authorize {m['domain']} for the role of "
                                f"{m['expected_label']}")
        else:
            failures.append(f"{m['id']}: kind {m['kind']!r} is not grant, deny, entry, no-entry, transition or role")
    return failures


def repository():
    manifest = generate.read_table(os.path.join(HERE, "manifest.tsv"), MANIFEST_COLUMNS)
    rows = generate.read_table(os.path.join(HERE, "access.tsv"), generate.ACCESS_COLUMNS)
    denied = compare_rules.read_denied(os.path.join(HERE, "denied.tsv"))
    return manifest, rows, denied


def expected_denial_failures(expected, rows, denied):
    """Each denial the qualification expects is a denied.tsv row's access that no row of access.tsv grants: the
    expected list can name a refused access, never open one or excuse an access no rule refuses."""
    failures = []
    denied_by_id = {d["id"]: d for d in denied}
    for e in expected:
        d = denied_by_id.get(e["deny"])
        if d is None or (d["source"], d["target"], d["class"]) != (e["source"], e["target"], e["class"]) or \
                e["perm"] not in d["perm"].split():
            failures.append(f"{e['deny']}: denied.tsv refuses no {e['perm']} of {e['source']} on "
                            f"{e['target']}:{e['class']}")
        for r in rows:
            if (r["kind"] == "allow" and (r["source"], r["target"], r["class"]) == (e["source"], e["target"], e["class"])
                    and e["perm"] in r["perms"].split()):
                failures.append(f"{e['deny']}: row {r['id']} grants the expected denial {e['perm']}")
    return failures


def expected_denials():
    return generate.read_table(os.path.join(HERE, "expected-denials.tsv"), generate.EXPECTED_COLUMNS)


class Manifest(unittest.TestCase):
    def test_engine_commands_are_not_visible_to_tools(self):
        _, rows, _ = repository()
        engine = entered(rows, "olivares_t", "bin_t")
        tool = entered(rows, "olivares_tool_t", "bin_t")
        self.assertEqual(engine, ["olivares_engine_cmd_t"])
        self.assertEqual(tool, ["olivares_cmd_t"])
        self.assertEqual(manifest_failures(*repository()), [])
        atoms = {a[1:5] for a in compare_rules.row_atoms(rows) if a[0] == "allow"}
        for target in (engine[0], "olivares_gitpub_t", "olivares_git_import_t", "olivares_checkpoint_git_t",
                       "olivares_pgbackup_t"):
            for source in ("olivares_tool_t", tool[0]):
                self.assertNotIn((source, target, "file", "read"), atoms)
                self.assertNotIn((source, target, "dir", "search"), atoms)
        self.assertIn(("olivares_tool_t", tool[0], "file", "read"), atoms)
        self.assertIn((tool[0], "olivares_t", "fifo_file", "write"), atoms)
        self.assertIn(("olivares_t", engine[0], "process", "signal"), atoms)
        self.assertIn(("olivares_t", tool[0], "process", "signal"), atoms)
        self.assertIn(("olivares_t", tool[0], "process", "sigkill"), atoms)

    def test_every_entry_is_held_or_refused_by_the_tables(self):
        self.assertEqual(manifest_failures(*repository()), [])

    def test_each_grant_fails_without_each_of_its_rows(self):
        manifest, rows, denied = repository()
        for m in (m for m in manifest if m["kind"] == "grant"):
            for rid in m["rows"].split(";"):
                with self.subTest(entry=m["id"], row=rid):
                    failures = manifest_failures([m], [r for r in rows if r["id"] != rid], denied)
                    self.assertTrue(failures)

    def test_a_row_granting_a_denied_access_fails(self):
        manifest, rows, denied = repository()
        deny = next(m for m in manifest if m["kind"] == "deny")
        extra = dict(rows[0], id="X-01", kind="allow", source=deny["domain"], target=deny["expected_label"],
                     condition="", via="")
        extra["class"], extra["perms"] = deny["class"], deny["perms"]
        self.assertIn(f"{deny['id']}: row X-01 grants what {deny['rows']} denies",
                      manifest_failures([deny], rows + [extra], denied))

    def test_first_boot_reads_cloud_init_and_userdb_state_and_executes_neither(self):
        manifest, _, _ = repository()
        paths = {(m["path"], m["kind"]) for m in manifest if m["domain"] == "olivares_firstboot_t"}
        for path in ("/usr/bin/cloud-init", "/var/lib/cloud/data/status.json", "/var/lib/cloud/data/result.json",
                     "/etc/cloud/cloud-init.disabled", "/run/cloud-init/disabled", "/proc/cmdline",
                     "/etc/userdb/olivares.user", "/run/userdb/olivares.user", "/run/host/userdb/olivares.user",
                     "/usr/lib/userdb/olivares.user"):
            with self.subTest(path=path):
                self.assertIn((path, "grant"), paths)
        self.assertIn(("/usr/bin/cloud-init", "deny"), paths)
        self.assertIn(("/usr/bin/id", "deny"), paths)

    def test_first_boot_stats_every_cloud_init_unit_link_it_names(self):
        """A local host owner refuses cloud-init when a link of cloudInitUnitLinks (adapters.go) exists. First boot
        stats each one without following it; a link the policy does not let it stat reads as "cannot be read", which
        would refuse every local install under enforcing."""
        with open(os.path.join(TREE, "appliance", "layer", "base", "adapters.go"), encoding="utf-8") as f:
            block = re.search(r"var cloudInitUnitLinks = \[\]string\{(.*?)\n\}", f.read(), re.S)
        self.assertIsNotNone(block, "adapters.go names no cloudInitUnitLinks")
        links = re.findall(r'"([^"]+)"', block.group(1))
        self.assertTrue(links, "cloudInitUnitLinks is empty")
        manifest, _, _ = repository()
        held = {(m["path"], m["class"], m["perms"]) for m in manifest
                if m["domain"] == "olivares_firstboot_t" and m["kind"] == "grant"}
        for link in links:
            with self.subTest(link=link):
                self.assertIn((link, "lnk_file", "getattr"), held)
                self.assertIn((os.path.dirname(link), "dir", "search"), held)

    def test_first_boot_may_run_every_program_the_guestinfo_carrier_asks(self):
        """The guestinfo carrier reads a runner error as "no VMware tools here" (sources.go), so a program it asks
        that first boot's domain cannot execute makes the carrier silently absent on VMware under enforcing."""
        with open(os.path.join(TREE, "appliance", "answers", "carriers", "sources.go"), encoding="utf-8") as f:
            asked = re.findall(r'c\.Run\(ctx, "([^"]+)"', f.read())
        self.assertTrue(asked, "sources.go names no program the guestinfo carrier runs")
        manifest, _, _ = repository()
        runs = {m["path"] for m in manifest if (m["domain"], m["class"], m["kind"]) == ("olivares_firstboot_t", "file", "grant")
                and {"execute", "execute_no_trans"} <= set(m["perms"].split())}
        for name in asked:
            with self.subTest(program=name):
                self.assertIn("/usr/bin/" + name, runs)

    def test_first_boot_writes_cockpits_certificate_and_cannot_start_stop_or_enable_firewalld(self):
        """The product's pair for Cockpit is written into /etc/cockpit/ws-certs.d (cert_t), and the firewall stage
        asks systemctl about firewalld.service and sends its port changes to the firewalld bus destination.
        First boot gains no Cockpit domain or file type, no write of cert_t
        beyond the pair's own operations, and no start, stop or enable of firewalld; it no longer makes the Appliance
        Console's key."""
        _, rows, _ = repository()
        held = {}
        for r in rows:
            if r["kind"] == "allow" and r["source"] == "olivares_firstboot_t":
                held.setdefault((r["target"], r["class"]), set()).update(r["perms"].split())
        self.assertEqual(held.get(("cert_t", "dir")),
                         {"add_name", "getattr", "open", "read", "remove_name", "search", "write"})
        self.assertEqual(held.get(("cert_t", "file")),
                         {"create", "getattr", "link", "open", "read", "rename", "setattr", "unlink", "write"})
        self.assertEqual(held.get(("firewalld_unit_file_t", "service")), {"status"})
        self.assertEqual(held.get(("firewalld_unit_file_t", "file")), {"getattr"})
        self.assertEqual({target: perms for target, perms in held.items()
                          if target[0].startswith(("cockpit", "firewalld_"))},
                         {("firewalld_unit_file_t", "service"): {"status"},
                          ("firewalld_unit_file_t", "file"): {"getattr"}, ("firewalld_t", "dbus"): {"send_msg"}})
        self.assertNotIn(("olivares_portal_key_t", "file"), held)
        self.assertFalse([r["id"] for r in rows if r["kind"] == "type_transition" and r["source"] == "olivares_firstboot_t"
                          and r["perms"].split(" ", 1)[0] == "olivares_portal_key_t"])
        self.assertFalse([r["id"] for r in rows if r["source"] == "olivares_firstboot_t" and r["target"] == "cert_t"
                          and r["class"] not in ("dir", "file")])

    def test_first_boot_flushes_each_directory_it_puts_a_secret_in(self):
        """core/secure (durable.go) opens the directory of a secret it has put in place and flushes it, so the name
        survives a power cut, and its callers stop on an error. Without open and read there, first boot stores the
        hash of the setup token, fails, and never delivers the token itself."""
        manifest, rows, denied = repository()
        for label, entry in (("olivares_var_lib_t", "M-331"), ("cert_t", "M-696")):
            with self.subTest(directory=label):
                held = {p for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["condition"]) ==
                        ("allow", "olivares_firstboot_t", label, "dir", "") for p in r["perms"].split()}
                self.assertLessEqual({"add_name", "open", "read", "write"}, held)
                needs = [m for m in manifest if m["id"] == entry]
                self.assertEqual([m["path"] for m in needs if {"open", "read"} <= set(m["perms"].split())],
                                 [m["path"] for m in needs])
                self.assertEqual(manifest_failures(needs, rows, denied), [])

    def test_first_boot_links_the_two_files_it_creates_once_and_no_other(self):
        """core/secure (durable.go createFile) gives a file its first content with a hard link, so it never replaces one.
        First boot writes two files that way: the setup token's hash and Cockpit's first certificate. Refused, the link
        falls back to a rename and leaves a denial at the first start. Nothing else first boot writes is linked."""
        manifest, rows, denied = repository()
        written = {"create", "getattr", "link", "open", "read", "rename", "setattr", "unlink", "write"}
        for rid, label, entry in (("FBOOT-95", "olivares_setup_token_t", "M-332"), ("FBOOT-111", "cert_t", "M-695")):
            with self.subTest(row=rid):
                row = next(r for r in rows if r["id"] == rid)
                self.assertEqual((row["kind"], row["source"], row["target"], row["class"], row["condition"]),
                                 ("allow", "olivares_firstboot_t", label, "file", ""))
                self.assertEqual(set(row["perms"].split()), written)
                needs = [m for m in manifest if m["id"] == entry]
                self.assertEqual([set(m["perms"].split()) for m in needs], [written])
                self.assertEqual(manifest_failures(needs, rows, denied), [])
                without = [dict(r, perms=" ".join(sorted(written - {"link"}))) if r["id"] == rid else r for r in rows]
                self.assertTrue(manifest_failures(needs, without, denied))
        self.assertEqual(sorted(r["id"] for r in rows if r["kind"] == "allow" and r["source"] == "olivares_firstboot_t"
                                and "link" in r["perms"].split()), ["FBOOT-111", "FBOOT-95"])

    def test_the_engine_locks_its_data_directory_while_it_replaces_a_key(self):
        """core/secure (lockdir_unix.go) locks the directory of an unusable key while it is replaced, so two starts do it
        one after the other. A refused lock is no error there: the engine would go on without it."""
        manifest, rows, denied = repository()
        needs = [m for m in manifest if m["domain"] == "olivares_t" and m["path"] == "/var/lib/olivares"
                 and m["class"] == "dir" and "lock" in m["perms"].split()]
        self.assertEqual([m["rows"] for m in needs], ["PROD-11"])
        self.assertEqual(manifest_failures(needs, rows, denied), [])

    def test_without_its_rows_cockpits_certificate_entries_fail(self):
        manifest, rows, denied = repository()
        entries = [m for m in manifest if m["path"].startswith("/etc/cockpit/ws-certs.d") and m["domain"] == "olivares_firstboot_t"]
        self.assertEqual(sorted({m["rows"] for m in entries}), ["FBOOT-110", "FBOOT-111"])
        self.assertEqual(manifest_failures(entries, rows, denied), [])
        for rid in ("FBOOT-110", "FBOOT-111"):
            with self.subTest(row=rid):
                self.assertTrue(manifest_failures(entries, [r for r in rows if r["id"] != rid], denied))

    def test_the_setup_token_on_the_login_screen_is_first_boots_to_write_and_agettys_to_read(self):
        """/run/olivares-console has its own type; first boot's console-setup writes it, PID 1 creates it,
        agetty reads it, and no other domain holds anything on it."""
        _, rows, _ = repository()
        held = {}
        for r in rows:
            if r["kind"] == "allow" and r["target"] == "olivares_console_run_t":
                held.setdefault((r["source"], r["class"]), set()).update(r["perms"].split())
        self.assertEqual(held, {
            ("olivares_firstboot_t", "dir"): {"add_name", "getattr", "open", "read", "remove_name", "search", "write"},
            ("olivares_firstboot_t", "file"): {"create", "getattr", "open", "read", "rename", "setattr", "unlink", "write"},
            ("init_t", "dir"): {"create", "getattr", "mounton", "search", "setattr", "watch"},
            ("init_t", "file"): {"getattr"},
            ("getty_t", "dir"): {"getattr", "search"},
            ("getty_t", "file"): {"getattr", "open", "read"},
        })
        manifest, rows, denied = repository()
        entries = [m for m in manifest if m["expected_label"] == "olivares_console_run_t"]
        self.assertEqual(manifest_failures(entries, rows, denied), [])
        self.assertTrue(manifest_failures(entries, [r for r in rows if r["id"] != "FBOOT-119"], denied))

    def test_the_host_admin_helper_writes_only_its_marker_and_reaches_accounts_through_the_distributions_domains(self):
        """The one-shot host-administrator helper (olivares_host_admin_t) writes no account database, home or
        other /etc file itself: useradd_t and passwd_t do, entered through the distribution's interfaces. The only file it
        creates is the closing marker, which nothing in the module removes; the engine only stats the marker and owns the
        spool with PID 1; nobody else holds anything on the spool or the marker."""
        _, rows, _ = repository()
        helper = "olivares_host_admin_t"
        held = {}
        for r in rows:
            if r["kind"] == "allow" and r["source"] == helper:
                held.setdefault((r["target"], r["class"]), set()).update(r["perms"].split())
        writes = {"write", "create", "append", "unlink", "rename", "add_name", "remove_name", "setattr", "link", "rmdir"}
        written = {key: perms & writes for key, perms in held.items() if perms & writes}
        self.assertEqual(written, {
            ("olivares_host_admin_run_t", "dir"): {"remove_name", "write"},
            ("olivares_host_admin_run_t", "file"): {"unlink"},
            ("olivares_appliance_etc_t", "dir"): {"add_name", "write"},
            ("olivares_host_admin_closed_t", "file"): {"create", "write"},
        })
        self.assertEqual(sorted(r["perms"] for r in rows if r["kind"] == "interface" and r["source"] == helper),
                         ["usermanage_domtrans_passwd", "usermanage_domtrans_useradd"])
        self.assertEqual([(r["target"], r["class"], r["perms"]) for r in rows
                          if r["kind"] == "type_transition" and r["source"] == helper],
                         [("olivares_appliance_etc_t", "file", 'olivares_host_admin_closed_t "host-admin.closed"')])
        # chpasswd's own check of the context that ran it (shadow-utils check_selinux_permit): passwd alone, never
        # chfn, chsh or rootok. Without it chpasswd exits 1 and the helper takes the account back (502 on the image).
        self.assertEqual(held.get((helper, "passwd")), {"passwd"})
        self.assertEqual({k for k in held if k[1] == "passwd"}, {(helper, "passwd")})
        for key in (("shadow_t", "file"), ("passwd_file_t", "file"), ("etc_t", "file"), ("user_home_dir_t", "dir"),
                    ("olivares_appliance_etc_t", "file")):
            self.assertFalse(held.get(key, set()) & writes, key)
        holders = {(r["source"], r["target"]) for r in rows if r["kind"] == "allow"
                   and r["target"] in ("olivares_host_admin_run_t", "olivares_host_admin_closed_t")}
        self.assertEqual(holders, {(helper, "olivares_host_admin_run_t"), (helper, "olivares_host_admin_closed_t"),
                                   ("olivares_t", "olivares_host_admin_run_t"), ("olivares_t", "olivares_host_admin_closed_t"),
                                   ("olivares_firstboot_t", "olivares_host_admin_closed_t"),
                                   ("init_t", "olivares_host_admin_run_t"), ("init_t", "olivares_host_admin_closed_t")})
        self.assertEqual({p for r in rows if r["kind"] == "allow" and (r["source"], r["target"]) ==
                          ("olivares_t", "olivares_host_admin_closed_t") for p in r["perms"].split()}, {"getattr"})
        self.assertEqual({p for r in rows if r["kind"] == "allow" and (r["source"], r["target"]) ==
                          ("olivares_firstboot_t", "olivares_host_admin_closed_t") for p in r["perms"].split()}, {"getattr"})
        manifest, rows, denied = repository()
        entries = [m for m in manifest if helper in (m["domain"],) or m["expected_label"].startswith("olivares_host_admin")]
        self.assertGreaterEqual(len(entries), 20)
        self.assertEqual(manifest_failures(entries, rows, denied), [])
        for rid in ("HADM-14", "HADM-22", "HADM-23", "HADM-26", "HADM-31"):
            with self.subTest(row=rid):
                self.assertTrue(manifest_failures(entries, [r for r in rows if r["id"] != rid], denied))
        widened = rows + [{"id": "X", "kind": "allow", "source": "olivares_t", "target": "olivares_host_admin_closed_t",
                           "class": "file", "perms": "unlink", "condition": "", "via": "", "rationale": ""}]
        self.assertTrue(manifest_failures(entries, widened, denied), "the engine could reopen the path")

    def test_the_host_admin_helper_holds_nothing_on_homes_and_no_host_user_helper_row_survives(self):
        """useradd, in useradd_t, makes the new home: the host-administrator helper holds nothing on /home or a home,
        so it can change no one's home owner or mode. The rows the earlier host-user helper held to chown and chmod
        every home (the SYS rows) are gone, and no row still cites one as its reason."""
        _, rows, _ = repository()
        helper = "olivares_host_admin_t"
        self.assertEqual([r["id"] for r in rows if r["source"] == helper
                          and r["target"] in ("home_root_t", "user_home_dir_t")], [])
        self.assertEqual([r["id"] for r in rows if r["id"].startswith("SYS-")], [])
        self.assertEqual([r["id"] for r in rows if re.search(r"\bSYS-\d+", r["rationale"])], [])

    def test_the_engine_reads_the_network_folder_units_a_backup_carries(self):
        # A backup carries the network folders' units from /etc/systemd/system (netfolder.Host.Folders lists
        # the directory and reads each automount and its mount); the engine reads them and changes none, and the
        # folders' SMB credential files stay closed to it.
        manifest, rows, denied = repository()
        engine = [m for m in manifest if m["domain"] == "olivares_t" and m["expected_label"] == "systemd_unit_file_t"]
        grants = {(m["class"], p) for m in engine if m["kind"] == "grant" for p in m["perms"].split()}
        self.assertLessEqual({("dir", "search"), ("dir", "open"), ("dir", "read"), ("file", "open"), ("file", "read")},
                             grants)
        self.assertEqual(manifest_failures(engine, rows, denied), [])
        held = {(r["class"], p) for r in rows if (r["kind"], r["source"], r["target"]) ==
                ("allow", "olivares_t", "systemd_unit_file_t") for p in r["perms"].split()}
        self.assertEqual({p for c, p in held if c in ("dir", "file")} - {"getattr", "open", "read", "search"}, set())
        cred = [m for m in manifest if m["domain"] == "olivares_t" and m["path"].startswith("/etc/olivares/netfolders")]
        self.assertEqual([(m["kind"], m["expected_label"], m["class"], m["perms"]) for m in cred],
                         [("deny", "olivares_netfolder_cred_t", "file", "read"),
                          ("deny", "olivares_netfolder_cred_t", "dir", "search")])
        self.assertEqual(manifest_failures(cred, rows, denied), [])

    def test_the_engine_reads_what_setup_writes_and_reaches_its_postgresql(self):
        # olivares setup (postgres-prod) writes the engine's DSNs as file: references in /etc/olivares/secrets and asks
        # for the operator's TLS pair and audit key, which the docs keep in /etc/olivares: the engine searches the folder
        # and reads those files, and the network folders' credentials there keep a type of their own that it cannot
        # reach. On PostgreSQL it connects to the server by TCP (local or remote) or by its local socket.
        manifest, rows, denied = repository()
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        labels = {c["path"]: c["type"] for c in contexts}
        self.assertEqual(labels.get("/etc/olivares(/.*)?"), "olivares_etc_t")
        self.assertEqual(labels.get("/etc/olivares/netfolders(/.*)?"), "olivares_netfolder_cred_t")
        held = {(r["target"], r["class"], p) for r in rows if (r["kind"], r["source"], r["condition"]) ==
                ("allow", "olivares_t", "") for p in r["perms"].split()}
        self.assertLessEqual({("olivares_etc_t", "dir", "search"), ("olivares_etc_t", "file", "open"),
                              ("olivares_etc_t", "file", "read"),
                              ("postgresql_port_t", "tcp_socket", "name_connect"),
                              ("postgresql_var_run_t", "dir", "search"), ("postgresql_var_run_t", "sock_file", "write"),
                              ("postgresql_t", "unix_stream_socket", "connectto")}, held)
        # Reading is all: no write in the configuration, nothing on the credentials' type.
        self.assertEqual({(t, c, p) for t, c, p in held if t == "olivares_etc_t"} -
                         {("olivares_etc_t", "dir", "getattr"), ("olivares_etc_t", "dir", "search"),
                          ("olivares_etc_t", "file", "getattr"), ("olivares_etc_t", "file", "open"),
                          ("olivares_etc_t", "file", "read")}, set())
        self.assertEqual([r["id"] for r in rows if r["target"] == "olivares_netfolder_cred_t" and r["source"] == "olivares_t"], [])
        entries = [m for m in manifest if m["domain"] == "olivares_t" and (m["path"].startswith("/etc/olivares") or
                   m["expected_label"].startswith("postgresql_"))]
        self.assertGreaterEqual(len(entries), 8)
        self.assertEqual(manifest_failures(entries, rows, denied), [])

    def test_the_engine_reaches_an_endpoint_on_any_port_the_network_gives_it(self):
        # The network is the organisation's (its router, firewall and DNS decide which addresses a server reaches), so
        # the module does not pick the engine's outbound ports: a provider, an MCP server, a directory or a database the
        # administrator names is reached on its own port, here a model server on tcp 18090 on the LAN. The person's
        # terminal reaches that network on any port less the Server's own (ROUTE-19, test_terminal), and the engine
        # still binds only its own ports.
        manifest, rows, denied = repository()
        engine = [r["id"] for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["condition"]) ==
                  ("allow", "olivares_t", "port_type", "tcp_socket", "") and r["perms"].split() == ["name_connect"]]
        self.assertEqual(len(engine), 1, engine)
        self.assertEqual([d["id"] for d in denied if (d["source"], d["class"]) == ("olivares_t", "tcp_socket") and
                          "name_connect" in d["perm"].split()], [])
        self.assertEqual([r["id"] for r in rows if r["source"] == "olivares_t" and r["target"] == "port_type" and
                          r["class"] == "tcp_socket" and set(r["perms"].split()) - {"name_connect"}], [])
        for deny in ("N-ENGINE-BIND-UNRESERVED", "N-ENGINE-BIND-OTHER"):
            with self.subTest(still_denied=deny):
                self.assertIn(deny, {d["id"] for d in denied})
        entries = [m for m in manifest if m["domain"] == "olivares_t" and m["expected_label"] == "port_type"]
        self.assertEqual([(m["kind"], m["class"], m["perms"]) for m in entries], [("grant", "tcp_socket", "name_connect")])
        self.assertEqual(manifest_failures(entries, rows, denied), [])
        # The base policy's attribute is required as one, never as a type.
        with open(os.path.join(HERE, "olivares.te"), encoding="utf-8") as f:
            te = f.read()
        self.assertIn("\tattribute port_type;", te)
        self.assertNotIn("\ttype port_type;", te)
        self.assertIn("allow olivares_t port_type:tcp_socket name_connect;", te)

    def test_the_engines_postgresql_backup_runs_pg_dump_on_descriptors_the_engine_opened(self):
        # The engine's scheduled backup on PostgreSQL runs pg_dump, and checks the dump with pg_restore, in a domain of
        # their own, olivares_pgbackup_t (runPgClient), never in olivares_engine_cmd_t, which runs a session's Git and
        # MCP servers. The engine opens the dump's file in backups/ and hands it as pg_dump's standard output (and as
        # pg_restore's standard input for its check): that domain reads and writes those descriptors, never opens a file
        # of the backups' type and never searches the folder, and reaches the database as the engine does (by TCP or the
        # local socket). The engine command domain reaches neither the dump nor the database.
        manifest, rows, denied = repository()
        held = {(r["target"], r["class"], p) for r in rows if (r["kind"], r["source"], r["condition"]) ==
                ("allow", "olivares_pgbackup_t", "") for p in r["perms"].split()}
        self.assertLessEqual({("olivares_backups_t", "file", "getattr"), ("olivares_backups_t", "file", "read"),
                              ("olivares_backups_t", "file", "write"),
                              ("postgresql_port_t", "tcp_socket", "name_connect"),
                              ("postgresql_var_run_t", "dir", "search"), ("postgresql_var_run_t", "sock_file", "write"),
                              ("postgresql_t", "unix_stream_socket", "connectto")}, held)
        self.assertEqual({(c, p) for t, c, p in held if t == "olivares_backups_t"},
                         {("file", "append"), ("file", "getattr"), ("file", "read"), ("file", "write")})
        command = {(r["target"], r["class"]) for r in rows if (r["kind"], r["source"]) == ("allow", "olivares_engine_cmd_t")}
        self.assertEqual({t for t, c in command if t == "olivares_backups_t" or t.startswith("postgresql_")}, set())
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in denied}
        for source in ("olivares_engine_cmd_t", "olivares_pgbackup_t"):
            self.assertIn((source, "olivares_backups_t", "file", "open"), refused)
            self.assertIn((source, "olivares_backups_t", "dir", "search"), refused)
        self.assertIn(("olivares_engine_cmd_t", "postgresql_port_t", "tcp_socket", "name_connect"), refused)
        # The backup trees' child still writes its sealed tree into the engine's file in backups/.
        self.assertTrue(any((r["kind"], r["source"], r["target"], r["class"]) == ("allow", "olivares_dr_t", "olivares_backups_t", "file")
                            and {"getattr", "write"} <= set(r["perms"].split()) for r in rows))
        entries = [m for m in manifest if m["domain"] == "olivares_pgbackup_t" and
                   (m["expected_label"] == "olivares_backups_t" or m["expected_label"].startswith("postgresql_"))]
        self.assertGreaterEqual(len(entries), 7)
        self.assertEqual(manifest_failures(entries, rows, denied), [])

    def test_the_engines_pg_dump_reaches_its_server_as_a_client_and_never_through_kerberos(self):
        # pg_dump (libpq), in the PostgreSQL client programs' domain, opens its own connection: a TCP socket with its
        # options, the system resolver (/etc/hosts and resolv.conf, a route netlink socket for the address families, a
        # UDP socket connected to each address to order them) and OpenSSL's configuration in /etc/pki. Measured with the
        # engine command domain permissive for one scheduled backup on AlmaLinux 10.2, when pg_dump ran there. GSSAPI
        # encryption is not asked for, as the engine's own connection does not ask for it, so libpq reads no Kerberos
        # configuration and never reaches the KCM socket.
        manifest, rows, denied = repository()
        held = {(r["target"], r["class"], p) for r in rows if (r["kind"], r["source"], r["condition"]) ==
                ("allow", "olivares_pgbackup_t", "") for p in r["perms"].split()}
        me = "olivares_pgbackup_t"
        measured = {(me, "tcp_socket", p) for p in ("connect", "create", "getattr", "getopt", "setopt")}
        measured |= {(me, "udp_socket", p) for p in ("connect", "create", "getattr")}
        measured |= {(me, "netlink_route_socket", p) for p in ("bind", "create", "getattr", "nlmsg_read")}
        measured |= {("net_conf_t", "file", p) for p in ("getattr", "open", "read")}
        measured |= {("cert_t", "dir", p) for p in ("getattr", "open", "read", "search")}
        measured |= {("cert_t", "file", p) for p in ("getattr", "open", "read")}
        measured |= {("olivares_backups_t", "file", "append"), ("olivares_t", "fifo_file", "append")}
        self.assertEqual(measured - held, set())
        for target in ("krb5_conf_t", "krb5_keytab_t", "sssd_var_run_t", "sssd_t"):
            with self.subTest(never=target):
                self.assertEqual([r["id"] for r in rows if r["source"] == me and r["target"] == target], [])
        refused = {(d["source"], d["target"], d["class"], d["perm"]) for d in denied}
        self.assertIn((me, "krb5_conf_t", "file", "read"), refused)
        self.assertIn((me, "sssd_t", "unix_stream_socket", "connectto"), refused)
        entries = [m for m in manifest if m["domain"] == me and m["expected_label"] in (me, "net_conf_t", "cert_t")]
        self.assertGreaterEqual(len(entries), 6)
        self.assertEqual(manifest_failures(entries, rows, denied), [])

    def test_the_repair_console_has_no_domain_row_grant_or_denial(self):
        # tty1 is the distribution's login: the repair console's domain, its helper calls, its gates' locks, the
        # distribution PAM interfaces only it called and the denials that fenced it are gone with the console.
        manifest, rows, denied = repository()
        named = [m["id"] for m in manifest if "olivares_repair_console" in " ".join(m.values())]
        named += [r["id"] for r in rows if "olivares_repair_console" in " ".join(r.values())]
        named += [d["id"] for d in denied if "olivares_repair_console" in " ".join(d.values())]
        self.assertEqual(named, [])
        for table in ("contexts.tsv", "interface-rules.tsv"):
            with open(os.path.join(HERE, table), encoding="utf-8") as handle:
                self.assertIsNone(re.search(r"repair[ _-]console", handle.read(), re.I), table)
        self.assertEqual([i for i in generate.INTERFACES if "olivares_repair_console_t" in i], [])

    def test_the_program_search_matches_names_at_any_depth_and_fails_on_a_bad_root(self):
        """A file or directory whose name starts with the program is found at any depth; the same name under .git or
        node_modules, at any depth, is not; a root it cannot read raises instead of answering empty."""
        with tempfile.TemporaryDirectory() as root:
            found_paths = ("cmd/olivares-snapshotcore/main.go", "appliance/layer/olivares-snapshotcore",
                           "internal/a/b/olivares-snapshotcore-v2/main.go", "bin/olivares-snapshotcore.service")
            ignored = ("node_modules/olivares-snapshotcore/index.js", "web/node_modules/olivares-snapshotcore/index.js",
                       ".git/olivares-snapshotcore", "a/.git/olivares-snapshotcore", "cmd/other/main.go",
                       "cmd/x-olivares-snapshotcore")
            for path in found_paths + ignored:
                os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
                open(os.path.join(root, path), "w").close()
            found = [os.path.relpath(p, root) for p in named_like(root, "olivares-snapshotcore")]
            self.assertEqual(found, ["appliance/layer/olivares-snapshotcore", "bin/olivares-snapshotcore.service",
                                     "cmd/olivares-snapshotcore", "internal/a/b/olivares-snapshotcore-v2"])
            with self.assertRaises(OSError):
                named_like(os.path.join(root, "missing"), "olivares-snapshotcore")

    def test_every_go_domain_holds_what_the_runtime_reads_at_start(self):
        """The Go runtime reads its cgroup limits and the huge page size before main, in whatever domain the program
        runs. Each domain with an entry point holds exactly those two reads, with a manifest entry each, or is named
        here."""
        manifest, rows, _ = repository()
        not_go = {"olivares_snapshotcore_t": "olivares-snapshotcore"}
        self.assertTrue(os.path.samefile(os.path.join(TREE, "appliance", "selinux"), HERE),
                        f"{TREE} is not the tree root, so an empty answer below would prove nothing")
        for domain, program in not_go.items():
            found = named_like(TREE, program)
            self.assertEqual(found, [], f"{program} is in the tree now: measure its start and drop {domain} from not_go")
        wanted = (("/sys/fs/cgroup", "cgroup_t", "dir", {"search"}),
                  ("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size", "sysfs_t", "file", {"open", "read"}))
        # The generic-entry domains run generic programs (bash, git), and olivares_documents_t runs the packaged
        # CPython interpreter; none of them is a Go program of this tree.
        domains = sorted({r["source"] for r in rows if "entrypoint" in r["perms"].split()} - set(not_go) -
                         set(generate.GENERIC_DOMAINS) - {generate.DOCUMENTS_DOMAIN})
        self.assertGreaterEqual(len(domains), 7)
        for domain in domains:
            for path, label, cls, perms in wanted:
                with self.subTest(domain=domain, path=path):
                    held = {p for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["condition"]) ==
                            ("allow", domain, label, cls, "") for p in r["perms"].split()}
                    self.assertEqual(perms, held)
                    self.assertTrue(any((m["domain"], m["path"], m["expected_label"], m["class"], m["kind"]) ==
                                        (domain, path, label, cls, "grant") and perms <= set(m["perms"].split())
                                        for m in manifest))

    def test_the_go_domains_outside_a_helper_slice_read_their_cpu_limit(self):
        """On the image the system slice enables the cpu controller, so a unit directly in it, or a login session,
        has a cpu.max the Go runtime reads once it may search the cgroup tree; a helper instance sits in its template's
        slice, which has none. Measured on the image's guest, unit by unit: only these domains showed the denial, so
        only these hold the read and no other domain may."""
        manifest, rows, _ = repository()
        # An installed tool runs in olivares.service's own cgroup, and its runtime also stats cgroup.controllers
        # (measured on the image with the domain permissive, 2026-10-23). The PEP hook client runs there too, as the
        # tool's child (cpu.max read by comm=olivares on candidate rc16, 2026-10-25).
        # The backup trees' child is the engine's child, in olivares.service's cgroup too.
        system_slice = {"olivares_firstboot_t",
                        "olivares_t", "olivares_tool_t",
                        "olivares_hook_t", "olivares_container_hook_t", "olivares_container_relay_t",
                        "olivares_host_admin_t", "olivares_dr_t",
                        # The console port helper runs in olivares-console-port.service's cgroup.
                        "olivares_port_label_t",
                        # A person's terminal: its git is the Git guard, the engine's own program, whose runtime
                        # searched the cgroup tree on AlmaLinux 10 enforcing (comm=git, 2026-12-17).
                        "olivares_terminal_t",
                        # The generic programs the engine runs, a local MCP server among them, and those a tool runs:
                        # Node.js and uv read their memory and CPU limits (AlmaLinux 10.2 enforcing, 2026-12-23).
                        "olivares_engine_cmd_t", "olivares_cmd_t"}
        measured = dict.fromkeys(("olivares_tool_t", "olivares_engine_cmd_t", "olivares_cmd_t"), {"getattr", "open", "read"})
        entry = {r["source"] for r in rows if "entrypoint" in r["perms"].split()}
        self.assertLessEqual(system_slice, entry)
        holders = {r["source"] for r in rows if r["kind"] == "allow" and r["target"] == "cgroup_t" and r["class"] == "file"}
        self.assertEqual(holders, system_slice)
        for domain in sorted(system_slice):
            with self.subTest(domain=domain):
                held = {p for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["condition"]) ==
                        ("allow", domain, "cgroup_t", "file", "") for p in r["perms"].split()}
                self.assertEqual(measured.get(domain, {"open", "read"}), held)
                self.assertTrue(any((m["domain"], m["expected_label"], m["class"], m["kind"]) ==
                                    (domain, "cgroup_t", "file", "grant") and m["path"].endswith("/cpu.max") and
                                    {"open", "read"} <= set(m["perms"].split()) for m in manifest))


    def test_each_folder_the_engine_creates_gets_its_label_at_creation(self):
        """restorecon and the creation transition must agree: a folder the engine creates under its data directory
        gets, by name, the label its file context gives it, and a directory it creates in /tmp gets the engine's
        scratch type, which no rule lets an installed tool reach."""
        _, rows, _ = repository()
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        named = {("olivares_var_lib_t", "tools"): "olivares_tool_exec_t",
                 ("olivares_var_lib_t", "accounts"): "olivares_tool_home_t",
                 # The other homes an installed tool keeps its login and state in under the data directory: a
                 # person's own login made through the product (<data>/tool-logins/<tenant>/<driver>), the HOME of
                 # a profile on the server's own login (<data>/profile-homes/<ref>), and the server's own login in
                 # the engine user's home, which is the data directory itself: each driver's configuration folder
                 # (core/driverfacts ConfigDir) and OpenCode's XDG folders, which the sign-in prepares
                 # (cmd/olivares/internal/agenttoolsapi/signin.go). The engine's own state stays C24's.
                 # Each of these two folders, and the sessions' private HOMEs' below, has a type of its own, which no
                 # person's program may search: a tool reaches its own home there only through the engine's cover of
                 # the folder (test_homes_folders); each home in it is made with the type of the homes (the unnamed
                 # transitions below, homes_folders).
                 ("olivares_var_lib_t", "tool-logins"): "olivares_tool_homes_t",
                 ("olivares_var_lib_t", "profile-homes"): "olivares_tool_homes_t",
                 # The folder of a fleet node's run homes (C165, C168).
                 ("olivares_var_lib_t", "runtime-homes"): "olivares_tool_homes_t",
                 ("olivares_var_lib_t", ".claude"): "olivares_tool_home_t",
                 ("olivares_var_lib_t", ".codex"): "olivares_tool_home_t",
                 ("olivares_var_lib_t", ".grok"): "olivares_tool_home_t",
                 ("olivares_var_lib_t", ".gemini"): "olivares_tool_home_t",
                 ("olivares_var_lib_t", ".cursor"): "olivares_tool_home_t",
                 ("olivares_var_lib_t", "opencode"): "olivares_tool_home_t",
                 # The engine's own backups (backup-and-restore: backups/ in the data directory) hold sealed bundles, as
                 # the backup disk does: they take its type, so the dump the engine hands pg_dump is not data it owns.
                 ("olivares_var_lib_t", "backups"): "olivares_backups_t",
                 ("olivares_var_lib_t", "session-workspaces"): "olivares_workspace_t",
                 ("olivares_var_lib_t", "session-worktrees"): "olivares_workspace_t",
                 # The engine's git repositories of a session's turns and a session's private HOME.
                 ("olivares_var_lib_t", "session-checkpoints"): "olivares_checkpoint_t",
                 ("olivares_var_lib_t", "session-skill-homes"): "olivares_skill_homes_t",
                 # The two folders of a session's private HOME the tool writes (session_skills.go): an account home's
                 # type, as its caches have there (test_session_paths).
                 ("olivares_skill_home_t", ".cache"): "olivares_tool_home_t",
                 ("olivares_skill_home_t", ".local"): "olivares_tool_home_t",
                 ("olivares_var_lib_t", "workspaces"): "olivares_workspace_t",
                 # The people's own folders, «My files» (modules/sessions/personal_folder.go), registered folders too.
                 ("olivares_var_lib_t", "files"): "olivares_workspace_t",
                 ("olivares_var_lib_t", "tool-tmp"): "olivares_tmp_t",
                 # The folders of the llama.cpp and the vLLM the engine runs, below model-servers/ (C177).
                 ("olivares_var_lib_t", "llama-cpp"): "olivares_model_server_var_lib_t",
                 ("olivares_var_lib_t", "vllm"): "olivares_model_server_var_lib_t",
                 ("olivares_var_lib_t", "public"): "olivares_engine_public_t",
                 ("olivares_tool_exec_t", ".probe"): "olivares_tool_home_t",
                 # The version probe's TMPDIR (.probe/tmp) has a session TMPDIR's type: Bun maps the library it
                 # unpacks there.
                 ("olivares_tool_home_t", "tmp"): "olivares_tmp_t",
                 ("olivares_tool_exec_t", ".ripgrep"): "olivares_tool_rg_exec_t",
                 ("olivares_var_lib_t", "run"): "olivares_run_t",
                 ("olivares_var_lib_t", "gitpublish"): "olivares_gitpublish_t",
                 ("olivares_var_lib_t", "imports"): "olivares_skills_import_t",
                 # A person's terminal home: its own types below the accounts root (test_terminal).
                 ("olivares_tool_home_t", ".persons"): "olivares_person_dir_t",
                 # Sibling root holding each person's accepted Git repositories (C170).
                 ("olivares_tool_home_t", ".git-trust"): "olivares_person_dir_t",
                 ("olivares_person_dir_t", "home"): "olivares_person_home_t",
                 ("olivares_person_dir_t", "own-logins"): "olivares_person_launcher_t",
                 # A launcher's own homes on a shared provider profile, beside the person's terminal home: their own
                 # type, where the tool keeps its state (C153).
                 ("olivares_person_dir_t", "profile-homes"): "olivares_person_tool_home_t",
                 # A person's accepted Git repositories folder, beside the person's terminal home (C169).
                 ("olivares_person_dir_t", "git-trust"): "olivares_person_git_trust_t",
                 # The persons folder of a HOME an administrator named under the data directory (C154).
                 ("olivares_var_lib_t", ".persons"): "olivares_person_dir_t"}
        # The skills import's staging and the folders of the model servers are named folders below another one of the data
        # directory.
        nested = {"imports": "/var/lib/olivares/skills/imports", ".persons": r"/var/lib/olivares/.+/\.persons",
                  "llama-cpp": "/var/lib/olivares/model-servers/(llama-cpp|vllm)",
                  "vllm": "/var/lib/olivares/model-servers/(llama-cpp|vllm)"}
        nested.update({name: "/var/lib/olivares/" + re.escape(name) for name in (".claude", ".codex", ".grok", ".gemini", ".cursor")})
        # OpenCode's folder has the one name in each of its four XDG folders of the engine user's home.
        opencode = [r"/var/lib/olivares/\.config/opencode", r"/var/lib/olivares/\.local/share/opencode",
                    r"/var/lib/olivares/\.local/state/opencode", r"/var/lib/olivares/\.cache/opencode"]
        found, unnamed = {}, {}
        for r in rows:
            if (r["kind"], r["source"], r["class"]) != ("type_transition", "olivares_t", "dir"):
                continue
            result, _, name = r["perms"].partition(" ")
            if name:
                found[(r["target"], name.strip('"'))] = result
            else:
                unnamed[r["target"]] = result
        self.assertEqual(found, named)
        homes_folders = {"olivares_tool_homes_t": "olivares_tool_home_t", "olivares_skill_homes_t": "olivares_skill_home_t"}
        self.assertEqual(unnamed, {"tmp_t": "olivares_engine_tmp_t", **homes_folders})
        labels = {c["path"]: c["type"] for c in contexts}
        for (parent, name), result in sorted(named.items()):
            if parent == "olivares_var_lib_t" and name == "opencode":
                for path in opencode:
                    with self.subTest(folder=path):
                        self.assertEqual(labels.get(path + "(/.*)?"), result)
            elif parent == "olivares_var_lib_t" and result in homes_folders:
                # The folder alone has its type (an exact path); what is in it keeps the homes' type.
                with self.subTest(folder=name):
                    self.assertEqual(labels.get(f"/var/lib/olivares/{name}"), result)
                    self.assertEqual(labels.get(f"/var/lib/olivares/{name}(/.*)?"), homes_folders[result])
            elif parent == "olivares_var_lib_t":
                with self.subTest(folder=name):
                    self.assertEqual(labels.get(nested.get(name, f"/var/lib/olivares/{name}") + "(/.*)?"), result)
        # The engine user's own folders that hold a tool's login are named one by one: the XDG folders above them stay
        # the engine's (its rootless podman keeps its storage and configuration there), so a tool writes in none of them.
        for path in (r"/var/lib/olivares/\.config(/.*)?", r"/var/lib/olivares/\.local(/.*)?", r"/var/lib/olivares/\.cache(/.*)?"):
            with self.subTest(engine_folder=path):
                self.assertIsNone(labels.get(path))
        self.assertEqual({p for r in rows if (r["kind"], r["source"], r["target"], r["class"]) ==
                          ("allow", "olivares_tool_t", "olivares_var_lib_t", "dir") for p in r["perms"].split()},
                         {"getattr", "search"})
        self.assertEqual(labels.get(r"/var/lib/olivares/tools/\.ripgrep(/.*)?"), "olivares_tool_rg_exec_t")
        # A person's terminal home lies inside the accounts' homes and is not one of them: the shell of a terminal runs
        # in its own domain, which alone writes the home (test_terminal), and may not read an account's login files.
        self.assertEqual(labels.get(r"/var/lib/olivares/accounts/\.persons(/.*)?"), "olivares_person_dir_t")
        self.assertEqual(labels.get("/var/lib/olivares/accounts(/.*)?"), "olivares_tool_home_t")
        for domain, want in (
            ("olivares_cmd_t", {"getattr", "search"}),
            ("olivares_engine_cmd_t", {"search"}),
        ):
            with self.subTest(home=domain):
                self.assertEqual({p for r in rows if (r["kind"], r["source"], r["target"], r["class"]) ==
                                  ("allow", domain, "olivares_tool_home_t", "dir") for p in r["perms"].split()},
                                 want)
                self.assertEqual([r["id"] for r in rows if (r["kind"], r["source"], r["target"], r["class"]) ==
                                  ("allow", domain, "olivares_tool_home_t", "file")], [])
        self.assertTrue({"add_name", "create", "write"} <= {p for r in rows if (r["kind"], r["source"], r["target"],
                        r["class"]) == ("allow", "olivares_engine_cmd_t", "olivares_workspace_t", "dir")
                        for p in r["perms"].split()})
        # The ripgrep type comes only from its folder: no file transition labels a file by its name anywhere else.
        self.assertEqual([r["id"] for r in rows if r["kind"] == "type_transition" and r["class"] == "file" and
                          r["perms"].split(" ", 1)[0] == "olivares_tool_rg_exec_t"], [])
        self.assertEqual(labels.get("/tmp/(eg|olivares-gpg|olivares-folders|dr-restore|dr-inspect)-[^/]+(/.*)?"),
                         "olivares_engine_tmp_t")
        self.assertEqual([r["id"] for r in rows if r["kind"] == "allow" and r["source"] == "olivares_tool_t" and
                          r["target"] == "olivares_engine_tmp_t"], [])

    def test_claude_part_and_final_file_share_one_executable_type(self):
        """The installer creates claude.part and renames it; creation and restorecon must select the same Claude-only type."""
        _, rows, _ = repository()
        self.assertEqual([r["id"] for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["perms"]) ==
                          ("type_transition", "olivares_t", "olivares_tool_exec_t", "file",
                           'olivares_tool_claude_exec_t "claude.part"')], ["TOOL-114"])
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        labels = {c["path"]: c["type"] for c in contexts}
        self.assertEqual(labels.get(r"/var/lib/olivares/tools/claude/[^/]+/bin/claude"), "olivares_tool_claude_exec_t")

    def test_opencode_program_is_created_with_its_executable_type(self):
        """OpenCode 2 re-executes its program: the installer creates it by name with the OpenCode-only type, as restorecon labels it."""
        _, rows, _ = repository()
        self.assertEqual([r["id"] for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["perms"]) ==
                          ("type_transition", "olivares_t", "olivares_tool_exec_t", "file",
                           'olivares_tool_opencode_exec_t "opencode"')], ["TOOL-170"])
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        labels = {c["path"]: c["type"] for c in contexts}
        self.assertEqual(labels.get(r"/var/lib/olivares/tools/opencode/[^/]+/bin/opencode"), "olivares_tool_opencode_exec_t")
        no_trans = sorted(r["target"] for r in rows if r["kind"] == "allow" and r["source"] == "olivares_tool_t" and
                          r["class"] == "file" and "execute_no_trans" in r["perms"].split())
        self.assertNotIn("olivares_tool_exec_t", no_trans)

    def test_vibe_program_is_created_with_its_executable_type(self):
        """Mistral Vibe's program executes itself at start: the installer creates it, and the wrapper of its name, with the
        Vibe-only type, as restorecon labels them, and the tool domain may execute that type again."""
        _, rows, _ = repository()
        self.assertEqual([r["id"] for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["perms"]) ==
                          ("type_transition", "olivares_t", "olivares_tool_exec_t", "file",
                           'olivares_tool_vibe_exec_t "vibe-acp"')], ["TOOL-233"])
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        path = [c["path"] for c in contexts if c["type"] == "olivares_tool_vibe_exec_t"]
        self.assertEqual(len(path), 1)
        for program in ("bin/vibe-acp", "lib/vibe-acp/vibe-acp"):
            self.assertRegex(f"/var/lib/olivares/tools/mistral-vibe/3.1.1-linux-x86_64/{program}", f"^{path[0]}$")
        self.assertNotRegex("/var/lib/olivares/tools/mistral-vibe/3.1.1-linux-x86_64/lib/vibe-acp/_internal/base.so", f"^{path[0]}$")
        self.assertTrue([r for r in rows if r["kind"] == "allow" and r["source"] == "olivares_tool_t" and
                         r["target"] == "olivares_tool_vibe_exec_t" and "execute_no_trans" in r["perms"].split()])

    def test_antigravity_second_program_runs_in_the_tool_domain_and_is_no_entry_point(self):
        """Antigravity's ACP server starts localharness_external: its own type, created by name, run in place and never entered."""
        _, rows, _ = repository()
        own = "olivares_tool_antigravity_exec_t"
        self.assertEqual([r["id"] for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["perms"]) ==
                          ("type_transition", "olivares_t", "olivares_tool_exec_t", "file",
                           f'{own} "localharness_external"')], ["TOOL-199"])
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        labels = {c["path"]: c["type"] for c in contexts}
        self.assertEqual(labels.get(r"/var/lib/olivares/tools/antigravity/[^/]+/lib/agy_acp_server\.par/localharness_external"), own)
        run = {(r["source"], p) for r in rows if r["kind"] == "allow" and r["target"] == own and r["class"] == "file"
               for p in r["perms"].split()}
        for domain in ("olivares_tool_t", "olivares_terminal_t"):
            self.assertIn((domain, "execute_no_trans"), run)
        self.assertEqual([s for s, p in run if p == "entrypoint"], [])
        self.assertEqual([r["id"] for r in rows if r["kind"] == "type_transition" and r["class"] == "process" and r["target"] == own], [])

    def test_ollamas_model_runner_runs_in_the_tool_domain_alone_and_is_no_entry_point(self):
        """Ollama's server starts llama-server for each model it loads: its own type, created by name and run in place by
        the tool domain alone. It gets no domain of its own, so every refusal of the tool domain holds for it."""
        _, rows, denied = repository()
        own = "olivares_tool_ollama_exec_t"
        self.assertEqual([r["id"] for r in rows if (r["kind"], r["source"], r["target"], r["class"], r["perms"]) ==
                          ("type_transition", "olivares_t", "olivares_tool_exec_t", "file",
                           f'{own} "llama-server"')], ["TOOL-227"])
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        release = "/var/lib/olivares/tools/ollama/0.40.25/"
        self.assertEqual(label_of(contexts, release + "lib/ollama/llama-server"), own)
        self.assertEqual(label_of(contexts, release + "bin/ollama"), "olivares_tool_exec_t")
        run = {(r["source"], p) for r in rows if r["kind"] == "allow" and r["target"] == own and r["class"] == "file"
               for p in r["perms"].split()}
        self.assertEqual({s for s, p in run if p in generate.EXECUTE}, {"olivares_tool_t"})
        self.assertEqual([s for s, p in run if p == "entrypoint"], [])
        self.assertEqual([r["id"] for r in rows if r["kind"] == "type_transition" and r["class"] == "process" and r["target"] == own], [])
        self.assertEqual({s for s, p in run if p in ("write", "unlink")}, {"olivares_t"})
        refused = {(d["source"], p) for d in denied if (d["target"], d["class"]) == (own, "file") for p in d["perm"].split()}
        self.assertLessEqual({(s, "execute") for s in ("olivares_cmd_t", "olivares_hook_t", "olivares_container_hook_t",
                                                       "olivares_container_relay_t", "olivares_terminal_t")} |
                             {("olivares_tool_t", "write"), ("olivares_terminal_t", "write")}, refused)

    def test_the_managed_ollama_writes_its_two_folders_and_not_the_engines_record(self):
        """The engine gives the Ollama it runs two folders of the data directory, its home and its models, and keeps its own
        record of who started it beside them (cmd/olivares/boot.go). The tool domain writes the first two alone."""
        with open(os.path.join(TREE, "cmd", "olivares", "boot.go"), encoding="utf-8") as f:
            boot = f.read()
        for made in ('filepath.Join(absOrSame(b.cfg.DataDir), "ollama")', 'filepath.Join(ollamaDir, "models")',
                     'filepath.Join(ollamaDir, "home")', 'filepath.Join(ollamaDir, "started.json")'):
            self.assertIn(made, boot)
        _, rows, _ = repository()
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        writes = {r["target"] for r in rows if r["kind"] == "allow" and r["source"] == "olivares_tool_t" and
                  r["class"] in ("dir", "file") and set(r["perms"].split()) & {"write", "add_name", "create"}}
        for name, own in (("home", True), ("home/.ollama/id_ed25519", True), ("home/tmp", True), ("models", True),
                          ("models/blobs/sha256-0a1b", True), ("", False), ("started.json", False)):
            with self.subTest(name=name):
                label = label_of(contexts, os.path.join("/var/lib/olivares/ollama", name).rstrip("/"))
                self.assertEqual(label, "olivares_tool_home_t" if own else "olivares_var_lib_t")
                self.assertEqual(label in writes, own)

    def test_a_node_that_systemd_runs_keeps_its_sockets_out_of_the_tools_reach(self):
        """The unit of a fleet node makes its runtime folder where the engine's proxies look for one, with the engine's type."""
        contexts = generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
        self.assertEqual(label_of(contexts, "/run/olivares-node/olivares/eg-1/proxy.sock"),
                         label_of(contexts, "/run/olivares/eg-1/proxy.sock"))
        self.assertEqual(label_of(contexts, "/var/lib/olivares-node/session-cockpit"), "olivares_var_lib_t")
        path = os.path.join(TREE, "packaging", "service", "olivares-node.service")
        if not os.path.exists(path):
            self.skipTest("the fleet node's unit is not in this tree (it ships with Olivares AI Business)")
        with open(path, encoding="utf-8") as f:
            unit = f.read()
        self.assertIn("\nRuntimeDirectory=olivares-node/olivares\n", unit)
        self.assertIn("--data-dir=/var/lib/olivares-node ", unit)

    def test_what_the_tool_may_not_do_beside_its_link_and_memory_grants_is_refused(self):
        """The tool domain reads one link of systemd's runtime folder (TOOL-200) and maps its own files in memory
        (TOOL-201, TOOL-202). What lies beside each grant is a refusal the policy check asks the installed policy about."""
        manifest, rows, denied = repository()
        refused = {d["id"]: (d["source"], d["target"], d["class"], d["perm"], d["allowed_when"]) for d in denied}
        entries = []
        for rid, access in {
                "N-TOOL-SYSTEMD-RUN": ("olivares_tool_t", "init_var_run_t", "dir", "search", ""),
                "N-TOOL-TMPFS-READ": ("olivares_tool_t", "tmpfs_t", "file", "read", ""),
                "N-TOOL-MEMFD-NAME": ("olivares_tool_t", "olivares_tool_memfd_t", "file", "create link", ""),
                "N-TOOL-MEMFD-RUN": ("olivares_tool_t", "olivares_tool_memfd_t", "file", "execute_no_trans", "")}.items():
            with self.subTest(refused=rid):
                self.assertEqual(refused.get(rid), access)
                own = [m for m in manifest if (m["kind"], m["rows"]) == ("deny", rid)]
                self.assertEqual(len(own), 1)
                entries += own
        self.assertEqual(manifest_failures(entries, rows, denied), [])

    def test_claude_code_in_the_terminal_reads_and_watches_as_in_a_session(self):
        """Claude Code runs in the terminal's own domain: what its runtime and its watcher need of the kernel's settings,
        the TMPDIR, the home and the server's managed settings is granted there too, and what lies beside each grant is
        refused. In both domains it watches the project's settings files, which a session does not load."""
        manifest, rows, denied = repository()
        held = {(r["source"], r["target"], r["class"], p) for r in rows if (r["kind"], r["condition"]) == ("allow", "")
                for p in r["perms"].split()}
        for target, cls, perms in (("sysctl_vm_t", "file", "getattr open read"), ("sysctl_fs_t", "dir", "search"),
                                   ("olivares_tmp_t", "file", "watch"), ("etc_t", "dir", "watch"),
                                   ("etc_t", "file", "watch"), ("olivares_workspace_t", "file", "watch")):
            for perm in perms.split():
                with self.subTest(target=target, perm=perm):
                    self.assertIn(("olivares_tool_t", target, cls, perm), held)
                    self.assertIn(("olivares_terminal_t", target, cls, perm), held)
        self.assertIn(("olivares_terminal_t", "olivares_person_home_t", "file", "watch"), held)
        refused = {d["id"] for d in denied if d["source"] == "olivares_terminal_t"}
        asked = {e["deny"] for e in expected_denials() if e["source"] == "olivares_terminal_t"}
        self.assertLessEqual({"N-TERM-TMP-WATCH", "N-TERM-SYSCTL-FS-READ", "N-TERM-SYSCTL-VM-WRITE"}, refused)
        self.assertLessEqual({"N-TERM-ENGINE-PROCSEARCH", "N-TERM-DATA-GETATTR", "N-TERM-RPM-EXEC", "N-TERM-TMP-LINK"},
                             refused & asked)
        entries = [m for m in manifest if m["domain"] == "olivares_terminal_t" and m["rows"] in
                   {f"TERM-{n}" for n in range(100, 107)} | refused]
        self.assertEqual(manifest_failures(entries, rows, denied), [])

    def holds_and_refuses(self, domain, grants, refused):
        """domain holds each of grants without a condition; each of refused is the access its denied.tsv row
        refuses in every state of the policy's booleans."""
        _, rows, denied = repository()
        held = {(r["source"], r["target"], r["class"], p) for r in rows if (r["kind"], r["condition"]) == ("allow", "")
                for p in r["perms"].split()}
        for target, cls, perms in grants:
            for perm in perms.split():
                with self.subTest(target=target, cls=cls, perm=perm):
                    self.assertIn((domain, target, cls, perm), held)
        table = {d["id"]: (d["source"], d["target"], d["class"], d["perm"], d["allowed_when"]) for d in denied}
        for rid, access in refused.items():
            with self.subTest(refused=rid):
                self.assertEqual(table.get(rid), (*access, ""))

    def test_a_local_mcp_server_on_node_starts_and_leaves_the_engines_scratch_alone(self):
        """Node.js needs executable memory and its environment (TMPDIR, the session proxy's certificate). The engine's test
        of a server gives it a folder of the engine's scratch, which it reaches; it reads and writes nothing there."""
        program = "olivares_engine_cmd_t"
        self.holds_and_refuses(program, ((program, "process", "execmem"), (program, "udp_socket", "setopt"),
                                         ("olivares_engine_tmp_t", "dir", "getattr search")),
                               {"N-ECMD-ENGINE-TMP-READ": (program, "olivares_engine_tmp_t", "file", "read"),
                                "N-ECMD-ENGINE-TMP-SOCK": (program, "olivares_engine_tmp_t", "sock_file", "write")})
        self.holds_and_refuses("olivares_t", ((program, "process", "noatsecure transition"),), {})

    def test_the_engine_removes_a_link_left_in_a_tmpdir_and_never_follows_it(self):
        """npx and uvx link programs into a local MCP server's TMPDIR, whose type is every session's. The engine removes the
        links with the folder; a link it cannot read leads it nowhere."""
        self.holds_and_refuses("olivares_engine_cmd_t", (("olivares_tmp_t", "lnk_file", "create getattr read unlink"),
                                                         ("olivares_tmp_t", "file", "link lock"),
                                                         ("olivares_tmp_t", "dir", "rename reparent setattr")), {})
        self.holds_and_refuses("olivares_t", (("olivares_tmp_t", "lnk_file", "getattr unlink"),),
                               {"N-ENGINE-TMP-LNK-READ": ("olivares_t", "olivares_tmp_t", "lnk_file", "read"),
                                "N-ENGINE-WORKSPACE-LNK-READ": ("olivares_t", "olivares_workspace_t", "lnk_file", "read")})

    def test_a_sessions_commands_follow_its_links_and_run_node(self):
        """npm test, a virtual environment's python and Git with a link in the project follow links of the session's folder;
        Node.js needs executable memory."""
        command = "olivares_cmd_t"
        self.holds_and_refuses(command, (("olivares_workspace_t", "lnk_file", "create getattr read rename setattr unlink"),
                                         (command, "process", "execmem")), {})

    def test_the_engine_removes_a_named_pipe_of_a_session_and_never_opens_it(self):
        """A session's commands make and use named pipes. The engine removes one with its folder; opening it would hold the
        engine until a command takes the other end."""
        use = "append create getattr open read rename setattr unlink write"
        self.holds_and_refuses("olivares_cmd_t", tuple((t, "fifo_file", use) for t in ("olivares_workspace_t", "olivares_tmp_t")), {})
        self.holds_and_refuses("olivares_t", tuple((t, "fifo_file", "getattr unlink") for t in
                                                   ("olivares_workspace_t", "olivares_tmp_t")),
                               {"N-ENGINE-WORKSPACE-FIFO": ("olivares_t", "olivares_workspace_t", "fifo_file", "open"),
                                "N-ENGINE-TMP-FIFO": ("olivares_t", "olivares_tmp_t", "fifo_file", "open")})

    def test_a_sessions_commands_use_their_tmpdir_as_the_sessions_folder(self):
        """What a command may do with files, folders and links of the session's folder it may do in its TMPDIR, but watch
        (one type labels every session's TMPDIR and their parent) and relabel, which one type alone may allow
        (test_a_command_gives_a_file_the_type_it_has_and_no_other). The tool and the terminal still make no link there."""
        _, rows, _ = repository()
        held = {}
        for r in rows:
            if (r["kind"], r["source"], r["condition"]) == ("allow", "olivares_cmd_t", ""):
                held.setdefault((r["target"], r["class"]), set()).update(r["perms"].split())
        for cls in ("file", "dir", "lnk_file", "fifo_file"):
            with self.subTest(cls=cls):
                self.assertEqual(held["olivares_tmp_t", cls], held["olivares_workspace_t", cls] - {"watch", "relabelfrom", "relabelto"})
        self.holds_and_refuses("olivares_tool_t", (), {"N-TOOL-TMP-LINK": ("olivares_tool_t", "olivares_tmp_t", "lnk_file", "create")})
        self.holds_and_refuses("olivares_terminal_t", (), {
            "N-TERM-TMP-LINK": ("olivares_terminal_t", "olivares_tmp_t", "lnk_file", "create")})

    def test_a_sessions_commands_serve_on_ports_without_a_type_alone(self):
        """A development server of a session listens on its own loopback. Every port type a command may bind is the one of the
        ports nobody typed; the product's ports and those the base policy gives to a service stay refused."""
        command = "olivares_cmd_t"
        self.holds_and_refuses(command, ((command, "tcp_socket", "accept bind listen shutdown"), ("node_t", "tcp_socket", "node_bind")),
                               {"N-CMD-BIND-CONSOLE": (command, "olivares_console_port_t", "tcp_socket", "name_bind"),
                                "N-CMD-BIND-GRPC": (command, "olivares_grpc_port_t", "tcp_socket", "name_bind"),
                                "N-CMD-BIND-NODE": (command, "olivares_node_port_t", "tcp_socket", "name_bind"),
                                "N-CMD-BIND-HTTP": (command, "http_port_t", "tcp_socket", "name_bind"),
                                "N-CMD-BIND-CACHE": (command, "http_cache_port_t", "tcp_socket", "name_bind")})
        _, rows, _ = repository()
        self.assertEqual({r["target"] for r in rows if r["kind"] == "allow" and r["source"] == command and
                          "name_bind" in r["perms"].split()}, {"unreserved_port_t"})

    def test_a_sessions_commands_open_their_streams_by_name(self):
        """/dev/stdin, /dev/stderr and the shell's <(...) are links systemd leaves with the type of its runtime folder: a command
        reads them and does not look into that folder."""
        self.holds_and_refuses("olivares_cmd_t", (("init_var_run_t", "lnk_file", "getattr read"),),
                               {"N-CMD-SYSTEMD-RUN": ("olivares_cmd_t", "init_var_run_t", "dir", "search")})

    def test_a_command_gives_a_file_the_type_it_has_and_no_other(self):
        """patch copies a file's label. The command domain may relabel files of one type to that same type; a second type in
        any row would let it move a file from one to the other. No other domain of a session relabels a file."""
        _, rows, _ = repository()
        relabels = {(r["source"], r["target"], r["class"], p) for r in rows if r["kind"] == "allow" and r["source"] in
                    ("olivares_cmd_t", "olivares_tool_t", "olivares_terminal_t", "olivares_hook_t", "olivares_engine_cmd_t")
                    for p in r["perms"].split() if p.startswith("relabel")}
        self.assertEqual(relabels, {("olivares_cmd_t", "olivares_workspace_t", "file", p) for p in ("relabelfrom", "relabelto")})
        self.holds_and_refuses("olivares_cmd_t", (), {
            "N-CMD-RELABEL-BIN": ("olivares_cmd_t", "bin_t", "file", "relabelto"),
            "N-CMD-RELABEL-TMP": ("olivares_cmd_t", "olivares_tmp_t", "file", "relabelto"),
            "N-CMD-RELABEL-HOME": ("olivares_cmd_t", "olivares_tool_home_t", "file", "relabelfrom")})

    def test_uv_asks_the_systems_loader_in_a_session_and_in_an_mcp_server(self):
        for domain in ("olivares_cmd_t", "olivares_engine_cmd_t"):
            self.holds_and_refuses(domain, (("ld_so_t", "file", "execute_no_trans"),), {})

    def test_the_engines_git_reads_a_link_and_the_engine_does_not(self):
        """Git stages a link of a session's folder by its text. It runs in the domain of the engine's programs; the engine
        itself follows no link a command left there."""
        self.holds_and_refuses("olivares_engine_cmd_t", (("olivares_workspace_t", "lnk_file", "create getattr read unlink"),), {})
        self.holds_and_refuses("olivares_t", (), {
            "N-ENGINE-WORKSPACE-LNK-READ": ("olivares_t", "olivares_workspace_t", "lnk_file", "read")})

    def test_each_expected_denial_is_a_refused_access(self):
        _, rows, denied = repository()
        expected = expected_denials()
        self.assertEqual(expected_denial_failures(expected, rows, denied), [])
        # The qualification keeps Claude Code's shell snapshot refused and visible.
        self.assertIn(("N-CMD-HOME-WRITE", "olivares_cmd_t", "olivares_tool_home_t", "dir", "write", "shell-snapshots"),
                      [(e["deny"], e["source"], e["target"], e["class"], e["perm"], e["name"]) for e in expected])

    def test_an_expected_denial_without_its_refusal_fails(self):
        _, rows, denied = repository()
        e = dict(expected_denials()[0], perm="read")
        self.assertTrue(expected_denial_failures([e], rows, denied))
        e = dict(expected_denials()[0])
        grant = dict(rows[0], id="X-01", kind="allow", source=e["source"], target=e["target"], perms=e["perm"])
        grant["class"] = e["class"]
        self.assertIn(f"{e['deny']}: row X-01 grants the expected denial {e['perm']}",
                      expected_denial_failures([e], rows + [grant], denied))

    def test_the_cockpit_sessions_helper_reads_the_journal_for_the_engine_alone(self):
        """olivares_helper_cockpit_t attests the engine and no other domain, reads the journal and writes no file; only
        the engine connects to it; each of its rows, and the engine's two, is in the manifest, and each grant fails
        without its row."""
        manifest, rows, denied = repository()
        helper = "olivares_helper_cockpit_t"
        mine = [r for r in rows if r["kind"] == "allow" and r["source"] == helper]
        process_targets = {r["target"] for r in mine if r["class"] in ("dir", "file", "process") and
                           r["target"].startswith("olivares_") and r["target"] not in (helper, helper[:-2] + "_exec_t")}
        self.assertEqual(process_targets, {"olivares_t"})
        written = [r["id"] for r in mine if r["class"] in ("file", "dir", "lnk_file") and
                   {"write", "append", "create", "add_name", "unlink", "rename", "setattr"} & set(r["perms"].split())]
        self.assertEqual(written, [])
        self.assertEqual({r["source"] for r in rows if r["kind"] == "allow" and r["target"] == helper and
                          r["class"] == "unix_stream_socket" and "connectto" in r["perms"].split()}, {"olivares_t"})
        self.assertFalse([r["id"] for r in mine if r["class"] in ("tcp_socket", "udp_socket", "netlink_route_socket")])
        journal = {(r["target"], r["class"]): set(r["perms"].split()) for r in mine
                   if r["target"] in ("var_log_t", "syslogd_var_run_t")}
        self.assertEqual(journal, {("var_log_t", "dir"): {"getattr", "open", "read", "search"},
                                   ("var_log_t", "file"): {"getattr", "map", "open", "read"},
                                   ("syslogd_var_run_t", "dir"): {"getattr", "open", "read", "search"},
                                   ("syslogd_var_run_t", "file"): {"getattr", "map", "open", "read"}})
        granted = {rid for m in manifest if m["kind"] == "grant" for rid in m["rows"].split(";")}
        for rid in ("HCKP-06", "HCKP-12", "HCKP-13", "HCKP-16", "HCKP-19", "HCKP-20", "HCKP-21", "HCKP-23", "HCKP-24",
                    "HCKP-25", "HCKP-26", "HCKP-27"):
            self.assertIn(rid, granted)
        refused = {m["rows"] for m in manifest if m["kind"] == "deny"}
        self.assertEqual(sorted(d["id"] for d in denied if d["id"].startswith("N-HCKP-") and d["id"] not in refused), [])
        for m in (m for m in manifest if m["kind"] == "grant" and m["rows"].startswith("HCKP-")):
            with self.subTest(entry=m["id"]):
                self.assertTrue(manifest_failures([m], [r for r in rows if r["id"] not in m["rows"].split(";")], denied))

class CommunityPackageInputs(unittest.TestCase):
    """packaging/selinux is what the Community export builds olivares-selinux, and for the package channels
    olivares-appliance-selinux, from (scripts/build-selinux-package.sh): the export never holds appliance/. generate.py writes it beside the modules, so it must be the generator's output,
    byte for byte; pull-request checks run this file on every change, so a hand edit or a stale copy fails there."""

    def test_packaging_selinux_is_the_generators_output(self):
        access, contexts, expected = (generate.read_table(os.path.join(HERE, n), c) for n, c in (
            ("access.tsv", generate.ACCESS_COLUMNS), ("contexts.tsv", generate.CONTEXTS_COLUMNS),
            ("expected-denials.tsv", generate.EXPECTED_COLUMNS)))
        modules = generate.modules(access, contexts, expected)
        files = generate.packaging_files(*((m.te(), m.fc(), m.interface()) for m in (
            modules["olivares"], modules["olivares_appliance"])))
        self.assertEqual(sorted(files), ["builder.json", "olivares-selinux.spec", "olivares.fc", "olivares.if", "olivares.te",
                                         "olivares_appliance.fc", "olivares_appliance.if", "olivares_appliance.te"])
        for name, text in files.items():
            with self.subTest(name=name), open(os.path.join(generate.PACKAGING, name), encoding="utf-8") as f:
                self.assertEqual(f.read(), text, "packaging/selinux/%s is not generate.py's output" % name)

    def test_the_modules_there_are_the_ones_this_directory_holds(self):
        # The same rules, line for line, as the commented modules here; an interface file is the same file.
        rules = lambda text: [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
        for name in (f"{module}.{kind}" for module in ("olivares", "olivares_appliance") for kind in ("te", "fc", "if")):
            with self.subTest(name=name), open(os.path.join(HERE, name), encoding="utf-8") as a, \
                    open(os.path.join(generate.PACKAGING, name), encoding="utf-8") as b:
                here, there = a.read(), b.read()
                # The spec's %prep puts the package's Version where packaging/selinux names the module's.
                there = there.replace(generate.VERSION_PLACEHOLDER, generate.MODULE_VERSION)
                self.assertEqual(rules(here), rules(there))
                if name.endswith(".if"):
                    self.assertEqual(here, there)

    def test_the_spec_there_is_this_directorys_without_its_history(self):
        with open(os.path.join(HERE, "olivares-selinux.spec"), encoding="utf-8") as a, \
                open(os.path.join(generate.PACKAGING, "olivares-selinux.spec"), encoding="utf-8") as b:
            here, there = a.read(), b.read()
        self.assertNotIn("%changelog", there)
        self.assertEqual(here[:len(there)], there)

    def test_the_builder_pins_its_build_tools_and_their_transaction(self):
        # checkpolicy compiles the module and bzip2 compresses it: a different build of either changes the .pp bytes.
        with open(os.path.join(generate.PACKAGING, "builder.json"), encoding="utf-8") as f:
            builder = json.load(f)
        names = [p["name"] for p in builder["packages"]]
        self.assertEqual(names[:3], list(generate.BUILDER_PACKAGES))
        for tool in generate.BUILDER_TOOLS + ("policycoreutils-devel",):
            self.assertIn(tool, names[3:])
        self.assertEqual(len(names), len(set(names)))
        with open(os.path.join(generate.TOOLCHAIN, "input-lock.json"), encoding="utf-8") as f:
            lock = json.load(f)
        self.assertEqual(sorted(names[3:]), sorted(lock["distribution"]["policy_builder_packages"]))

    def test_the_package_builds_install_the_pinned_files_alone(self):
        # Both builds of the policy packages: every dnf call installs downloaded, digest-checked files with every
        # repository disabled, so no build tool comes unpinned from a moving repository.
        for script in (os.path.join(TREE, "scripts", "build-selinux-package.sh"), os.path.join(HERE, "build-rpm.sh")):
            with self.subTest(script=os.path.basename(script)), open(script, encoding="utf-8") as f:
                code = [l for l in f.read().splitlines() if not l.lstrip().startswith("#")]
            calls = [l for l in code if re.search(r"\bdnf\b", l)]
            self.assertTrue(calls, "no dnf call")
            for call in calls:
                self.assertRegex(call, r"--disablerepo=[\"']\*[\"']", call)
                args = call.split(" install ", 1)[1].replace(">/dev/null", "").split()
                self.assertTrue(args and all(re.fullmatch(r"\S*pins\"?/\*\.rpm", a) for a in args), call)

    def pinned_builds(self, answers):
        """Run both downloads of pinned files with a curl that serves only what ANSWERS says of each address (no answer:
        a 404): (script, exit code, stderr, addresses asked for, whether the build went on to install the files). The
        stand-in for the container engine runs the container's own program here, up to that installation."""
        pin = {"url": "https://repo.almalinux.org/almalinux/10.3/BaseOS/x86_64/os/Packages/one-1-1.noarch.rpm",
               "sha256": hashlib.sha256(b"the pinned file").hexdigest()}
        names = list(generate.BUILDER_PACKAGES) + ["rpm-build", "make", "bzip2", "checkpolicy", "m4"]
        for script in ("scripts/build-selinux-package.sh", "appliance/selinux/fetch-pinned.sh"):
            with tempfile.TemporaryDirectory() as tmp:
                os.makedirs(os.path.join(tmp, os.path.dirname(script)))
                shutil.copy(os.path.join(TREE, script), os.path.join(tmp, script))
                if script.startswith("scripts/"):
                    shutil.copytree(generate.PACKAGING, os.path.join(tmp, "packaging", "selinux"))
                    with open(os.path.join(tmp, "packaging", "selinux", "builder.json"), encoding="utf-8") as f:
                        builder = json.load(f)
                    builder["packages"] = [dict(pin, name=name) for name in names]
                    with open(os.path.join(tmp, "packaging", "selinux", "builder.json"), "w", encoding="utf-8") as f:
                        json.dump(builder, f)
                    args = ["--dist", os.path.join(tmp, "dist"), "--version", "1.0.0"]
                else:
                    lock = os.path.join(tmp, "appliance", "images", "toolchain", "almalinux10")
                    os.makedirs(lock)
                    with open(os.path.join(lock, "input-lock.json"), "w", encoding="utf-8") as f:
                        json.dump({"distribution": {"policy_builder_packages": {}, "system_packages": {"one": pin}},
                                   "image_packages": {}}, f)
                    args = [tmp, "one"]
                binaries = os.path.join(tmp, "bin")
                os.mkdir(binaries)
                with open(os.path.join(tmp, "answers.json"), "w", encoding="utf-8") as f:
                    json.dump(answers, f)
                for name, code in (
                    ("curl", "import json, sys\nurl, out = sys.argv[-1], sys.argv[sys.argv.index('-o') + 1]\n"
                             f"open({tmp!r} + '/asked', 'a').write(url + '\\n')\n"
                             f"answer = json.load(open({tmp!r} + '/answers.json')).get(url.split('/')[2])\n"
                             "if answer is None: sys.exit('curl: (22) The requested URL returned error: 404')\n"
                             "open(out, 'w').write(answer)\n"),
                    ("engine", "import os, sys\nout = next(a[:-5] for a in sys.argv if a.endswith(':/out'))\n"
                               f"program = sys.argv[-1].replace('/tmp/', {tmp!r} + '/tmp/').replace('/out/', out + '/')\n"
                               "os.execvp('bash', ['bash', '-c', program])\n"),
                    ("rpm", f"open({tmp!r} + '/installs', 'w')\nraise SystemExit(9)\n"),
                ):
                    with open(os.path.join(binaries, name), "w", encoding="utf-8") as f:
                        f.write(f"#!{sys.executable} -I\n{code}")
                    os.chmod(os.path.join(binaries, name), 0o755)
                result = subprocess.run(
                    ["bash", os.path.join(tmp, script), *args], capture_output=True, text=True, timeout=120,
                    env={**os.environ, "PATH": binaries + os.pathsep + os.environ["PATH"],
                         "OLIVARES_CONTAINER_ENGINE": os.path.join(binaries, "engine")})
                with open(os.path.join(tmp, "asked"), encoding="utf-8") as f:
                    asked = f.read().split()
                yield script, result.returncode, result.stderr, asked, os.path.exists(os.path.join(tmp, "installs"))

    def test_a_pinned_file_the_repository_dropped_comes_from_the_vault(self):
        # AlmaLinux moves a minor release to its vault when the next one is out: repo.almalinux.org then answers 404.
        packages = "BaseOS/x86_64/os/Packages/one-1-1.noarch.rpm"
        repository, vault = f"https://repo.almalinux.org/almalinux/10.3/{packages}", f"https://vault.almalinux.org/10.3/{packages}"
        for case, answers, want in (
            ("in the repository", {"repo.almalinux.org": "the pinned file"}, [repository]),
            ("in the vault alone", {"vault.almalinux.org": "the pinned file"}, [repository, vault]),
            ("changed in the repository", {"repo.almalinux.org": "other bytes", "vault.almalinux.org": "the pinned file"},
             [repository, vault]),
        ):
            for script, code, errors, asked, installs in self.pinned_builds(answers):
                with self.subTest(case=case, script=script):
                    self.assertEqual(asked[:len(want)], want)
                    self.assertEqual(set(asked), set(want))
                    self.assertNotIn("could not get", errors)
                    # The build goes on to install the files, and stops at the stand-in for rpm; the download alone is done.
                    self.assertEqual((code, installs), (9, True) if script.startswith("scripts/") else (0, False), errors)

    def test_a_pinned_file_that_is_nowhere_stops_the_build_by_name(self):
        packages = "BaseOS/x86_64/os/Packages/one-1-1.noarch.rpm"
        for case, answers in (("in neither", {}), ("other bytes in both", {"repo.almalinux.org": "x", "vault.almalinux.org": "y"})):
            for script, code, errors, asked, installs in self.pinned_builds(answers):
                with self.subTest(case=case, script=script):
                    self.assertEqual((code, installs), (1, False), errors)
                    self.assertEqual(len(asked), 2)
                    last = errors.strip().splitlines()[-1]
                    for part in ("one-1-1.noarch.rpm", hashlib.sha256(b"the pinned file").hexdigest(),
                                 f"https://repo.almalinux.org/almalinux/10.3/{packages}",
                                 f"https://vault.almalinux.org/10.3/{packages}"):
                        self.assertIn(part, last)

    def test_a_long_pin_list_leaves_the_builder_image_readable(self):
        # build-selinux-package.sh takes the builder image, the first line of its pins, without a pipe whose reader
        # stops early: under pipefail the writer died of SIGPIPE and the package build ended 141 without a word.
        with open(os.path.join(generate.PACKAGING, "builder.json"), encoding="utf-8") as f:
            builder = json.load(f)
        builder["packages"] *= 100  # about 1.5 MB of pins, far more than a pipe holds
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "scripts"))
            shutil.copy(os.path.join(TREE, "scripts", "build-selinux-package.sh"), os.path.join(tmp, "scripts"))
            shutil.copytree(generate.PACKAGING, os.path.join(tmp, "packaging", "selinux"))
            with open(os.path.join(tmp, "packaging", "selinux", "builder.json"), "w", encoding="utf-8") as f:
                json.dump(builder, f)
            result = subprocess.run(["bash", os.path.join(tmp, "scripts", "build-selinux-package.sh"), "--check-inputs"],
                                    capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.rstrip().endswith("(%s)" % builder["image"]), result.stdout)

    def test_the_builder_names_only_public_locations(self):
        with open(os.path.join(generate.PACKAGING, "builder.json"), encoding="utf-8") as f:
            text = f.read()
        hosts = set(re.findall(r"https?://([^/\s\"]+)", text)) | set(re.findall(r"\"(docker\.io)/", text))
        self.assertEqual(hosts, {"repo.almalinux.org", "docker.io"})



def hidden_module():
    """scripts/confinement-gate/hidden.py, the gate's reading of the refusals the dontaudit rules hide."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("gate_hidden", os.path.join(TREE, "scripts", "confinement-gate", "hidden.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def avc(perm, source, target, tclass, name=None, path=None, comm="x"):
    obj = (f' name="{name}"' if name else "") + (f' path="{path}"' if path else "")
    return (f'type=AVC msg=audit(1.2:3): avc:  denied  {{ {perm} }} for  pid=7 comm="{comm}"{obj} '
            f"scontext=system_u:system_r:{source}:s0 tcontext=system_u:object_r:{target}:s0 tclass={tclass} permissive=0")


class GateHiddenRefusals(unittest.TestCase):
    """The installed-confinement gate turns the dontaudit rules off once and fails on a refusal they hid that no row
    accounts for. A rule names no object: it hid Qwen Code's bundled ripgrep under a row written for Codex's probe."""

    ROWS = [{"kind": "hidden", "source": "olivares_tool_t", "target": "olivares_tool_exec_t", "class": "file",
             "perm": "execute_no_trans", "names": "/var/lib/olivares/tools/codex/"},
            {"kind": "hidden", "source": "olivares_terminal_t", "target": "olivares_terminal_t",
             "class": "netlink_audit_socket", "perm": "create", "names": ""},
            {"kind": "hidden", "source": "olivares_tool_t", "target": "olivares_t", "class": "process",
             "perm": "signull", "names": "claude MainThread"}] + [
            {"kind": "refused", "source": "olivares_tool_t", "target": "olivares_person_dir_t", "class": "dir", "perm": p,
             "names": ""} for p in ("getattr", "open", "read")]

    def left(self, *records):
        return hidden_module().unaccounted(self.ROWS, "\n".join(records))

    def test_a_hidden_refusal_its_row_does_not_name_fails(self):
        rg = avc("execute_no_trans", "olivares_tool_t", "olivares_tool_exec_t", "file",
                 path="/var/lib/olivares/tools/qwen-code/0.28.4-linux-x86_64/lib/qwen/vendor/ripgrep/x64-linux/rg")
        self.assertEqual(self.left(rg), [rg])
        probe = avc("execute_no_trans", "olivares_tool_t", "olivares_tool_exec_t", "file",
                    path="/var/lib/olivares/tools/codex/0.177.0-x86_64-unknown-linux-musl/bin/codex")
        self.assertEqual(self.left(probe), [])

    def test_names_are_prefixes_and_a_row_without_one_names_every_object(self):
        self.assertEqual(self.left(avc("create", "olivares_terminal_t", "olivares_terminal_t", "netlink_audit_socket")), [])
        self.assertEqual(self.left(avc("signull", "olivares_tool_t", "olivares_t", "process", comm="MainThread")), [])
        other = avc("signull", "olivares_tool_t", "olivares_t", "process", comm="node")
        self.assertEqual(self.left(other), [other])

    def test_a_refusal_the_distribution_hides_passes_only_when_a_deny_row_refuses_it(self):
        search = avc("search", "olivares_tool_t", "olivares_person_dir_t", "dir", name=".persons")
        self.assertEqual(self.left(search), [search])
        self.assertEqual(self.left(avc("read", "olivares_tool_t", "olivares_person_dir_t", "dir", name=".persons")), [])

    def test_transition_checks_and_other_domains_are_not_judged(self):
        self.assertEqual(self.left(avc("noatsecure", "olivares_t", "olivares_engine_cmd_t", "process"),
                                   avc("rlimitinh", "olivares_t", "pasta_t", "process"),
                                   avc("write", "setfiles_t", "admin_home_t", "file", name="hidden.out")), [])

    def test_the_gate_reads_the_table_the_generator_writes_from_both_tables(self):
        """The table beside the gate is generate.py's (the export holds no appliance/), every expected denial is one it
        accounts for by its own row, and the gate's kit carries it."""
        module = hidden_module()
        expected = generate.read_table(os.path.join(HERE, "expected-denials.tsv"), generate.EXPECTED_COLUMNS)
        denied = generate.read_table(os.path.join(HERE, "denied.tsv"), generate.DENIED_COLUMNS)
        with open(generate.GATE_TABLE, encoding="utf-8") as f:
            self.assertEqual(f.read(), generate.gate_table(expected, denied))
        rows = module.table(generate.GATE_TABLE)
        for e in expected:
            record = avc(e["perm"], e["source"], e["target"], e["class"], name=(e["name"].split() or ["object"])[0])
            self.assertEqual(module.unaccounted(rows, record), [], e["deny"])
        with open(os.path.join(TREE, "scripts", "confinement-gate.sh"), encoding="utf-8") as f:
            gate = f.read()
        self.assertIn('"$HERE/confinement-gate/hidden.py" "$HERE/confinement-gate/denials.tsv"', gate)
        self.assertIn('python3 -I "$kit/hidden.py" "$kit/denials.tsv" "$kit/hidden.out"', gate)

    def test_claude_rm_guard_and_tcp_ioctl_rows_still_refuse_other_tool_home_executables(self):
        """N-CMD-HOME-EXEC and N-CMD-PERSONHOME-EXEC account only for rm; any other executable in a tool home
        still fails the dontaudit-off gate."""
        module = hidden_module()
        rows = module.table(generate.GATE_TABLE)
        self.assertEqual(module.unaccounted(rows, avc("execute", "olivares_cmd_t", "olivares_tool_home_t", "file", name="rm")), [])
        self.assertEqual(module.unaccounted(rows, avc("execute", "olivares_cmd_t", "olivares_person_tool_home_t", "file", name="rm")), [])
        self.assertEqual(module.unaccounted(rows, avc("ioctl", "olivares_tool_t", "olivares_tool_t", "tcp_socket", path="socket:[20809]", comm="HTTP")), [])
        for target in ("olivares_tool_home_t", "olivares_person_tool_home_t"):
            planted = avc("execute", "olivares_cmd_t", target, "file", name="evil-helper", comm="bash")
            self.assertEqual(module.unaccounted(rows, planted), [planted], target)

    def test_opencode_watches_are_accounted_for_and_other_refused_watches_are_not(self):
        """N-TOOL-TMP-WATCH and N-TOOL-TMPFS-WATCH account for the directories OpenCode asks to watch at start
        (olivaresai/olivares#321); a watch by another domain or of another directory still fails the gate."""
        module = hidden_module()
        rows = module.table(generate.GATE_TABLE)
        for target, paths in (
            ("olivares_tmp_t", ("/var/lib/olivares/tool-tmp", "/var/lib/olivares/tool-tmp/s-1")),
            ("tmpfs_t", ("/var/lib/olivares/tool-logins", "/var/lib/olivares/tool-logins/t1",
                         "/var/lib/olivares/files", "/var/lib/olivares/files/tenant-t1")),
        ):
            for path in paths:
                self.assertEqual(module.unaccounted(rows, avc("watch", "olivares_tool_t", target, "dir", path=path, comm="opencode")), [], path)
            other = avc("watch", "olivares_cmd_t", target, "dir", path=paths[0], comm="bash")
            self.assertEqual(module.unaccounted(rows, other), [other], target)
        planted = avc("watch", "olivares_tool_t", "tmpfs_t", "dir", path="/dev/shm", comm="opencode")
        self.assertEqual(module.unaccounted(rows, planted), [planted])

if __name__ == "__main__":
    unittest.main()
