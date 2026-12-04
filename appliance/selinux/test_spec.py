# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Static checks of olivares-selinux.spec, which builds olivares-selinux (the module olivares) and
olivares-appliance-selinux (the module olivares_appliance), against the RHEL family's independent-policy packaging and
the modules' ports.

Text and stub-scriptlet checks need no RPM tooling. An additional expansion check runs when rpm is present.
The hosted workflow builds and installs the package.
Run: python3 -m unittest discover -s appliance/selinux -p 'test_*.py'
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import generate  # noqa: E402
from test_manifest import MANIFEST_COLUMNS  # noqa: E402

SPEC = os.path.join(HERE, "olivares-selinux.spec")
SECTIONS = ("%description", "%package", "%prep", "%build", "%install", "%check", "%pre", "%post", "%preun", "%postun",
            "%pretrans", "%posttrans", "%files", "%changelog")
APPLIANCE = "olivares-appliance-selinux"
LOCAL_MODELS = "olivares_engine_connect_local_models"
INSTALLED_MODULE = "%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.pp.bz2"
INSTALLED_IF = "%{_datadir}/selinux/devel/include/distributed/%{modulename}.if"
APPLIANCE_MODULE = "%{_datadir}/selinux/packages/%{selinuxtype}/%{appliancemodule}.pp.bz2"
APPLIANCE_IF = "%{_datadir}/selinux/devel/include/distributed/%{appliancemodule}.if"
PORT_ADD = re.compile(r"^port (-a|-m) -t ([a-z0-9_]+) -p (tcp|udp) ([0-9]+)$")
PORT_DELETE = re.compile(r"^port -d -p (tcp|udp) ([0-9]+)$")


def read_spec():
    with open(SPEC, encoding="utf-8") as f:
        return f.read()


def split_sections(text):
    """Returns the preamble and a dict of section name -> list of stripped body lines. A subpackage's section is
    named with it, as the spec writes it: `%post -n olivares-appliance-selinux`."""
    sections, current, preamble = {}, None, []
    for line in text.splitlines():
        word = line.split(" ", 1)[0]
        if word in SECTIONS:
            current = line.strip()
            sections.setdefault(current, [])
            continue
        (sections[current] if current else preamble).append(line.strip())
    return preamble, sections


def guarded(lines, condition):
    """Returns the lines inside `if [ "$1" <test> ]; then` ... its own `fi`, and the lines outside. condition is
    a number (the test -eq N) or a test such as "-ge 2". Nested `if ...; then` lines open a level; a bare `fi`
    closes one; a one-line `if ...; fi` does neither."""
    test = condition if isinstance(condition, str) else f"-eq {condition}"
    inside, outside, depth = [], [], None
    for line in lines:
        if depth is None and line == f'if [ "$1" {test} ]; then':
            depth = 1
            continue
        if isinstance(depth, int):
            if line.startswith("if ") and line.endswith("then"):
                depth += 1
            elif line == "fi":
                depth -= 1
                if depth == 0:
                    depth = "done"
                    continue
            inside.append(line)
            continue
        outside.append(line)
    return inside, outside


def scriptlet(section):
    """The body of a scriptlet as sh runs it, with the RPM macros this suite cannot expand replaced: the
    selinux-policy macros by a no-op, %{_sbindir}/ by nothing (the stub commands are on PATH), %{selinuxtype} by
    targeted, %{modulename} by olivares, %{appliancemodule} by olivares_appliance."""
    body = []
    for line in read_spec().splitlines()[read_spec().splitlines().index(section) + 1:]:
        if line.split(" ", 1)[0] in SECTIONS:
            break
        if line.startswith("%selinux_"):
            line = ":"
        body.append(line.replace("%{_sbindir}/", "").replace("%{selinuxtype}", "targeted")
                    .replace("%{modulename}", "olivares").replace("%{appliancemodule}", "olivares_appliance"))
    return "\n".join(body) + "\n"


STUB = """#!/bin/sh
# A stand-in for semanage: port -l -C prints $STUB_DIR/records, the local records; port -l -n prints the base
# policy's records ($STUB_DIR/policy) and the local ones; import appends its input to $STUB_DIR/imports and exits
# $STUB_IMPORT_RC.
case "$1 $2 $3" in
"port -l -C") cat "$STUB_DIR/records" ;;
"port -l -n") cat "$STUB_DIR/policy" "$STUB_DIR/records" ;;
import*) cat >>"$STUB_DIR/imports"; exit "${STUB_IMPORT_RC:-0}" ;;
*) echo "unexpected semanage $*" >&2; exit 64 ;;
esac
"""


SEMODULE_STUB = """#!/bin/sh
# A stand-in for semodule: -lfull prints $STUB_DIR/modules, the store as semodule -lfull lists it.
case "$*" in
*-lfull*) cat "$STUB_DIR/modules" ;;
*) echo "unexpected semodule $*" >&2; exit 64 ;;
esac
"""
LOADED = "200 olivares             pp\n"
BOTH = LOADED + "200 olivares_appliance   pp\n"
# The base policy's exact records of the product's ports (selinux-policy-targeted, corenetwork.te.in), as semanage
# port -l prints them, and its ranges: 8444 and 11434 lie only in unreserved_port_t's range.
POLICY = [("http_port_t", "tcp", "80"), ("http_port_t", "tcp", "81"), ("http_port_t", "tcp", "443"),
          ("http_port_t", "tcp", "8443"), ("monopd_port_t", "tcp", "1234"), ("soundd_port_t", "tcp", "8000"),
          ("http_cache_port_t", "tcp", "8080"), ("unreserved_port_t", "tcp", "61000-65535"),
          ("unreserved_port_t", "tcp", "1024-32767")]


def listing(records):
    """Records as semanage port -l prints them: one line per type and protocol, its ports joined by ", " (candidate
    rc19: "olivares_model_runtime_port_t  tcp  11434, 1234, 8000, 8080")."""
    grouped = {}
    for t, p, n in records:
        grouped.setdefault((t, p), []).append(n)
    return "".join(f"{t:<30} {p:<8} {', '.join(ns)}\n" for (t, p), ns in grouped.items())


def run_scriptlet(section, count, records, import_rc=0, modules=LOADED, policy=POLICY):
    """Runs a scriptlet with $1 = count against stub semanage (the local records `records`, the base policy's
    `policy`), semodule (the store lists `modules`) and selinuxenabled (SELinux off). Returns (exit, stderr, the lines
    semanage import received or None when it was not called)."""
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "modules"), "w", encoding="utf-8") as f:
            f.write(modules)
        for name, text in (("semanage", STUB), ("semodule", SEMODULE_STUB), ("selinuxenabled", "#!/bin/sh\nexit 1\n")):
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, 0o755)
        with open(os.path.join(tmp, "records"), "w", encoding="utf-8") as f:
            f.write(listing(records))
        with open(os.path.join(tmp, "policy"), "w", encoding="utf-8") as f:
            f.write(listing(policy))
        env = dict(os.environ, PATH=tmp + os.pathsep + os.environ.get("PATH", ""), STUB_DIR=tmp,
                   STUB_IMPORT_RC=str(import_rc))
        r = subprocess.run(["sh", "-c", scriptlet(section), "scriptlet", str(count)], env=env, capture_output=True,
                           text=True, check=False, timeout=30)
        imports = os.path.join(tmp, "imports")
        received = None
        if os.path.exists(imports):
            with open(imports, encoding="utf-8") as f:
                received = [line for line in f.read().splitlines() if line.strip()]
        return r.returncode, r.stderr, received


def port_rows():
    return [r for r in generate.read_table(os.path.join(HERE, "contexts.tsv"), generate.CONTEXTS_COLUMNS + ("base_rule",))
            if r["file_type"] == "port"]


def expected_ports():
    """The port rows of contexts.tsv as the Server records them. semanage port -m changes a record only when the
    policy holds one for exactly that port (base_rule exact); a port the base policy covers only by a range, its
    unreserved range or a narrower one (base_rule range), gets its own record with port -a."""
    ports = []
    for r in port_rows():
        proto, number = r["path"].split(" ")
        op = {"exact": "-m", "range": "-a"}[r["base_rule"]]
        ports.append((op, r["type"], proto, number))
    return ports


# Port types olivares declares and only olivares-appliance-selinux records: Nginx Proxy Manager's admin UI port (C115)
# is the product's type so that the session route's port_type rules can leave it out (generate.SERVER_PORTS), and its
# record (port -m, tcp 81) is the appliance's alone, so a host without the appliance gets no port change for it.
APPLIANCE_RECORDED = ("olivares_app_admin_port_t",)


def product_ports():
    """(type, proto, port) of each port row of olivares that olivares-selinux records: it adds each where no record
    holds it. A type only the appliance records (APPLIANCE_RECORDED) is not among them."""
    return [(r["type"], *r["path"].split(" ")) for r in port_rows()
            if r["module"] == generate.MODULE_NAME and r["type"] not in APPLIANCE_RECORDED]


def appliance_ports():
    """The records olivares-appliance-selinux makes: port -m of every exact row, the product's and its own."""
    return [p for p in expected_ports() if p[0] == "-m"]


POST_A, POSTUN_A, PRE_A, POSTTRANS_A = (f"{s} -n {APPLIANCE}" for s in ("%post", "%postun", "%pre", "%posttrans"))
PACKAGE_A, FILES_A = f"%package -n {APPLIANCE}", f"%files -n {APPLIANCE}"
SCRIPTLETS = ("%pre", "%post", "%postun", "%posttrans", PRE_A, POST_A, POSTUN_A, POSTTRANS_A)


def tags(lines):
    out = {}
    for line in lines:
        m = re.match(r"^([A-Za-z0-9()]+):\s*(.+)$", line)
        if m:
            out.setdefault(m.group(1), []).append(m.group(2).strip())
    return out


def heredoc(lines, start):
    """The lines of the first heredoc after the line that starts with `start`, up to OLIVARES_PORTS."""
    i = next(n for n, line in enumerate(lines) if line.startswith(start))
    end = lines.index("OLIVARES_PORTS", i)
    return lines[i + 1:end]


class Spec(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read_spec()
        cls.preamble, cls.sections = split_sections(cls.text)
        cls.tags = tags(cls.preamble)
        cls.appliance_tags = tags(cls.sections[PACKAGE_A])

    def test_top_changelog_matches_version_and_release(self):
        top = next(line for line in self.sections["%changelog"] if line.startswith("* "))
        match = re.search(r" - ([0-9.]+)-([0-9]+)$", top)
        self.assertIsNotNone(match, top)
        release = re.match(r"[0-9]+", self.tags["Release"][0]).group(0)
        self.assertEqual(match.groups(), (self.tags["Version"][0], release))

    def test_names_the_two_modules_and_the_targeted_policy(self):
        self.assertIn("%global modulename olivares", self.preamble)
        self.assertIn("%global appliancemodule olivares_appliance", self.preamble)
        self.assertIn("%global selinuxtype targeted", self.preamble)
        self.assertEqual(self.tags["Name"], ["olivares-selinux"])
        self.assertEqual(generate.MODULES, ("olivares", "olivares_appliance"))

    def test_version_is_the_modules(self):
        self.assertEqual(self.tags["Version"], [generate.MODULE_VERSION])

    def test_is_noarch_and_licensed_like_the_appliance(self):
        self.assertEqual(self.tags["BuildArch"], ["noarch"])
        self.assertEqual(self.tags["License"], ["AGPL-3.0-only"])

    def test_sources_are_the_six_generated_files(self):
        self.assertEqual([self.tags.get(f"Source{i}", [None])[0] for i in range(6)],
                         ["%{modulename}.te", "%{modulename}.fc", "%{modulename}.if",
                          "%{appliancemodule}.te", "%{appliancemodule}.fc", "%{appliancemodule}.if"])

    def test_requires_the_targeted_policy_and_semanage(self):
        for t in (self.tags, self.appliance_tags):
            self.assertIn("selinux-policy-%{selinuxtype}", t["Requires"])
            self.assertIn("selinux-policy-%{selinuxtype}", t["Requires(post)"])
            self.assertIn("policycoreutils-python-utils", t["Requires(post)"])
            self.assertIn("policycoreutils-python-utils", t["Requires(postun)"])
        self.assertIn("selinux-policy-devel", self.tags["BuildRequires"])
        self.assertIn("%{?selinux_requires_min}", self.preamble)
        self.assertIn("%{?selinux_requires_min}", self.sections[PACKAGE_A])

    def test_the_appliance_package_requires_the_products_and_a_server_takes_both(self):
        # olivares_appliance names olivares' types: semodule links it only after olivares, which %post order keeps.
        self.assertIn("olivares-selinux = %{version}-%{release}", self.appliance_tags["Requires"])
        self.assertIn("olivares-selinux = %{version}-%{release}", self.appliance_tags["Requires(post)"])
        # A Server upgraded from the one-module release gets the appliance's module with the product's.
        self.assertIn("(olivares-appliance-selinux = %{version}-%{release} if olivares-appliance-base)", self.tags["Requires"])

    def test_requires_the_package_that_defines_the_runtime_types_the_module_borrows(self):
        # selinux-policy-targeted has no container_runtime_t: container-selinux defines it. Without that package
        # semodule refuses the module at the first unresolved require ("Failed to resolve typeattributeset
        # statement"), and semanage then calls olivares_grpc_port_t "not a port type".
        with open(os.path.join(HERE, "olivares.te"), encoding="utf-8") as f:
            required = set(re.findall(r"^\ttype (\w+);$", f.read().split("gen_require(`", 1)[1].split("')", 1)[0], re.M))
        manifest = generate.read_table(os.path.join(HERE, "manifest.tsv"), MANIFEST_COLUMNS)
        borrowed = {r["expected_label"] for r in manifest if r["label_basis"].startswith("container-selinux ")} & required
        # container_var_run_t left with the optional-apps helper (HAPP-24, #4876 iii-2): only a denied row names it now.
        self.assertLessEqual({"container_runtime_t", "container_runtime_exec_t"}, borrowed)
        for t in (self.tags, self.appliance_tags):
            self.assertIn("container-selinux", t["Requires"])
        self.assertIn("container-selinux", self.tags["Requires(post)"])

    def test_builds_with_the_policy_makefile(self):
        build = self.sections["%build"]
        # The appliance's module builds only --with appliance (the default): the Community export builds the product's alone.
        self.assertIn("make -f %{_datadir}/selinux/devel/Makefile %{modulename}.pp", build)
        self.assertIn("make -f %{_datadir}/selinux/devel/Makefile %{appliancemodule}.pp", build)
        self.assertLess(build.index("%if %{with appliance}"), build.index("make -f %{_datadir}/selinux/devel/Makefile %{appliancemodule}.pp"))
        self.assertIn("bzip2 -9 %{modulename}.pp", build)
        self.assertIn("bzip2 -9 %{appliancemodule}.pp", build)

    def test_installs_the_modules_and_their_interface_files(self):
        install = self.sections["%install"]
        for name, module, interface in (("modulename", INSTALLED_MODULE, INSTALLED_IF),
                                        ("appliancemodule", APPLIANCE_MODULE, APPLIANCE_IF)):
            self.assertIn(f"install -D -m 0644 %{{{name}}}.pp.bz2 %{{buildroot}}{module}", install)
            self.assertIn(f"install -D -p -m 0644 %{{{name}}}.if %{{buildroot}}{interface}", install)

    def test_scriptlets_use_the_guideline_macros(self):
        for pre, post, postun, posttrans, module, name in (
                ("%pre", "%post", "%postun", "%posttrans", INSTALLED_MODULE, "%{modulename}"),
                (PRE_A, POST_A, POSTUN_A, POSTTRANS_A, APPLIANCE_MODULE, "%{appliancemodule}")):
            with self.subTest(module=name):
                self.assertIn("%selinux_relabel_pre -s %{selinuxtype}", self.sections[pre])
                self.assertIn(f"%selinux_modules_install -s %{{selinuxtype}} {module}", self.sections[post])
                self.assertIn("%selinux_relabel_post -s %{selinuxtype}", self.sections[posttrans])
                inside, _ = guarded(self.sections[postun], 0)
                self.assertIn(f"%selinux_modules_uninstall -s %{{selinuxtype}} {name}", inside)

    def test_upgrade_relabels_existing_engine_state(self):
        # The diff-only macro skips unchanged contexts even when existing data
        # still has the base policy's var_lib_t label.
        posttrans = self.sections["%posttrans"]
        self.assertIn("if [ -d /var/lib/olivares ]; then", posttrans)
        relabel = [line for line in posttrans if line.startswith("%{_sbindir}/restorecon -R ") and "engine state" in line]
        self.assertEqual(len(relabel), 1, "upgrade must relabel all policy-owned engine state")
        self.assertIn("restorecon -R -e /var/lib/olivares/ollama /var/lib/olivares ||", relabel[0],
                      "upgrade must preserve the managed container model labels")
        self.assertRegex(relabel[0], r'\|\| echo "olivares-selinux: [^"]+" >&2$')

    def test_install_and_upgrade_relabel_the_configuration_folder(self):
        # The network folders' SMB credentials in /etc/olivares/netfolders have a type of their own that the engine may
        # not read, while it reads the rest of /etc/olivares: a credential left with the configuration's type by an
        # earlier module, or written before the module, must not stay readable, whatever the diff-only macro skipped.
        posttrans = self.sections["%posttrans"]
        self.assertIn("if [ -d /etc/olivares ]; then", posttrans)
        relabel = [line for line in posttrans if line.startswith("%{_sbindir}/restorecon -R /etc/olivares ")]
        self.assertEqual(len(relabel), 1, "install and upgrade must relabel the configuration folder")
        self.assertRegex(relabel[0], r'\|\| echo "olivares-selinux: [^"]+" >&2$')

    def test_an_engine_installed_before_the_module_is_relabeled(self):
        # The product's rpm on a host that had it before the policy package: its program keeps bin_t, and the engine
        # unconfined_service_t, until the program is relabeled.
        posttrans = "\n".join(self.sections["%posttrans"])
        self.assertIn("for program in /usr/bin/olivares /usr/libexec/olivares-container-hook; do", posttrans)
        self.assertIn('%{_sbindir}/restorecon "$program" ||', posttrans)

    def test_the_product_records_its_ports_and_never_modifies_one(self):
        post = self.sections["%post"]
        table = [line.split() for line in heredoc(post, "done <<'OLIVARES_PORTS'")]
        self.assertEqual(sorted(tuple(t[:3]) for t in table), sorted(product_ports()))
        # Each port the base policy may keep names the boolean through which the engine reaches it there.
        self.assertEqual({t[2]: t[3] for t in table}, {"8444": "-", "11434": "-", "8443": "olivares_engine_bind_http",
                                                       "1234": LOCAL_MODELS, "8000": LOCAL_MODELS, "8080": LOCAL_MODELS})
        self.assertFalse([line for line in post if "--modify" in line], "the install asks nobody to relabel a port")
        self.assertFalse([line for line in post if PORT_ADD.match(line)], "a literal port line in the product's %post")
        self.assertIn('echo "port -a -t $type -p $proto $port"', post)
        self.assertFalse([line for line in post if re.search(r"port\s+-m\b", line)])
        self.assertIn("records=$(%{_sbindir}/semanage port -l -n 2>/dev/null || :)", post)

    def test_the_appliance_records_its_ports_on_first_install_only(self):
        inside, outside = guarded(self.sections[POST_A], 1)
        added = [PORT_ADD.match(line).groups() for line in inside if PORT_ADD.match(line)]
        self.assertEqual(sorted(added), sorted(appliance_ports()))
        self.assertIn("boolean -m --off olivares_engine_bind_http", inside)
        self.assertIn(f"boolean -m --off {LOCAL_MODELS}", inside)
        self.assertFalse([line for line in outside if line.startswith(("port ", "boolean "))],
                         "a record line outside first install")
        self.assertTrue(any(line.startswith("%{_sbindir}/semanage import -S %{selinuxtype} $reload")
                            for line in inside))

    def test_the_appliance_deletes_its_records_on_erase_only_and_before_its_module_leaves(self):
        inside, outside = guarded(self.sections[POSTUN_A], 0)
        deleted = [PORT_DELETE.match(line).groups() for line in inside if PORT_DELETE.match(line)]
        self.assertEqual(sorted(deleted), sorted((proto, number) for _, _, proto, number in appliance_ports()))
        self.assertIn("boolean -m --on olivares_engine_bind_http", inside)
        self.assertIn(f"boolean -m --on {LOCAL_MODELS}", inside)
        self.assertFalse([line for line in outside if line.startswith(("port ", "boolean "))], "a record line outside erase")
        last = max(i for i, line in enumerate(inside) if PORT_DELETE.match(line) or line.startswith("boolean "))
        uninstall = inside.index("%selinux_modules_uninstall -s %{selinuxtype} %{appliancemodule}")
        self.assertLess(last, uninstall, "the port records name the module's types, so they leave first")

    def test_the_product_deletes_its_records_before_its_module_leaves(self):
        inside, outside = guarded(self.sections["%postun"], 0)
        remove = next(i for i, line in enumerate(inside) if line.startswith("remove="))
        uninstall = inside.index("%selinux_modules_uninstall -s %{selinuxtype} %{modulename}")
        self.assertLess(remove, uninstall)
        self.assertFalse([line for line in outside if "semanage" in line])

    def test_a_failed_import_is_named_on_stderr_and_the_scriptlet_still_exits_0(self):
        for section, package in (("%post", "olivares-selinux"), ("%postun", "olivares-selinux"),
                                 (POST_A, APPLIANCE), (POSTUN_A, APPLIANCE)):
            imports = [line for line in self.sections[section] if "semanage import" in line]
            with self.subTest(section=section):
                self.assertTrue(imports)
                for line in imports:
                    self.assertRegex(line, r'\|\| echo "%s: [^"]+" >&2$' % package)
                    self.assertNotIn("|| :", line)
        exits = {section: [line for line in self.sections.get(section, []) if re.match(r"^exit\b", line)]
                 for section in SCRIPTLETS}
        self.assertEqual(exits, {s: (["exit 1"] if s in ("%post", POST_A) else []) for s in SCRIPTLETS},
                         "only a policy module missing from the store fails a scriptlet")

    def test_an_appliance_upgrade_repairs_every_record_and_only_those(self):
        inside, _ = guarded(self.sections[POST_A], "-ge 2")
        self.assertIn("records=$(%{_sbindir}/semanage port -l -C 2>/dev/null || :)", inside)
        repairs = [m.groups() for m in (re.match(r"^([a-z0-9_]+) ([0-9]+) port (-a|-m) -t ([a-z0-9_]+) -p (tcp) "
                                                 r"([0-9]+)$", line) for line in inside) if m]
        self.assertTrue(all(t == t2 and n == n2 for t, n, _, t2, _, n2 in repairs), repairs)
        self.assertEqual(sorted((op, t, proto, n) for _, _, op, t, proto, n in repairs), sorted(appliance_ports()))

    def test_scriptlets_use_no_percent_sign_but_rpm_macros(self):
        for section in SCRIPTLETS:
            for line in self.sections.get(section, []):
                # A conditional between sections (%if %{with appliance} ... %endif) is the spec's, not the scriptlet's.
                if line.startswith("#") or re.fullmatch(r"%(if %\{with appliance\}|endif)", line):
                    continue
                with self.subTest(section=section, line=line):
                    self.assertIsNone(re.search(r"%(?!\{|selinux_)", line), "rpm would read it as a macro")

    def test_comments_contain_no_active_rpm_macros(self):
        for line in self.text.splitlines():
            if line.lstrip().startswith("#"):
                with self.subTest(line=line):
                    self.assertNotIn("%", line.replace("%%", ""), "RPM expands macros even in comments")

    @unittest.skipUnless(shutil.which("rpm"), "rpm comment expansion requires the hosted RPM toolchain")
    def test_comment_text_survives_real_rpm_expansion(self):
        # Supply a multiline macro even on a host without selinux-policy-devel.
        body = "first\nif [ -e /etc/selinux/config ]; then\n:; fi"
        # RPM ends an unbraced definition at an unescaped newline. Continue every
        # line so the control exercises the same multiline expansion as the package.
        macro = "selinux_modules_install() " + body.replace("\n", "\\\n")
        expanded = subprocess.run(["rpm", "--define", macro, "--eval", "%selinux_modules_install"],
                                  capture_output=True, text=True, check=False, timeout=5)
        self.assertEqual(expanded.returncode, 0, expanded.stderr)
        self.assertEqual(expanded.stdout, body + "\n", "the fixture must define the complete multiline body")
        comments = "\n".join(line for line in self.text.splitlines() if line.lstrip().startswith("#"))
        result = subprocess.run(["rpm", "--define", macro, "--eval", comments], capture_output=True,
                                text=True, check=False, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.rstrip("\n"), comments.replace("%%", "%"))
        # A deliberately unescaped mention must expand; otherwise this oracle saw no macro.
        negative = subprocess.run(["rpm", "--define", macro, "--eval", "# %selinux_modules_install"],
                                  capture_output=True, text=True, check=False, timeout=5)
        self.assertEqual(negative.returncode, 0, negative.stderr)
        self.assertEqual(negative.stdout, "# " + body + "\n")
    def test_the_scriptlets_parse_as_sh(self):
        for section in SCRIPTLETS:
            with self.subTest(section=section):
                r = subprocess.run(["sh", "-n", "-c", scriptlet(section)], capture_output=True, text=True,
                                   check=False, timeout=30)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_semanage_does_not_reload_a_policy_that_is_not_loaded(self):
        for section in ("%post", "%postun", POST_A, POSTUN_A):
            with self.subTest(section=section):
                self.assertIn("if selinuxenabled; then reload=; else reload=-N; fi", self.sections[section])

    def test_no_other_scriptlet_touches_ports(self):
        for section in ("%pre", "%posttrans", "%preun", "%pretrans", PRE_A, POSTTRANS_A):
            for line in self.sections.get(section, []):
                with self.subTest(section=section, line=line):
                    self.assertNotIn("semanage", line)

    def test_files_are_the_module_the_interface_and_the_installed_copy(self):
        for section, module, interface, name in (("%files", INSTALLED_MODULE, INSTALLED_IF, "%{modulename}"),
                                                 (FILES_A, APPLIANCE_MODULE, APPLIANCE_IF, "%{appliancemodule}")):
            files = [line for line in self.sections[section] if line]
            self.assertIn(module, files)
            self.assertIn(interface, files)
            self.assertIn("%ghost %verify(not md5 size mode mtime) "
                          f"%{{_sharedstatedir}}/selinux/%{{selinuxtype}}/active/modules/200/{name}", files)

    def test_never_lowers_enforcement(self):
        for word in ("setenforce", "permissive", "audit2allow", "semodule -d", "selinux=0", "enforcing=0"):
            with self.subTest(word=word):
                self.assertNotIn(word, self.text)


class Helpers(unittest.TestCase):
    def test_guarded_splits_the_block_and_the_rest(self):
        inside, outside = guarded(["a", 'if [ "$1" -eq 1 ]; then', "b", "c", "fi", "d"], 1)
        self.assertEqual((inside, outside), (["b", "c"], ["a", "d"]))

    def test_guarded_keeps_a_nested_block_inside(self):
        lines = ['if [ "$1" -ge 2 ]; then', "a", 'if [ -n "$x" ]; then', "b", "fi", "c", "fi", "d"]
        self.assertEqual(guarded(lines, "-ge 2"), (["a", 'if [ -n "$x" ]; then', "b", "fi", "c"], ["d"]))


# The Server's records after both packages: the product's two additions and the appliance's five modifications.
RECORDS = [("olivares_console_port_t", "tcp", "8443"), ("olivares_grpc_port_t", "tcp", "8444"),
           ("olivares_model_runtime_port_t", "tcp", "11434"),
           ("olivares_model_runtime_port_t", "tcp", "1234"), ("olivares_model_runtime_port_t", "tcp", "8000"),
           ("olivares_model_runtime_port_t", "tcp", "8080"), ("olivares_app_admin_port_t", "tcp", "81")]
# A host with the product alone: its two additions.
PRODUCT_RECORDS = [("olivares_grpc_port_t", "tcp", "8444"), ("olivares_model_runtime_port_t", "tcp", "11434")]


class Scriptlets(unittest.TestCase):
    """The scriptlets themselves, run by sh against stub semanage, semodule and selinuxenabled commands."""

    def expected_lines(self, ports):
        return sorted(f"port {op} -t {t} -p {proto} {n}" for op, t, proto, n in ports)

    def test_the_product_adds_the_ports_no_record_holds_and_names_the_others(self):
        code, err, received = run_scriptlet("%post", 1, [])
        self.assertEqual(code, 0, err)
        self.assertEqual(received, ["port -a -t olivares_grpc_port_t -p tcp 8444",
                                    "port -a -t olivares_model_runtime_port_t -p tcp 11434"])
        for port, holder, boolean in (("8443", "http_port_t", "olivares_engine_bind_http"),
                                      ("1234", "monopd_port_t", LOCAL_MODELS),
                                      ("8000", "soundd_port_t", LOCAL_MODELS),
                                      ("8080", "http_cache_port_t", LOCAL_MODELS)):
            self.assertIn(f"olivares-selinux: tcp {port} already belongs to {holder}, which keeps it; the engine reaches "
                          f"it through the boolean {boolean}", err)
        self.assertEqual(len(err.splitlines()), 4, err)

    def test_the_product_leaves_a_port_an_administrator_gave_another_type(self):
        code, err, received = run_scriptlet("%post", 1, [("unreserved_port_t", "tcp", "11434")])
        self.assertEqual(code, 0)
        self.assertEqual(received, ["port -a -t olivares_grpc_port_t -p tcp 8444"])
        self.assertIn("tcp 11434 already belongs to unreserved_port_t", err)

    def test_a_failed_product_import_is_named_and_exits_0(self):
        code, err, _ = run_scriptlet("%post", 1, [], import_rc=1)
        self.assertEqual(code, 0)
        self.assertIn("olivares-selinux: semanage could not add", err)

    def test_a_module_that_did_not_link_fails_the_install_and_is_named(self):
        # selinux-policy's install macro ends semodule with "|| :": a module semodule refused ("Failed to resolve
        # typeattributeset statement") leaves the store without olivares and the scriptlet would still exit 0.
        code, err, _ = run_scriptlet("%post", 1, [], modules="")
        self.assertNotEqual(code, 0, "the package must not install without its policy module")
        self.assertIn("olivares-selinux: the policy module olivares is not installed", err)
        code, err, _ = run_scriptlet(POST_A, 1, [], modules=LOADED)
        self.assertNotEqual(code, 0, "the appliance's package must not install without its policy module")
        self.assertIn("olivares-appliance-selinux: the policy module olivares_appliance is not installed", err)

    def test_a_product_upgrade_with_its_records_imports_nothing(self):
        self.assertEqual(run_scriptlet("%post", 2, PRODUCT_RECORDS), (0, "", None))
        self.assertEqual(run_scriptlet("%post", 2, RECORDS, modules=BOTH), (0, "", None))

    def test_a_product_upgrade_adds_only_the_missing_record(self):
        code, err, received = run_scriptlet("%post", 2, [r for r in RECORDS if r[2] != "11434"], modules=BOTH)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(received, ["port -a -t olivares_model_runtime_port_t -p tcp 11434"])

    def test_an_upgrade_from_the_one_module_release_deletes_the_record_olivares_no_longer_types(self):
        # 1.0.0-48 and earlier: one module olivares held olivares_app_admin_port_t, and tcp 81 is recorded with it.
        code, err, received = run_scriptlet("%post", 2, RECORDS, modules=LOADED)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(received, ["port -d -p tcp 81"])

    def test_the_product_erase_deletes_every_record_of_its_types_and_no_other(self):
        records = PRODUCT_RECORDS + [("olivares_model_runtime_port_t", "tcp", "5000"), ("http_port_t", "tcp", "9999")]
        code, err, received = run_scriptlet("%postun", 0, records)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(sorted(received), ["port -d -p tcp 11434", "port -d -p tcp 5000", "port -d -p tcp 8444"])
        self.assertEqual(run_scriptlet("%postun", 1, records), (0, "", None))

    def test_a_failed_product_erase_import_is_named_and_exits_0(self):
        code, err, _ = run_scriptlet("%postun", 0, PRODUCT_RECORDS, import_rc=1)
        self.assertEqual(code, 0)
        self.assertIn("olivares-selinux:", err)

    def test_the_appliance_first_install_moves_its_ports_and_turns_the_http_bind_off(self):
        code, err, received = run_scriptlet(POST_A, 1, PRODUCT_RECORDS, modules=BOTH)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(sorted(received), sorted(self.expected_lines(appliance_ports())
                                                  + ["boolean -m --off olivares_engine_bind_http",
                                                     f"boolean -m --off {LOCAL_MODELS}"]))

    def test_a_failed_appliance_first_install_import_is_named_and_exits_0(self):
        code, err, _ = run_scriptlet(POST_A, 1, [], import_rc=1, modules=BOTH)
        self.assertEqual(code, 0)
        self.assertIn("olivares-appliance-selinux:", err)

    def test_an_appliance_upgrade_with_every_record_imports_nothing(self):
        self.assertEqual(run_scriptlet(POST_A, 2, RECORDS, modules=BOTH), (0, "", None))

    def test_an_appliance_upgrade_repairs_a_modified_record_that_went_missing(self):
        code, _, received = run_scriptlet(POST_A, 3, [r for r in RECORDS if r[2] != "8443"], modules=BOTH)
        self.assertEqual(code, 0)
        self.assertEqual(received, ["port -m -t olivares_console_port_t -p tcp 8443"])

    def test_the_appliance_erase_gives_its_ports_back_and_the_http_bind_on(self):
        code, err, received = run_scriptlet(POSTUN_A, 0, RECORDS, modules=BOTH)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(sorted(received), sorted([f"port -d -p tcp {n}" for _, _, _, n in appliance_ports()]
                                                  + ["boolean -m --on olivares_engine_bind_http",
                                                     f"boolean -m --on {LOCAL_MODELS}"]))
        self.assertEqual(run_scriptlet(POSTUN_A, 1, RECORDS, modules=BOTH), (0, "", None))

    def test_expected_ports_follow_the_base_policy_record(self):
        ops = {number: op for op, _, _, number in expected_ports()}
        # the regression: the local model runtimes' default ports. Measured with selinux-policy-targeted 42.1.18-4.el10_2.4
        # (semanage port -l): 1234 is an exact record of monopd_port_t, 8000 of soundd_port_t and 8080 of
        # http_cache_port_t, so each is modified; 11434 has none. On 42.1.27-2.el10_3.2 (2026-11-16, SELinux job, run
        # 43828743413) the package's semanage import of these operations applied and recorded every port.
        self.assertEqual(ops, {"8443": "-m", "8444": "-a", "11434": "-a", "1234": "-m", "8000": "-m", "8080": "-m",
                               # 81 is an exact record of http_port_t (corenetwork.te.in), as 8443.
                               "81": "-m"})
        # The product adds the two the base policy holds only by a range; only the appliance modifies the others.
        self.assertEqual({p for _, _, p in product_ports()}, {"8443", "8444", "11434", "1234", "8000", "8080"})
        self.assertEqual({n for _, _, _, n in appliance_ports()}, {"8443", "1234", "8000", "8080", "81"})


if __name__ == "__main__":
    unittest.main()
