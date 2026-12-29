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
INSTALLED_MODULE = "%{_datadir}/selinux/packages/%{selinuxtype}/%{modulename}.cil.bz2"
INSTALL_LINE = f"%{{_sbindir}}/semodule -n -s %{{selinuxtype}} -X 200 -i {INSTALLED_MODULE} || :"
INSTALLED_IF = "%{_datadir}/selinux/devel/include/distributed/%{modulename}.if"
APPLIANCE_MODULE = "%{_datadir}/selinux/packages/%{selinuxtype}/%{appliancemodule}.cil.bz2"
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


def inside_if(lines, opening):
    """The lines between the line `opening` (an `if ...; then`) and its own `fi`."""
    start = lines.index(opening)
    depth = 1
    for i in range(start + 1, len(lines)):
        if lines[i].startswith("if ") and lines[i].endswith("then"):
            depth += 1
        elif lines[i] == "fi":
            depth -= 1
            if depth == 0:
                return lines[start + 1:i]
    raise AssertionError(f"no fi closes {opening}")


def scriptlet(section):
    """The body of a scriptlet as sh runs it, with the RPM macros this suite cannot expand replaced: the
    selinux-policy install macro by the stub selinux-modules-install with the module's name, the other selinux-policy
    macros by a no-op, %{_sbindir}/ by nothing (the stub commands are on PATH), /etc/selinux/config by $STUB_DIR/config, the shipped checksum's folder by the
    stub directory, %{_libexecdir}/ by $STUB_LIBEXEC/ and %{_sharedstatedir}/ by $STUB_DIR/state/, %{selinuxtype} by targeted, %{modulename} by olivares, %{appliancemodule} by olivares_appliance."""
    body = []
    for line in read_spec().splitlines()[read_spec().splitlines().index(section) + 1:]:
        if line.split(" ", 1)[0] in SECTIONS:
            break
        if re.fullmatch(r"%(if .*|else|endif)", line):
            continue  # the spec's conditional around a subpackage's sections, not the scriptlet's
        if line.startswith("%selinux_modules_install "):
            line = "selinux-modules-install " + line.rsplit("/", 1)[1].removesuffix(".cil.bz2")
        elif line.startswith("%selinux_modules_uninstall "):
            line = "selinux-modules-uninstall " + line.rsplit(" ", 1)[1]
        elif line.startswith("%selinux_"):
            line = ":"
        body.append(line.replace("/etc/selinux/config", "$STUB_DIR/config").replace("%{_sbindir}/", "").replace("%{_datadir}/olivares-selinux/", "$STUB_DIR/")
                    .replace("%{_libexecdir}/", "$STUB_LIBEXEC/").replace("%{_sharedstatedir}/", "$STUB_DIR/state/")
                    .replace("%{selinuxtype}", "targeted")
                    .replace("%{modulename}", "olivares").replace("%{appliancemodule}", "olivares_appliance"))
    return "\n".join(body) + "\n"


STUB = """#!/bin/sh
# A stand-in for semanage: port -l -C prints $STUB_DIR/records, the local records; port -l -n prints the base
# policy's records ($STUB_DIR/policy) and the local ones; export prints $STUB_DIR/export (semanage export's lines);
# import appends its input to $STUB_DIR/imports and exits $STUB_IMPORT_RC.
case "$1 $2 $3" in
"port -l -C") cat "$STUB_DIR/records" ;;
"port -l -n") cat "$STUB_DIR/policy" "$STUB_DIR/records" ;;
export*) cat "$STUB_DIR/export" 2>/dev/null ;;
import*) cat >>"$STUB_DIR/imports"; exit "${STUB_IMPORT_RC:-0}" ;;
*) echo "unexpected semanage $*" >&2; exit 64 ;;
esac
"""


SEMODULE_STUB = """#!/bin/sh
# A stand-in for semodule: -lfull prints $STUB_DIR/modules, the store as semodule -lfull lists it; with -m each line
# ends in the module's checksum, $STUB_DIR/stored when the store holds another build, else the shipped one's; -E writes
# the module's CIL ($STUB_DIR/cil) into the working directory, as semodule extracts a module from the store. -i names
# the module in $STUB_DIR/installed, and the store lists it only with $STUB_LINKS set (a module semodule linked): without
# it semodule refuses the module; $STUB_SAYS is a line it prints.
case "$*" in
"-n -s targeted -X 200 -i "*/olivares.cil.bz2)
[ -z "$STUB_SAYS" ] || echo "$STUB_SAYS" >&2
echo olivares >>"$STUB_DIR/installed"
[ -n "$STUB_LINKS" ] || exit 1
printf '200 olivares cil\\n' >>"$STUB_DIR/modules" ;;
*-lfull*-m*) awk -v sum="sha256:$(cat "$STUB_DIR/stored" 2>/dev/null || cat "$STUB_DIR/olivares.cil.sha256")" '{ print $0 " " sum }' "$STUB_DIR/modules" ;;
*-lfull*) cat "$STUB_DIR/modules" ;;
*"-E olivares"*) [ -f "$STUB_DIR/cil" ] && cp "$STUB_DIR/cil" ./olivares.cil ;;
*) echo "unexpected semodule $*" >&2; exit 64 ;;
esac
"""
# A stand-in for selinux-policy's install macro, which ends semodule with "|| :", for the appliance's %post: it names the
# module in $STUB_DIR/installed, and the store lists it only with $STUB_LINKS set (a module semodule linked).
INSTALL_STUB = """#!/bin/sh
echo "$1" >>"$STUB_DIR/installed"
[ -z "$STUB_LINKS" ] || printf '200 %s cil\\n' "$1" >>"$STUB_DIR/modules"
"""
# The host's SELinux configuration, which the install steps read as the macro does.
SELINUX_CONFIG = "SELINUX=enforcing\nSELINUXTYPE=targeted\n"
# The first line of the install steps of olivares-selinux, the same in %post and in %posttrans.
INSTALL_STEPS = ("# The steps of the distribution's install macro (selinux_modules_install) without varrun-convert.sh, its "
                 "last, which builds")
# A stand-in for load_policy: each load is a line of $STUB_DIR/load_policy.calls.
LOAD_POLICY_STUB = '#!/bin/sh\necho load >>"$STUB_DIR/load_policy.calls"\n'
# A stand-in for selinux-policy's uninstall macro, which ends semodule -r with "&> /dev/null || :": the store loses the
# module unless $STUB_REFUSE is set, and with $STUB_VARRUN it prints what sh prints on openSUSE, where the macro's last
# command, /usr/libexec/selinux/varrun-convert.sh, does not exist.
UNINSTALL_STUB = """#!/bin/sh
[ -n "$STUB_REFUSE" ] || { grep -v " $1 " "$STUB_DIR/modules" > "$STUB_DIR/modules.new"; mv "$STUB_DIR/modules.new" "$STUB_DIR/modules"; }
[ -z "$STUB_VARRUN" ] || echo "/var/tmp/rpm-tmp.x: line 22: /usr/libexec/selinux/varrun-convert.sh: No such file or directory" >&2
[ -z "$STUB_MACRO_SAYS" ] || echo "$STUB_MACRO_SAYS" >&2
"""
# A stand-in for systemctl: each call goes to $STUB_DIR/systemctl-calls; is-active answers $STUB_ACTIVE (0 when active).
SYSTEMCTL_STUB = """#!/bin/sh
echo "$*" >>"$STUB_DIR/systemctl-calls"
case "$*" in
*is-active*) exit "${STUB_ACTIVE:-3}" ;;
esac
"""
# The sha256 of the CIL %build wrote (olivares.cil.sha256): a store that holds this package's module prints it.
SHIPPED = "5f0c" * 16
# The modules that container-selinux and passt-selinux install: the module olivares names their types.
DEPENDENCIES = "200 container            cil\n200 pasta                cil\n"
LOADED = DEPENDENCIES + "200 olivares             cil\n"
BOTH = LOADED + "200 olivares_appliance   cil\n"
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
    r = run_stubbed(section, count, records, import_rc, modules, policy)
    return r["exit"], r["stderr"], r["imports"]


def run_stubbed(section, count, records, import_rc=0, modules=LOADED, policy=POLICY, links=False, active=False,
                pkg_managers=None, stored=None, files=None, env=None, enabled=False, config=SELINUX_CONFIG):
    """run_scriptlet's run, with SELinux on (`enabled`), the host's /etc/selinux/config (`config`), the module
    linking (`links`), the engine's unit running
    (`active`), optional package-manager isolation (`pkg_managers`, e.g. ("dnf",), ("zypper",), or ()), and the
    checksum of another build of the module the store holds (`stored`: an upgrade whose new module semodule refused).
    Returns a dict: exit, stderr, imports (as run_scriptlet), installed (the modules semodule or the
    appliance's install macro was given), load_policy (how often it ran) and systemctl (its calls)."""
    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "modules"), "w", encoding="utf-8") as f:
            f.write(modules)
        with open(os.path.join(tmp, "olivares.cil.sha256"), "w", encoding="utf-8") as f:
            f.write(SHIPPED + "\n")
        with open(os.path.join(tmp, "config"), "w", encoding="utf-8") as f:
            f.write(config)
        if stored:
            with open(os.path.join(tmp, "stored"), "w", encoding="utf-8") as f:
                f.write(stored + "\n")
        for name, text in (files or {}).items():  # more stub files: export, cil, libexec/varrun-convert.sh
            os.makedirs(os.path.dirname(os.path.join(tmp, name)), exist_ok=True)
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(os.path.join(tmp, name), 0o755)
        for name, text in (("semanage", STUB), ("semodule", SEMODULE_STUB),
                           ("selinuxenabled", "#!/bin/sh\nexit %d\n" % (0 if enabled else 1)),
                           ("load_policy", LOAD_POLICY_STUB),
                           ("selinux-modules-install", INSTALL_STUB), ("selinux-modules-uninstall", UNINSTALL_STUB),
                           ("systemctl", SYSTEMCTL_STUB),
                           ("restorecon", "#!/bin/sh\n")):
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, 0o755)
        if pkg_managers is not None:
            for tool in ("sh", "awk", "cat", "grep"):
                found = shutil.which(tool)
                if found:
                    os.symlink(found, os.path.join(tmp, tool))
            for pm in pkg_managers:
                path = os.path.join(tmp, pm)
                with open(path, "w", encoding="utf-8") as f:
                    f.write("#!/bin/sh\nexit 0\n")
                os.chmod(path, 0o755)
            path_env = tmp
        else:
            path_env = tmp + os.pathsep + os.environ.get("PATH", "")
        with open(os.path.join(tmp, "records"), "w", encoding="utf-8") as f:
            f.write(listing(records))
        with open(os.path.join(tmp, "policy"), "w", encoding="utf-8") as f:
            f.write(listing(policy))
        env = dict(os.environ, PATH=path_env, STUB_DIR=tmp, STUB_LIBEXEC=os.path.join(tmp, "libexec"),
                   STUB_IMPORT_RC=str(import_rc), STUB_LINKS="yes" if links else "", STUB_ACTIVE="0" if active else "3",
                   **(env or {}))
        r = subprocess.run(["sh", "-c", scriptlet(section), "scriptlet", str(count)], env=env, capture_output=True,
                           text=True, check=False, timeout=30)

        def lines(name):
            path = os.path.join(tmp, name)
            if not os.path.exists(path):
                return None
            with open(path, encoding="utf-8") as f:
                return [line for line in f.read().splitlines() if line.strip()]

        return {"exit": r.returncode, "stderr": r.stderr, "imports": lines("imports"),
                "installed": lines("installed") or [],
                "load_policy": len(lines("load_policy.calls") or []), "systemctl": lines("systemctl-calls") or []}


POSTTRANS_SYSTEMCTL = """#!/bin/sh
case "$*" in
"show -p MainPID --value olivares.service") cat "$STUB_DIR/pid" ;;
"try-restart olivares.service") echo restart >>"$STUB_DIR/restarts" ;;
*) echo "unexpected systemctl $*" >&2; exit 64 ;;
esac
"""
POSTTRANS_PS = """#!/bin/sh
[ "$*" = "-o label= -p $(cat "$STUB_DIR/pid")" ] || { echo "unexpected ps $*" >&2; exit 64; }
cat "$STUB_DIR/label"
"""


def run_posttrans(modules, pid, label, enabled=True):
    """Runs the product's %posttrans against stub selinuxenabled, semodule (the store lists `modules`), systemctl
    (olivares.service's MainPID is `pid`; try-restart is recorded), ps (the engine's label) and restorecon. Returns
    (exit, stderr, whether the engine was restarted)."""
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in (("modules", modules), ("config", SELINUX_CONFIG), ("pid", pid + "\n"), ("label", label + "\n"),
                           ("olivares.cil.sha256", SHIPPED + "\n")):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(text)
        stubs = (("selinuxenabled", "#!/bin/sh\nexit %d\n" % (0 if enabled else 1)), ("semodule", SEMODULE_STUB),
                 ("load_policy", LOAD_POLICY_STUB),
                 ("systemctl", POSTTRANS_SYSTEMCTL), ("ps", POSTTRANS_PS), ("restorecon", "#!/bin/sh\nexit 0\n"))
        for name, text in stubs:
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, 0o755)
        env = dict(os.environ, PATH=tmp + os.pathsep + os.environ.get("PATH", ""), STUB_DIR=tmp)
        # The product's %posttrans ends where the appliance's sections begin (%if %{with appliance}).
        body = scriptlet("%posttrans").split("\n%if ")[0] + "\n"
        r = subprocess.run(["sh", "-c", body, "scriptlet", "1"], env=env, capture_output=True, text=True, check=False,
                           timeout=30)
        return r.returncode, r.stderr, os.path.exists(os.path.join(tmp, "restarts"))


SEMODULE_BEFORE_STUB = """#!/bin/sh
# semodule -lfull: the first call lists $STUB_DIR/before (the store before this transaction), later ones
# $STUB_DIR/modules (the store once the package's module is installed).
case "$*" in
*-lfull*-m*) awk -v sum="sha256:$(cat "$STUB_DIR/olivares.cil.sha256")" '{ print $0 " " sum }' "$STUB_DIR/modules" ;;
*-lfull*) if [ -e "$STUB_DIR/listed" ]; then cat "$STUB_DIR/modules"; else : >"$STUB_DIR/listed"; cat "$STUB_DIR/before"; fi ;;
"-n -s targeted -X 200 -i "*) ;;
*) echo "unexpected semodule $*" >&2; exit 64 ;;
esac
"""


def run_post_labels(before, modules, count=2, enabled=True, state=True):
    """Runs the product's %post with $1 = count against stub selinuxenabled, semodule (the store lists `before` at
    the scriptlet's first look, `modules` after), semanage (no records) and restorecon (its arguments are recorded),
    with /var/lib/olivares, the managed Ollama's folder in it and /etc/olivares under a temporary root (present when
    `state`). Returns (exit, stderr, the restorecon calls with the root written as ROOT)."""
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.join(tmp, "root")
        if state:
            os.makedirs(os.path.join(root, "var/lib/olivares/ollama"))
            os.makedirs(os.path.join(root, "etc/olivares"))
        for name, text in (("before", before), ("modules", modules), ("records", ""), ("policy", ""), ("config", SELINUX_CONFIG),
                           ("olivares.cil.sha256", SHIPPED + "\n")):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(text)
        stubs = (("selinuxenabled", "#!/bin/sh\nexit %d\n" % (0 if enabled else 1)), ("semodule", SEMODULE_BEFORE_STUB),
                 ("load_policy", LOAD_POLICY_STUB),
                 ("semanage", STUB), ("restorecon", '#!/bin/sh\necho "$*" >>"$STUB_DIR/restorecon.calls"\n'))
        for name, text in stubs:
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, 0o755)
        env = dict(os.environ, PATH=tmp + os.pathsep + os.environ.get("PATH", ""), STUB_DIR=tmp)
        body = scriptlet("%post").replace("/var/lib/olivares", root + "/var/lib/olivares").replace(
            "/etc/olivares", root + "/etc/olivares")
        r = subprocess.run(["sh", "-c", body, "scriptlet", str(count)], env=env, capture_output=True, text=True,
                           check=False, timeout=30)
        calls = []
        if os.path.exists(os.path.join(tmp, "restorecon.calls")):
            with open(os.path.join(tmp, "restorecon.calls"), encoding="utf-8") as f:
                calls = [" ".join(line.replace(root, "ROOT").split()) for line in f.read().splitlines()]
        return r.returncode, r.stderr, calls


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


POST_BEFORE = ("before=$(%{_sbindir}/semodule -s %{selinuxtype} -lfull 2>/dev/null) || before=")
POST_NAMES = ("names=$(echo \"$before\" | awk '{ print $2 }')")
POST_DEFER = ('if ! echo "$names" | grep -qx container || ! echo "$names" | grep -qx pasta; then')
POSTTRANS_DEFERRED = ("if ! echo \"$modules\" | grep -Eq '^200 %{modulename}[[:space:]]' && "
                      "echo \"$names\" | grep -qx container && echo \"$names\" | grep -qx pasta; then")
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

    def test_the_package_records_its_release_and_the_engine_needs_this_one(self):
        """The package writes its Version-Release to /usr/share/olivares-selinux/release, which the engine reads (C158,
        PROD-85) and compares with the oldest it runs under: the release of this spec, the product rpm's floor too."""
        install = "\n".join(self.sections["%install"])
        self.assertIn("echo '%{version}-%{release}' >%{buildroot}%{_datadir}/olivares-selinux/release", install)
        self.assertIn("%{_datadir}/olivares-selinux/release", self.sections["%files"])
        floor = "%s-%s" % (self.tags["Version"][0], self.tags["Release"][0].split("%")[0])
        root = os.path.dirname(os.path.dirname(HERE))
        with open(os.path.join(root, "core/runtime/confine/selinux_policy_release.go"), encoding="utf-8") as f:
            go = f.read()
        self.assertIn('const SELinuxPolicyFloor = "%s"' % floor, go)
        with open(os.path.join(root, "packaging/nfpm/packages.json"), encoding="utf-8") as f:
            self.assertIn("(olivares-selinux >= %s if selinux-policy-targeted)" % floor, f.read())

    def test_top_changelog_matches_version_and_release(self):
        top = next(line for line in self.sections["%changelog"] if line.startswith("* "))
        match = re.search(r" - ([0-9.]+)-([0-9]+)$", top)
        self.assertIsNotNone(match, top)
        release = re.match(r"[0-9]+", self.tags["Release"][0]).group(0)
        self.assertEqual(match.groups(), (self.tags["Version"][0], release))

    def test_the_product_packages_require_this_policy_release_or_newer(self):
        # An upgrade by the documented line (dnf upgrade olivares) takes only what the product's rpm requires: an
        # unversioned requirement left a host on the previous policy. The floor is this spec's own Version-Release.
        release = re.match(r"[0-9]+", self.tags["Release"][0]).group(0)
        want = f"(olivares-selinux >= {self.tags['Version'][0]}-{release} if selinux-policy-targeted)"
        root = os.path.dirname(os.path.dirname(HERE))
        for name in ("packaging/nfpm/packages.json", "appliance/images/kiwi/product-dev.nfpm.yaml"):
            with open(os.path.join(root, name), encoding="utf-8") as f:
                found = re.findall(r'"(\([^"]*olivares-selinux[^"]*)"', f.read())
            with self.subTest(name=name):
                self.assertTrue(found, f"{name} does not require olivares-selinux")
                self.assertEqual(set(found), {want})

    def test_the_offline_guide_names_this_policy_release(self):
        # An offline edition switch takes the policy from the media: the guide says which release they must hold, the
        # one the product's rpm requires.
        release = re.match(r"[0-9]+", self.tags["Release"][0]).group(0)
        root = os.path.dirname(os.path.dirname(HERE))
        with open(os.path.join(root, "docs-site/src/content/docs/how-to/air-gap-install.md"), encoding="utf-8") as f:
            found = re.findall(r"`olivares-selinux` \(`([^`]+)` or newer", f.read())
        self.assertEqual(found, [f"{self.tags['Version'][0]}-{release}"])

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
        # The product's erase runs semodule, load_policy and restorecon (policycoreutils) beside semanage.
        self.assertIn("policycoreutils", self.tags["Requires(postun)"])
        self.assertIn("selinux-policy-devel", self.tags["BuildRequires"])
        self.assertIn("%{?selinux_requires_min}", self.preamble)
        self.assertIn("%{?selinux_requires_min}", self.sections[PACKAGE_A])

    def test_the_appliance_package_requires_the_products_and_a_server_takes_both(self):
        # olivares_appliance names olivares' types: semodule links it only after olivares, which %post order keeps.
        self.assertIn("olivares-selinux = %{version}-%{release}", self.appliance_tags["Requires"])
        self.assertIn("olivares-selinux = %{version}-%{release}", self.appliance_tags["Requires(post)"])
        # A Server upgraded from the one-module release gets the appliance's module with the product's.
        self.assertIn("(olivares-appliance-selinux = %{version}-%{release} if olivares-appliance-base)", self.tags["Requires"])

    def test_a_server_that_took_community_first_is_never_given_an_older_business(self):
        # The one package that reaches an installed Server with Community 1.0.6 while its base is an older one; a host
        # without the appliance goes back to an older Business as it likes.
        self.assertEqual(self.appliance_tags["Conflicts"], ["olivares-business < 1.0.7~"])
        self.assertNotIn("Conflicts", self.tags)

    def test_requires_the_package_that_defines_the_runtime_types_the_module_borrows(self):
        # selinux-policy-targeted has no container_runtime_t: container-selinux defines it. Without that package
        # semodule refuses the module at the first unresolved require ("Failed to resolve typeattributeset
        # statement"), and semanage then calls olivares_grpc_port_t "not a port type".
        with open(os.path.join(HERE, "olivares.te"), encoding="utf-8") as f:
            required = set(re.findall(r"^\ttype (\w+);$", f.read().split("gen_require(`", 1)[1].split("')", 1)[0], re.M))
        manifest = generate.read_table(os.path.join(HERE, "manifest.tsv"), MANIFEST_COLUMNS)
        borrowed = {r["expected_label"] for r in manifest if r["label_basis"].startswith("container-selinux ")} & required
        # container_var_run_t left with the optional-apps helper (HAPP-24): only a denied row names it now.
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
        # Each module ships as the CIL the builder's converter makes of it: a .pp carries the builder's module policy
        # version (24 from libsepol 3.11), which an older libsepol cannot read (Fedora 43's reads 4 to 23; openSUSE
        # Leap 16.0's reads 4 to 22).
        for name in ("modulename", "appliancemodule"):
            convert = f"%{{_libexecdir}}/selinux/hll/pp %{{{name}}}.pp %{{{name}}}.cil"
            self.assertIn(convert, build)
            self.assertLess(build.index(f"make -f %{{_datadir}}/selinux/devel/Makefile %{{{name}}}.pp"), build.index(convert))
            self.assertLess(build.index(convert), build.index(f"bzip2 -9 %{{{name}}}.cil"))
            self.assertNotIn(f"bzip2 -9 %{{{name}}}.pp", build)
        self.assertIn("policycoreutils", self.tags["BuildRequires"])

    def test_the_product_module_constrains_what_a_base_policy_grants_every_domain(self):
        # Fedora's base policy lets every domain read sysfs (allow domain sysfs_t:dir, file and lnk_file read), so no
        # refusal of such a read held there: no allow rule of a module takes an access away, a constraint does. Each
        # constraint %build appends to the product's CIL, between the converter and bzip2, refuses one access of
        # denied.tsv that no boolean allows; and each read of sysfs that denied.tsv refuses to a type of the product
        # has its constraint.
        build = self.sections["%build"]
        start = build.index("cat >>%{modulename}.cil <<'OLIVARES_CONSTRAINTS'")
        end = build.index("OLIVARES_CONSTRAINTS", start + 1)
        self.assertLess(build.index("%{_libexecdir}/selinux/hll/pp %{modulename}.pp %{modulename}.cil"), start)
        self.assertLess(end, build.index("bzip2 -9 %{modulename}.cil"))
        shape = re.compile(r"\(constrain \(([a-z_]+) \(([a-z_]+)\)\) "
                           r"\(or \(neq t1 ([a-z0-9_]+)\) \(neq t2 ([a-z0-9_]+)\)\)\)")
        denied = {(d["source"], d["target"], d["class"], d["perm"]): d["id"]
                  for d in generate.read_table(os.path.join(HERE, "denied.tsv"),
                                               ("id", "source", "target", "class", "perm", "allowed_when", "reason"))
                  if not d["allowed_when"]}
        held = []
        for line in build[start + 1:end]:
            m = shape.fullmatch(line)
            self.assertIsNotNone(m, f"not a constraint this test reads: {line}")
            cls, perm, source, target = m.groups()
            self.assertIn((source, target, cls, perm), denied, f"{line} refuses no access of denied.tsv")
            held.append(denied[(source, target, cls, perm)])
        self.assertIn("N-RELAY-DMI", held)
        sysfs = {row for (_, target, cls, perm), row in denied.items()
                 if target == "sysfs_t" and cls in ("dir", "file", "lnk_file") and {"read", "getattr"} & set(perm.split())}
        self.assertEqual(sorted(sysfs), sorted(held))

    def test_the_product_ships_the_checksum_of_its_cil(self):
        build, install = self.sections["%build"], self.sections["%install"]
        write = "sha256sum %{modulename}.cil | cut -d ' ' -f 1 >%{modulename}.cil.sha256"
        self.assertLess(build.index("OLIVARES_CONSTRAINTS", build.index("cat >>%{modulename}.cil <<'OLIVARES_CONSTRAINTS'") + 1),
                        build.index(write))
        self.assertLess(build.index(write), build.index("bzip2 -9 %{modulename}.cil"))
        self.assertIn("install -D -m 0644 %{modulename}.cil.sha256 "
                      "%{buildroot}%{_datadir}/olivares-selinux/%{modulename}.cil.sha256", install)
        self.assertIn("%{_datadir}/olivares-selinux/%{modulename}.cil.sha256", self.sections["%files"])

    def test_installs_the_modules_and_their_interface_files(self):
        install = self.sections["%install"]
        for name, module, interface in (("modulename", INSTALLED_MODULE, INSTALLED_IF),
                                        ("appliancemodule", APPLIANCE_MODULE, APPLIANCE_IF)):
            self.assertIn(f"install -D -m 0644 %{{{name}}}.cil.bz2 %{{buildroot}}{module}", install)
            self.assertIn(f"install -D -p -m 0644 %{{{name}}}.if %{{buildroot}}{interface}", install)

    def test_scriptlets_use_the_guideline_macros(self):
        for pre, post, postun, posttrans, module, name in (
                ("%pre", "%post", "%postun", "%posttrans", INSTALLED_MODULE, "%{modulename}"),
                (PRE_A, POST_A, POSTUN_A, POSTTRANS_A, APPLIANCE_MODULE, "%{appliancemodule}")):
            with self.subTest(module=name):
                self.assertIn("%selinux_relabel_pre -s %{selinuxtype}", self.sections[pre])
                if name == "%{appliancemodule}":
                    self.assertIn(f"%selinux_modules_install -s %{{selinuxtype}} {module}", self.sections[post])
                else:
                    self.assertIn(INSTALL_LINE, self.sections[post])
                self.assertIn("%selinux_relabel_post -s %{selinuxtype}", self.sections[posttrans])
                inside, _ = guarded(self.sections[postun], 0)
                if name == "%{appliancemodule}":
                    self.assertIn(f"%selinux_modules_uninstall -s %{{selinuxtype}} {name}", inside)
                    continue
                # The product's erase runs the uninstall macro's steps itself: the macro discards semodule's answer
                # ("&> /dev/null || :") and so hid its refusal to remove a module that local records still named.
                self.assertFalse([line for line in self.sections[postun] if "%selinux_modules_uninstall" in line])
                steps = "\n".join(inside)
                self.assertIn("answer=$(%{_sbindir}/semodule -n -X 200 -s %{selinuxtype} -r %{modulename} 2>&1)", steps)
                self.assertIn("%{_sbindir}/load_policy", steps)
                self.assertIn('[ ! -x "$varrun" ] || "$varrun" %{selinuxtype}', steps)
                self.assertIn("rm -rf %{_sharedstatedir}/selinux/%{selinuxtype}/active/modules/400/extra_varrun", steps)

    def test_upgrade_relabels_existing_engine_state(self):
        # The diff-only macro skips unchanged contexts even when existing data
        # still has the base policy's var_lib_t label.
        posttrans = self.sections["%posttrans"]
        self.assertIn("if [ -d /var/lib/olivares ]; then", posttrans)
        relabel = [line for line in posttrans if line.startswith("%{_sbindir}/restorecon -R ") and "engine state" in line]
        self.assertEqual(len(relabel), 1, "upgrade must relabel all policy-owned engine state")
        # No folder is left out: the managed Ollama that an earlier release set up cannot write its own before it has the
        # type C175 and C176 give it. restorecon keeps the type a container runtime gave its models: without -F it changes
        # none that the distribution lists in customizable_types, container_file_t among them.
        self.assertIn("restorecon -R /var/lib/olivares ||", relabel[0])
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
        self.assertEqual({t[2]: t[3] for t in table}, {"8444": "-", "11434": "-", "7443": "-", "7444": "-",
                                                       "8443": "olivares_engine_bind_http",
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
        imported = next(i for i, line in enumerate(inside) if "semanage import" in line)
        removal = next(i for i, line in enumerate(inside) if " -r %{modulename}" in line)
        relabel = next(i for i, line in enumerate(inside) if "restorecon -R" in line)
        self.assertLess(imported, removal)
        self.assertLess(removal, relabel)
        self.assertFalse([line for line in outside if "semanage" in line or "semodule" in line])

    def test_a_failed_import_is_named_on_stderr_and_only_a_module_missing_from_the_store_exits_1(self):
        for section, package in (("%post", "olivares-selinux"), ("%postun", "olivares-selinux"),
                                 ("%posttrans", "olivares-selinux"), (POST_A, APPLIANCE), (POSTUN_A, APPLIANCE)):
            imports = [line for line in self.sections[section] if "semanage import" in line]
            with self.subTest(section=section):
                self.assertTrue(imports)
                for line in imports:
                    self.assertRegex(line, r'\|\| echo "%s: [^"]+" >&2$' % package)
                    self.assertNotIn("|| :", line)
        exits = {section: [line for line in self.sections.get(section, []) if re.match(r"^exit\b", line)]
                 for section in SCRIPTLETS}
        # %post: the deferral to %posttrans (exit 0) and a refused or kept module (exit 1); %posttrans: the same refusal
        # after the deferral, and a store that still lacks container or pasta; the appliance's module missing.
        self.assertEqual(exits, {s: {"%post": ["exit 0", "exit 1"], "%posttrans": ["exit 1", "exit 1"],
                                     POST_A: ["exit 1"]}.get(s, [])
                                 for s in SCRIPTLETS},
                         "only a module missing from the store fails a scriptlet; a failed record import is named and exits 0")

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

    def test_pre_makes_rpm_state_directory_before_the_relabel_copy(self):
        # openSUSE's rpm has no /var/lib/rpm-state; selinux_relabel_pre copies the file contexts there.
        for section in ("%pre", PRE_A):
            with self.subTest(section=section):
                lines = [line for line in self.sections[section] if line and not line.startswith("#")]
                self.assertEqual(lines[:2], ["install -d -m 0755 %{_localstatedir}/lib/rpm-state",
                                             "%selinux_relabel_pre -s %{selinuxtype}"])

    def test_semanage_does_not_reload_a_policy_that_is_not_loaded(self):
        for section in ("%post", "%postun", "%posttrans", POST_A, POSTUN_A):
            with self.subTest(section=section):
                self.assertIn("if selinuxenabled; then reload=; else reload=-N; fi", self.sections[section])

    def test_no_other_scriptlet_touches_ports(self):
        for section in ("%pre", "%preun", "%pretrans", PRE_A, POSTTRANS_A):
            for line in self.sections.get(section, []):
                with self.subTest(section=section, line=line):
                    self.assertNotIn("semanage", line)
        # %posttrans records them only for the module %post left to it, with %post's own lines.
        _, outside = guarded(self.sections["%posttrans"], "-eq 0")
        deferred = inside_if(self.sections["%posttrans"], POSTTRANS_DEFERRED)
        self.assertFalse([line for line in self.sections["%posttrans"] if "semanage" in line and line not in deferred])

    def test_post_leaves_the_module_to_posttrans_until_the_store_holds_container_and_pasta(self):
        # openSUSE's container-selinux and passt-selinux install their modules in their own %posttrans, after this
        # %post in the same transaction; the module olivares names their types, and semodule refused it there
        # (Leap 16.0, zypper exit 107: "Failed to resolve typeattributeset statement").
        post = [line for line in self.sections["%post"] if line and not line.startswith("#")]
        self.assertEqual(post[:5], [POST_BEFORE, POST_NAMES, POST_DEFER, "exit 0", "fi"])
        install = post.index(INSTALL_LINE)
        self.assertGreater(install, 4)

    def test_posttrans_installs_a_module_post_left_with_posts_own_lines(self):
        # One block: what %post does to install the module, check for refusal, and record ports is what %posttrans
        # does for the module %post left to it, line for line (the pre-restart relabel in %post is unnecessary here
        # because %posttrans relabels right after).
        post = self.sections["%post"]
        inst_line = INSTALL_LINE
        ports_line = "records=$(%{_sbindir}/semanage port -l -n 2>/dev/null || :)"
        post_inst_end = post.index("# State an engine wrote while the store held no olivares module (for example on Fedora 43, whose SELinux refused an")
        wrapper = post.index(INSTALL_STEPS)
        self.assertLess(wrapper, post.index(inst_line))
        post_inst = post[wrapper:post_inst_end]
        post_ports = post[post.index(ports_line):]
        while post_ports and not post_ports[-1]:
            post_ports.pop()
        deferred = inside_if(self.sections["%posttrans"], POSTTRANS_DEFERRED)
        start = deferred.index(INSTALL_STEPS)
        self.assertEqual(deferred[:start], ["deferred=yes", "set -- 1",
                                            "if selinuxenabled; then reload=; else reload=-N; fi"])
        ports_start = deferred.index(ports_line)
        self.assertEqual(deferred[start:ports_start], post_inst + [
            "# Install and upgrade alike: each of the product's ports gets its record with port -a when no record holds it, and",
            "# keeps a record of another type, which this package never modifies: the base policy has exact records",
            "# for 8443 (http_port_t), 1234 (monopd_port_t), 8000 (soundd_port_t) and 8080 (http_cache_port_t); 8444, 11434, 7443 and 7444",
            "# lie only in the unreserved range. On first install, a port left to another type is named on stderr with the boolean",
            "# through which the engine reaches it there; an upgrade adds what is missing and names nothing again.",
        ])
        self.assertEqual(deferred[ports_start:], post_ports)
        # The relabel and the restart come after it, outside.
        posttrans = self.sections["%posttrans"]
        self.assertLess(posttrans.index(POSTTRANS_DEFERRED), posttrans.index("%selinux_relabel_post -s %{selinuxtype}"))

    def test_files_are_the_module_the_interface_and_the_installed_copy(self):
        for section, module, interface, name in (("%files", INSTALLED_MODULE, INSTALLED_IF, "%{modulename}"),
                                                 (FILES_A, APPLIANCE_MODULE, APPLIANCE_IF, "%{appliancemodule}")):
            files = [line for line in self.sections[section] if line]
            self.assertIn(module, files)
            self.assertIn(interface, files)
            self.assertIn("%ghost %verify(not md5 size mode mtime) "
                          f"%{{_sharedstatedir}}/selinux/%{{selinuxtype}}/active/modules/200/{name}", files)

    def test_never_lowers_enforcement(self):
        for word in ("setenforce", "audit2allow", "semodule -d", "selinux=0", "enforcing=0", "permissive -a"):
            with self.subTest(word=word):
                self.assertNotIn(word, self.text)
        # A permissive domain is named only where the erase deletes one of the module's: that raises
        # enforcement, and a permissive domain of the module's type keeps semodule from removing the module.
        _, sections = split_sections(self.text)
        for section, lines in sections.items():
            for line in lines:
                if "permissive" not in line or line.startswith("#"):
                    continue
                with self.subTest(section=section, line=line):
                    if section == "%changelog":
                        self.assertIn("deletes every local record", line)
                        continue
                    self.assertEqual(section, "%postun")
                    self.assertTrue('print "permissive -d "' in line or '$1 == "permissive"' in line, line)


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
           ("olivares_node_port_t", "tcp", "7443"), ("olivares_node_port_t", "tcp", "7444"),
           ("olivares_model_runtime_port_t", "tcp", "1234"), ("olivares_model_runtime_port_t", "tcp", "8000"),
           ("olivares_model_runtime_port_t", "tcp", "8080"), ("olivares_app_admin_port_t", "tcp", "81")]
# A host with the product alone: its two additions.
PRODUCT_RECORDS = [("olivares_grpc_port_t", "tcp", "8444"), ("olivares_model_runtime_port_t", "tcp", "11434"),
                   ("olivares_node_port_t", "tcp", "7443"), ("olivares_node_port_t", "tcp", "7444")]


class Scriptlets(unittest.TestCase):
    """The scriptlets themselves, run by sh against stub semanage, semodule and selinuxenabled commands."""

    def expected_lines(self, ports):
        return sorted(f"port {op} -t {t} -p {proto} {n}" for op, t, proto, n in ports)

    def test_the_product_adds_the_ports_no_record_holds_and_names_the_others(self):
        code, err, received = run_scriptlet("%post", 1, [])
        self.assertEqual(code, 0, err)
        self.assertEqual(received, ["port -a -t olivares_grpc_port_t -p tcp 8444",
                                    "port -a -t olivares_model_runtime_port_t -p tcp 11434", "port -a -t olivares_node_port_t -p tcp 7443", "port -a -t olivares_node_port_t -p tcp 7444"])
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
        self.assertEqual(received, ["port -a -t olivares_grpc_port_t -p tcp 8444", "port -a -t olivares_node_port_t -p tcp 7443", "port -a -t olivares_node_port_t -p tcp 7444"])
        self.assertIn("tcp 11434 already belongs to unreserved_port_t", err)

    def test_a_failed_product_import_is_named_and_exits_0(self):
        code, err, _ = run_scriptlet("%post", 1, [], import_rc=1)
        self.assertEqual(code, 0)
        self.assertIn("olivares-selinux: semanage could not add", err)

    def test_a_module_selinux_refused_is_named_and_the_scriptlet_exits_1(self):
        # selinux-policy's install macro ends semodule with "|| :": a module semodule refused (Fedora 43: "policydb
        # module version 24 does not match my version range 4-23") leaves the store without olivares. The scriptlet
        # names it in one sentence, records no port of a type the store does not have, and exits 1, so that the
        # transaction fails (dnf 5 and zypper exit non-zero; the product's %pre refuses after it for dnf 4); the
        # engine starts no session, and first-boot and doctor say why.
        for count in (1, 2):
            for pkg_managers, want_cmd, forbid in (
                    (("dnf",),
                     "sudo dnf reinstall olivares-selinux && sudo systemctl restart olivares "
                     "(or, from the directory holding the verified package, "
                     "sudo dnf reinstall ./olivares-selinux_*_linux_noarch.rpm && sudo systemctl restart olivares)",
                     "zypper"),
                    (("zypper",),
                     "from the directory holding the verified package, "
                     "sudo zypper install -f --allow-unsigned-rpm ./olivares-selinux_*_linux_noarch.rpm "
                     "&& sudo systemctl restart olivares",
                     "dnf"),
                    ((),
                     "reinstall olivares-selinux (with dnf: sudo dnf reinstall olivares-selinux, "
                     "or from the directory holding the verified package: "
                     "sudo dnf reinstall ./olivares-selinux_*_linux_noarch.rpm; "
                     "on openSUSE, from the directory holding the verified package: "
                     "sudo zypper install -f --allow-unsigned-rpm ./olivares-selinux_*_linux_noarch.rpm) "
                     "and run sudo systemctl restart olivares",
                     None),
                    (("dnf", "zypper"),
                     "reinstall olivares-selinux (with dnf: sudo dnf reinstall olivares-selinux, "
                     "or from the directory holding the verified package: "
                     "sudo dnf reinstall ./olivares-selinux_*_linux_noarch.rpm; "
                     "on openSUSE, from the directory holding the verified package: "
                     "sudo zypper install -f --allow-unsigned-rpm ./olivares-selinux_*_linux_noarch.rpm) "
                     "and run sudo systemctl restart olivares",
                     None),
            ):
                with self.subTest(count=count, pkg_managers=pkg_managers):
                    r = run_stubbed("%post", count, [], modules=DEPENDENCIES, links=False, pkg_managers=pkg_managers)
                    self.assertEqual(r["exit"], 1, r["stderr"])
                    self.assertIsNone(r["imports"], "a port of a type the store does not have was recorded")
                    self.assertIn("olivares-selinux: SELinux refused the policy module olivares", r["stderr"])
                    self.assertIn("olivares doctor fails until it does", r["stderr"])
                    self.assertIn(want_cmd, r["stderr"])
                    self.assertNotIn("zypper install -f olivares-selinux", r["stderr"])
                    if forbid:
                        self.assertNotIn(forbid, r["stderr"])
                    self.assertEqual(len(r["stderr"].splitlines()), 1, r["stderr"])
        code, err, _ = run_scriptlet(POST_A, 1, [], modules=LOADED)
        self.assertNotEqual(code, 0, "the appliance's package must not install without its policy module")
        self.assertIn("olivares-appliance-selinux: the policy module olivares_appliance is not installed", err)

    def test_an_engine_outside_its_domain_is_restarted_once_the_module_is_in_the_store(self):
        # 1.0.0 on Fedora 43: its module never loaded, so systemd started the engine in unconfined_service_t. This
        # package's module loads, %posttrans relabels the program, and the engine enters olivares_t at a restart, which
        # the transaction gives it even when the engine's own package is not upgraded with it.
        unconfined = "system_u:system_r:unconfined_service_t:s0"
        self.assertEqual(run_posttrans(LOADED, "1234", unconfined), (0, "", True))
        code, err, restarted = run_posttrans("", "1234", unconfined)
        self.assertEqual((code, restarted), (1, False), "the module is not in the store: a restart would not confine it")
        self.assertIn("olivares-selinux: the store holds no policy module olivares", err)
        for modules, pid, label, enabled, why in (
                (LOADED, "1234", "system_u:system_r:olivares_t:s0", True, "already confined"),
                (LOADED, "0", unconfined, True, "the engine is not running"),
                (LOADED, "1234", "", True, "no label: SELinux gives none"),
                (LOADED, "1234", unconfined, False, "SELinux is off")):
            with self.subTest(why=why):
                self.assertEqual(run_posttrans(modules, pid, label, enabled), (0, "", False))

    def test_state_written_without_the_module_is_labeled_before_the_engine_restarts(self):
        # 1.0.0 on Fedora 43 ran unconfined, so its state has its folders' types (var_lib_t, etc_t). In the upgrade
        # the engine's package, installed after this one, restarted the engine in olivares_t, which could not read that
        # state and failed until a reboot (walk fedora-43:upgrade, 2026-12-07): %posttrans relabels too late. %post
        # labels it as soon as the module is in the store, the managed Ollama's folders too: the engine starts that
        # Ollama again with itself.
        self.assertEqual(run_post_labels(DEPENDENCIES, LOADED), (0, "", ["-R ROOT/var/lib/olivares", "-R ROOT/etc/olivares"]))
        # An upgrade of the module itself labels in %post too: the engine's package restarts the engine before this
        # package's %posttrans, and a profile home the previous release wrote must carry the new release's type when a
        # session resumes on it.
        self.assertEqual(run_post_labels(LOADED, LOADED), (0, "", ["-R ROOT/var/lib/olivares", "-R ROOT/etc/olivares"]))
        for kwargs, rc, why in (
                (dict(before=DEPENDENCIES, modules=LOADED, count=1, state=False), 0, "a first install: no state yet"),
                (dict(before=DEPENDENCIES, modules=LOADED, enabled=False), 0, "SELinux is off: nothing to label"),
                (dict(before=DEPENDENCIES, modules=DEPENDENCIES), 1,
                 "the module was refused: the scriptlet names it, labels nothing and fails the transaction")):
            with self.subTest(why=why):
                code, _, calls = run_post_labels(**kwargs)
                self.assertEqual((code, calls), (rc, []))

    def test_the_policy_is_built_once(self):
        # Measured on AlmaLinux 10: the install macro's last step, varrun-convert.sh, built the host's policy a second
        # time (14.6 s) for a module with nothing to convert. openSUSE ships no such script, and printed "No such file".
        said = "libsemanage.semanage_direct_remove_key: what semodule printed"
        for section, count, extra in (("%post", 1, {}), ("%posttrans", 1, {"modules": DEPENDENCIES})):
            for enabled in (True, False):
                with self.subTest(section=section, enabled=enabled):
                    r = run_stubbed(section, count, RECORDS, env={"STUB_SAYS": said}, links=True, enabled=enabled,
                                    files={"libexec/selinux/varrun-convert.sh":
                                           '#!/bin/sh\necho "olivares-varrun" >>"$STUB_DIR/installed"\n'}, **extra)
                    self.assertEqual((r["installed"], r["load_policy"]), (["olivares"], int(enabled)), r["stderr"])
                    self.assertIn(said, r["stderr"])
                    self.assertNotIn("varrun", r["stderr"])

    def test_no_file_context_of_ours_needs_the_conversion(self):
        # varrun-convert.sh repeats under /run what modules give for /var/run. With no such row, leaving it out changes
        # no label; a new one belongs under /run.
        for name in ("olivares.fc", "olivares_appliance.fc"):
            with self.subTest(name=name), open(os.path.join(HERE, name), encoding="utf-8") as f:
                rows = [line for line in f if line.strip() and not line.startswith("#")]
                self.assertTrue(rows)
                self.assertFalse([line for line in rows if line.startswith("/var/run")])

    def test_a_host_with_another_policy_gets_no_module(self):
        for config in ("SELINUXTYPE=mls\n", ""):
            with self.subTest(config=config):
                r = run_stubbed("%post", 1, RECORDS, config=config, links=True)
                self.assertEqual((r["installed"], r["load_policy"]), ([], 0))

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

    def test_the_product_installs_its_module_in_post_where_the_store_holds_container_and_pasta(self):
        # The RHEL family: container-selinux and passt-selinux install their modules in %post, before this one.
        r = run_stubbed("%post", 1, [], modules=DEPENDENCIES, links=True)
        self.assertEqual((r["exit"], r["installed"]), (0, ["olivares"]), r["stderr"])
        self.assertEqual(r["imports"], ["port -a -t olivares_grpc_port_t -p tcp 8444",
                                        "port -a -t olivares_model_runtime_port_t -p tcp 11434", "port -a -t olivares_node_port_t -p tcp 7443", "port -a -t olivares_node_port_t -p tcp 7444"])
        # %posttrans finds it in the store: it installs and records nothing, and restarts nothing.
        r = run_stubbed("%posttrans", 0, [], modules=LOADED, active=True)
        self.assertEqual((r["exit"], r["stderr"], r["imports"], r["installed"]), (0, "", None, []))
        self.assertFalse([c for c in r["systemctl"] if "restart" in c], r["systemctl"])

    def test_the_product_leaves_its_module_to_posttrans_while_container_or_pasta_is_missing(self):
        for modules in ("", "200 container            cil\n", "200 pasta                cil\n"):
            with self.subTest(modules=modules):
                r = run_stubbed("%post", 1, [], modules=modules, links=True)
                self.assertEqual((r["exit"], r["stderr"], r["imports"], r["installed"]), (0, "", None, []))

    def test_posttrans_installs_the_module_post_left_records_its_ports_and_restarts_the_engine(self):
        # openSUSE: the dependencies' modules are in the store now. The product's package started the engine before
        # the module was there; it restarts, so that it runs in olivares_t.
        r = run_stubbed("%posttrans", 0, [], modules=DEPENDENCIES, links=True, active=True)
        self.assertEqual((r["exit"], r["installed"]), (0, ["olivares"]), r["stderr"])
        self.assertEqual(r["imports"], ["port -a -t olivares_grpc_port_t -p tcp 8444",
                                        "port -a -t olivares_model_runtime_port_t -p tcp 11434", "port -a -t olivares_node_port_t -p tcp 7443", "port -a -t olivares_node_port_t -p tcp 7444"])
        # A first install: each port the base policy keeps is named with its boolean, as %post names it.
        self.assertIn("olivares-selinux: tcp 8443 already belongs to http_port_t", r["stderr"])
        self.assertEqual(len(r["stderr"].splitlines()), 4, r["stderr"])
        self.assertEqual(r["systemctl"][-1], "try-restart olivares.service")

    def test_posttrans_restarts_no_engine_that_is_not_running(self):
        r = run_stubbed("%posttrans", 0, [], modules=DEPENDENCIES, links=True, active=False)
        self.assertEqual((r["exit"], r["installed"]), (0, ["olivares"]), r["stderr"])
        self.assertFalse([c for c in r["systemctl"] if "restart" in c], r["systemctl"])

    def test_a_module_posttrans_could_not_link_is_named_and_exits_1(self):
        for pkg_managers, want_cmd, forbid in (
                (("dnf",),
                 "sudo dnf reinstall olivares-selinux && sudo systemctl restart olivares "
                 "(or, from the directory holding the verified package, "
                 "sudo dnf reinstall ./olivares-selinux_*_linux_noarch.rpm && sudo systemctl restart olivares)",
                 "zypper"),
                (("zypper",),
                 "from the directory holding the verified package, "
                 "sudo zypper install -f --allow-unsigned-rpm ./olivares-selinux_*_linux_noarch.rpm "
                 "&& sudo systemctl restart olivares",
                 "dnf"),
                ((),
                 "reinstall olivares-selinux (with dnf: sudo dnf reinstall olivares-selinux, "
                 "or from the directory holding the verified package: "
                 "sudo dnf reinstall ./olivares-selinux_*_linux_noarch.rpm; "
                 "on openSUSE, from the directory holding the verified package: "
                 "sudo zypper install -f --allow-unsigned-rpm ./olivares-selinux_*_linux_noarch.rpm) "
                 "and run sudo systemctl restart olivares",
                 None),
                (("dnf", "zypper"),
                 "reinstall olivares-selinux (with dnf: sudo dnf reinstall olivares-selinux, "
                 "or from the directory holding the verified package: "
                 "sudo dnf reinstall ./olivares-selinux_*_linux_noarch.rpm; "
                 "on openSUSE, from the directory holding the verified package: "
                 "sudo zypper install -f --allow-unsigned-rpm ./olivares-selinux_*_linux_noarch.rpm) "
                 "and run sudo systemctl restart olivares",
                 None),
        ):
            with self.subTest(pkg_managers=pkg_managers):
                r = run_stubbed("%posttrans", 0, [], modules=DEPENDENCIES, links=False, active=True,
                                pkg_managers=pkg_managers)
                self.assertEqual(r["exit"], 1)
                self.assertIn("olivares-selinux: SELinux refused the policy module olivares", r["stderr"])
                self.assertIn(want_cmd, r["stderr"])
                self.assertNotIn("zypper install -f olivares-selinux", r["stderr"])
                if forbid:
                    self.assertNotIn(forbid, r["stderr"])
                self.assertEqual(len(r["stderr"].splitlines()), 1, r["stderr"])
                self.assertIsNone(r["imports"])
                self.assertFalse([c for c in r["systemctl"] if "restart" in c], r["systemctl"])

    def test_an_upgrade_that_kept_the_previous_module_is_refused_like_a_refused_install(self):
        # semodule refusing the new module of an upgrade leaves the previous one at 200, which -lfull lists as before:
        # only the checksum tells them apart (semodule -lfull -m prints the sha256 of the CIL it was given).
        for section in ("%post", "%posttrans"):
            with self.subTest(section=section):
                modules = DEPENDENCIES if section == "%posttrans" else LOADED
                r = run_stubbed(section, 2 if section == "%post" else 0, [], modules=modules, links=True,
                                stored="0bad" * 16)
                self.assertEqual(r["exit"], 1, r["stderr"])
                self.assertIn("olivares-selinux: SELinux refused the policy module olivares", r["stderr"])
                self.assertIsNone(r["imports"], "a port was recorded for a module the store does not hold")
        r = run_stubbed("%post", 2, [], modules=LOADED, links=True)
        self.assertEqual(r["exit"], 0, r["stderr"])

    def test_posttrans_fails_when_the_store_still_lacks_container_or_pasta(self):
        # %post left the module to %posttrans (openSUSE), and container-selinux or passt-selinux still did not install
        # its module: the store holds no olivares, so SELinux does not confine the engine.
        for modules in ("", "200 container            cil\n", "200 pasta                cil\n"):
            with self.subTest(modules=modules):
                r = run_stubbed("%posttrans", 0, [], modules=modules, links=True, active=True)
                self.assertEqual((r["exit"], r["installed"], r["imports"]), (1, [], None), r["stderr"])
                self.assertIn("olivares-selinux: the store holds no policy module olivares", r["stderr"])
                self.assertIn("olivares doctor fails until it does", r["stderr"])
                self.assertFalse([c for c in r["systemctl"] if "restart" in c], r["systemctl"])

    def test_expected_ports_follow_the_base_policy_record(self):
        ops = {number: op for op, _, _, number in expected_ports()}
        # the regression: the local model runtimes' default ports. Measured with selinux-policy-targeted 42.1.18-4.el10_2.4
        # (semanage port -l): 1234 is an exact record of monopd_port_t, 8000 of soundd_port_t and 8080 of
        # http_cache_port_t, so each is modified; 11434 has none. On 42.1.27-2.el10_3.2 (2026-11-16, SELinux job, run
        # 43828743413) the package's semanage import of these operations applied and recorded every port.
        # 7443 and 7444 have none either (semanage port -l on the same policy, 2026-12-10).
        self.assertEqual(ops, {"8443": "-m", "8444": "-a", "11434": "-a", "7443": "-a", "7444": "-a",
                               "1234": "-m", "8000": "-m", "8080": "-m",
                               # 81 is an exact record of http_port_t (corenetwork.te.in), as 8443.
                               "81": "-m"})
        # The product adds the two the base policy holds only by a range; only the appliance modifies the others.
        self.assertEqual({p for _, _, p in product_ports()}, {"8443", "8444", "11434", "7443", "7444", "1234", "8000", "8080"})
        self.assertEqual({n for _, _, _, n in appliance_ports()}, {"8443", "1234", "8000", "8080", "81"})


# The erase (%postun with $1 = 0) against stand-ins that keep the SELinux store's state in files: semodule lists
# $STUB_DIR/modules, exports the module as CIL ($STUB_DIR/cil) into the directory it runs in, and removes olivares
# from the list, or refuses with $STUB_REFUSAL on stderr when that is set; semanage exports $STUB_DIR/export and
# imports into $STUB_DIR/imports; restorecon and load_policy note their calls.
ERASE_SEMODULE = """#!/bin/sh
echo "$*" >>"$STUB_DIR/semodule.calls"
case "$*" in
*-lfull*) [ -z "$STUB_UNLISTED" ] || { echo "libsemanage.semanage_direct_get_module_info: store locked" >&2; exit 1; }
          cat "$STUB_DIR/modules" ;;
*"-c -E olivares"*) cp "$STUB_DIR/cil" olivares.cil ;;
"--refresh -n -s targeted") [ -d "$STUB_DIR/state/selinux/targeted/active/modules/400/extra_varrun" ] || : >"$STUB_DIR/rebuilt" ;;
*"-r olivares"*) if [ -n "$STUB_REFUSAL" ]; then echo "$STUB_REFUSAL" >&2; echo "semodule:  Failed!" >&2; exit 1; fi
                 grep -v ' olivares ' "$STUB_DIR/modules" >"$STUB_DIR/modules.new"; mv "$STUB_DIR/modules.new" "$STUB_DIR/modules" ;;
*) echo "unexpected semodule $*" >&2; exit 64 ;;
esac
"""
ERASE_SEMANAGE = """#!/bin/sh
echo "$*" >>"$STUB_DIR/semanage.calls"
case "$1" in
export) cat "$STUB_DIR/export" ;;
import) cat >>"$STUB_DIR/imports"; exit "${STUB_IMPORT_RC:-0}" ;;
*) echo "unexpected semanage $*" >&2; exit 64 ;;
esac
"""
# The module's CIL as semodule -c -E writes it: the declarations the erase reads, among other statements.
ERASE_CIL = """(typeattribute cil_gen_require)
(roleattributeset cil_gen_require system_r)
(type olivares_t)
(type olivares_workspace_t)
(type olivares_tool_t)
(type olivares_grpc_port_t)
(type olivares_model_runtime_port_t)
(boolean olivares_engine_bind_http true)
(boolean olivares_engine_connect_local_models true)
(typeattributeset cil_gen_require container_runtime_t)
(allow olivares_t olivares_workspace_t (dir (read)))
"""
# semanage export after an install, two folders labeled (one with a space in its name, one whose dot the console's
# command escaped), a third whose folder is gone, a permissive domain, a boolean and a node of the product's, and an
# administrator's own records of other types, which stay.
ERASE_EXPORT = """boolean -D
login -D
interface -D
user -D
port -D
node -D
fcontext -D
module -D
ibendport -D
ibpkey -D
permissive -D
boolean -m -0 olivares_engine_connect_local_models
boolean -m -1 httpd_can_network_connect
port -a -t olivares_grpc_port_t -r 's0' -p tcp 8444
port -a -t olivares_model_runtime_port_t -r 's0' -p tcp 11434
port -a -t olivares_model_runtime_port_t -r 's0' -p tcp 5000
port -a -t http_port_t -r 's0' -p tcp 9999
node -a -M 255.255.255.0 -p ipv4 -t olivares_t -r 's0' 10.0.0.0
fcontext -a -f a -t olivares_workspace_t -r 's0' 'ROOT/srv/team(/.*)?'
fcontext -a -f a -t olivares_workspace_t -r 's0' 'ROOT/srv/my team(/.*)?'
fcontext -a -f a -t olivares_workspace_t -r 's0' 'ROOT/srv/a\\.b(/.*)?'
fcontext -a -f a -t olivares_workspace_t -r 's0' 'ROOT/srv/gone(/.*)?'
fcontext -a -f d -t httpd_sys_content_t -r 's0' 'ROOT/srv/web(/.*)?'
fcontext -a -e /var/www ROOT/srv/www
permissive -a olivares_tool_t
permissive -a httpd_t
"""
ERASE_LOADED = DEPENDENCIES + "200 olivares             cil\n"


def run_erase(count=0, modules=ERASE_LOADED, export=ERASE_EXPORT, enabled=True, refusal="", import_rc=0,
              unlisted=False, varrun=False, folders=("srv/team", "srv/my team", "srv/a.b", "srv/web")):
    """Runs the product's %postun with $1 = count against the erase stand-ins, with the folders under a temporary
    root (ROOT in `export`) and srv/team holding a file. Returns a dict: exit, stderr, imports (the lines semanage
    import received), semodule and semanage (their calls), restorecon (its arguments, the root as ROOT), load_policy
    (how often it ran), varrun (its calls), modules (the store's list afterwards)."""
    with tempfile.TemporaryDirectory() as tmp:
        root = os.path.join(tmp, "root")
        for folder in folders:
            os.makedirs(os.path.join(root, folder))
        if "srv/team" in folders:
            with open(os.path.join(root, "srv/team/notes.txt"), "w", encoding="utf-8") as f:
                f.write("x\n")
        libexec = os.path.join(tmp, "libexec")
        os.makedirs(os.path.join(libexec, "selinux"))
        os.makedirs(os.path.join(tmp, "state/selinux/targeted/active/modules/400/extra_varrun"))
        files = {"modules": modules, "cil": ERASE_CIL, "export": export.replace("ROOT", root)}
        for name, text in files.items():
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(text)
        stubs = {"semodule": ERASE_SEMODULE, "semanage": ERASE_SEMANAGE,
                 "selinuxenabled": "#!/bin/sh\nexit %d\n" % (0 if enabled else 1),
                 "restorecon": '#!/bin/sh\necho "$*" >>"$STUB_DIR/restorecon.calls"\n',
                 "load_policy": '#!/bin/sh\necho load >>"$STUB_DIR/load_policy.calls"\n'}
        if varrun:
            stubs[os.path.join("libexec", "selinux", "varrun-convert.sh")] = '#!/bin/sh\necho "$*" >>"$STUB_DIR/varrun.calls"\n'
        for name, text in stubs.items():
            path = os.path.join(tmp, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            os.chmod(path, 0o755)
        env = dict(os.environ, PATH=tmp + os.pathsep + os.environ.get("PATH", ""), STUB_DIR=tmp, STUB_LIBEXEC=libexec,
                   STUB_REFUSAL=refusal, STUB_IMPORT_RC=str(import_rc), STUB_UNLISTED="yes" if unlisted else "")
        r = subprocess.run(["sh", "-c", scriptlet("%postun"), "scriptlet", str(count)], env=env, capture_output=True,
                           text=True, check=False, timeout=30, cwd=tmp)

        def lines(name):
            path = os.path.join(tmp, name)
            if not os.path.exists(path):
                return []
            with open(path, encoding="utf-8") as f:
                return [line.replace(root, "ROOT") for line in f.read().splitlines() if line.strip()]

        return {"exit": r.returncode, "stderr": r.stderr.replace(root, "ROOT"), "imports": lines("imports"),
                "semodule": lines("semodule.calls"), "semanage": lines("semanage.calls"),
                "restorecon": lines("restorecon.calls"), "load_policy": len(lines("load_policy.calls")),
                "varrun": lines("varrun.calls"), "modules": lines("modules"),
                "rebuilt": os.path.exists(os.path.join(tmp, "rebuilt")),
                "extra_varrun": os.path.isdir(os.path.join(tmp, "state/selinux/targeted/active/modules/400/extra_varrun"))}


class Erase(unittest.TestCase):
    """Erasing olivares-selinux after folders were labeled left the module olivares in the store, the folders'
    records naming its types and their files labeled with them, and the uninstall macro hid semodule's refusal."""

    def test_an_erase_deletes_every_local_record_of_the_modules_types_and_booleans_and_no_other(self):
        r = run_erase()
        self.assertEqual(r["exit"], 0, r["stderr"])
        self.assertEqual(r["imports"], [
            "port -d -p tcp 8444", "port -d -p tcp 11434", "port -d -p tcp 5000",
            "node -d -M 255.255.255.0 -p ipv4 10.0.0.0",
            "fcontext -d -f a 'ROOT/srv/team(/.*)?'", "fcontext -d -f a 'ROOT/srv/my team(/.*)?'",
            "fcontext -d -f a 'ROOT/srv/a\\.b(/.*)?'", "fcontext -d -f a 'ROOT/srv/gone(/.*)?'",
            "permissive -d olivares_tool_t",
            # semanage deletes no single boolean: every local boolean goes, and every other one comes back as it was.
            "boolean -D", "boolean -m -1 httpd_can_network_connect"])
        self.assertIn("export -S targeted", r["semanage"])
        self.assertIn("import -S targeted", r["semanage"])

    def test_an_offline_erase_skips_boolean_reset_so_other_records_still_delete(self):
        # Without /sys/fs/selinux (!selinuxenabled, e.g. container erase), semanage's "boolean -D"
        # fails trying to read active kernel booleans and aborts the entire import transaction.
        r = run_erase(enabled=False)
        self.assertEqual(r["exit"], 0, r["stderr"])
        self.assertEqual(r["imports"], [
            "port -d -p tcp 8444", "port -d -p tcp 11434", "port -d -p tcp 5000",
            "node -d -M 255.255.255.0 -p ipv4 10.0.0.0",
            "fcontext -d -f a 'ROOT/srv/team(/.*)?'", "fcontext -d -f a 'ROOT/srv/my team(/.*)?'",
            "fcontext -d -f a 'ROOT/srv/a\\.b(/.*)?'", "fcontext -d -f a 'ROOT/srv/gone(/.*)?'",
            "permissive -d olivares_tool_t"])
        self.assertIn("import -S targeted -N", r["semanage"])
        self.assertEqual(r["semodule"][-1], "-n -X 200 -s targeted -r olivares")
        self.assertEqual(r["modules"], DEPENDENCIES.strip().split("\n"))
        self.assertEqual(r["load_policy"], 0)
        self.assertEqual(r["restorecon"], [])

    def test_the_records_leave_before_the_module_and_the_module_leaves_the_store(self):
        r = run_erase()
        self.assertEqual(r["semodule"][-1], "-n -X 200 -s targeted -r olivares")
        self.assertEqual(r["modules"], DEPENDENCIES.strip().split("\n"))
        self.assertEqual(r["load_policy"], 1)

    def test_the_folders_the_records_covered_are_relabeled_and_a_missing_one_is_skipped_silently(self):
        r = run_erase()
        self.assertEqual(r["restorecon"], ["-R -- ROOT/srv/team", "-R -- ROOT/srv/my team", "-R -- ROOT/srv/a.b"])
        self.assertNotIn("could not relabel", r["stderr"])
        self.assertNotIn("srv/web", " ".join(r["restorecon"]))

    def test_a_space_written_as_a_class_names_the_folder_itself(self):
        export = "fcontext -a -f a -t olivares_workspace_t -r 's0' 'ROOT/srv/lab[[:space:]]space(/.*)?'\n"
        r = run_erase(export=export, folders=("srv/lab space",))
        self.assertEqual(r["imports"], ["fcontext -d -f a 'ROOT/srv/lab[[:space:]]space(/.*)?'"])
        self.assertEqual(r["restorecon"], ["-R -- ROOT/srv/lab space"])

    def test_the_folder_of_an_expression_is_the_one_holding_every_path_it_matches(self):
        export = ("fcontext -a -f a -t olivares_workspace_t -r 's0' 'ROOT/srv/data/[0-9]+'\n"
                  "fcontext -a -f f -t olivares_workspace_t -r 's0' 'ROOT/srv/one'\n"
                  "fcontext -a -f a -t olivares_workspace_t -r 's0' '/(.*)'\n")
        r = run_erase(export=export, folders=("srv/data", "srv/one"))
        self.assertEqual(r["imports"], ["fcontext -d -f a 'ROOT/srv/data/[0-9]+'", "fcontext -d -f f 'ROOT/srv/one'",
                                        "fcontext -d -f a '/(.*)'"])
        # The whole file system is never relabeled for one record.
        self.assertEqual(r["restorecon"], ["-R -- ROOT/srv/data", "-R -- ROOT/srv/one"])

    def test_the_erase_names_what_it_removed(self):
        r = run_erase()
        self.assertIn("olivares-selinux: removed the policy module olivares and the local SELinux records that named it "
                      "(port -p tcp 8444; port -p tcp 11434; port -p tcp 5000; node -M 255.255.255.0 -p ipv4 10.0.0.0; "
                      "fcontext -f a 'ROOT/srv/team(/.*)?'; fcontext -f a 'ROOT/srv/my team(/.*)?'; "
                      "fcontext -f a 'ROOT/srv/a\\.b(/.*)?'; fcontext -f a 'ROOT/srv/gone(/.*)?'; "
                      "permissive olivares_tool_t; boolean olivares_engine_connect_local_models)", r["stderr"])
        self.assertEqual(len(r["stderr"].splitlines()), 1, r["stderr"])

    def test_an_update_keeps_the_module_the_records_and_the_labels(self):
        for count in (1, 2):
            with self.subTest(count=count):
                r = run_erase(count=count)
                self.assertEqual((r["exit"], r["stderr"], r["imports"], r["semanage"], r["semodule"], r["restorecon"],
                                  r["load_policy"]), (0, "", [], [], [], [], 0))
                self.assertEqual(r["modules"], ERASE_LOADED.strip().split("\n"))

    def test_a_module_semodule_refuses_is_said_with_its_answer_and_the_erase_exits_0(self):
        refusal = ("libsepol.context_from_record: type olivares_workspace_t is not defined (No such file or directory).")
        r = run_erase(refusal=refusal)
        self.assertEqual(r["exit"], 0)
        self.assertIn(refusal, r["stderr"])
        self.assertIn("semodule:  Failed!", r["stderr"])
        self.assertIn("olivares-selinux: SELinux keeps the policy module olivares: semodule refused to remove it", r["stderr"])
        self.assertIn("sudo semodule -X 200 -r olivares shows the cause again", r["stderr"])
        # The folders keep the types the module still defines, and nothing claims the module left.
        self.assertEqual(r["restorecon"], [])
        self.assertNotIn("removed the policy module", r["stderr"])

    def test_after_a_refusal_the_conversion_reads_file_contexts_built_without_the_deleted_module(self):
        # The erase deletes extra_varrun before semodule, as the macro does. A removal builds the store without it; a
        # refusal builds nothing, and varrun-convert.sh then read the old file contexts, which still held the /run rows
        # of other packages' modules, made no extra_varrun of them, and the next build of the policy lost them.
        r = run_erase(refusal="libsepol.context_from_record: type olivares_workspace_t is not defined", varrun=True)
        self.assertEqual(r["exit"], 0, r["stderr"])
        self.assertEqual(r["semodule"][-2:], ["-n -X 200 -s targeted -r olivares", "--refresh -n -s targeted"])
        self.assertEqual((r["rebuilt"], r["varrun"]), (True, ["targeted"]))
        for refusal, varrun in (("", True), ("refused", False)):  # removed; and openSUSE, which has no conversion
            with self.subTest(refusal=refusal, varrun=varrun):
                r = run_erase(refusal=refusal, varrun=varrun)
                self.assertEqual(r["semodule"][-1], "-n -X 200 -s targeted -r olivares")

    def test_a_failed_import_is_named_and_the_erase_still_tries_the_module_and_exits_0(self):
        r = run_erase(import_rc=1, refusal="libsepol.context_from_record: type olivares_grpc_port_t is not defined")
        self.assertEqual(r["exit"], 0)
        self.assertIn("olivares-selinux: semanage could not delete the local SELinux records", r["stderr"])
        self.assertEqual(r["semodule"][-1], "-n -X 200 -s targeted -r olivares")

    def test_an_erase_with_no_record_of_its_own_removes_the_module_and_says_nothing(self):
        export = "boolean -D\nport -D\nfcontext -a -f a -t httpd_sys_content_t -r 's0' '/srv/web(/.*)?'\n"
        r = run_erase(export=export)
        self.assertEqual((r["exit"], r["stderr"], r["imports"], r["restorecon"]), (0, "", [], []))
        self.assertEqual(r["modules"], DEPENDENCIES.strip().split("\n"))

    def test_a_store_without_the_module_is_left_as_it_is(self):
        r = run_erase(modules=DEPENDENCIES)
        self.assertEqual((r["exit"], r["stderr"], r["imports"], r["restorecon"], r["load_policy"]), (0, "", [], [], 0))
        self.assertEqual(r["semodule"], ["-s targeted -lfull"])

    def test_a_store_semodule_cannot_list_is_named(self):
        r = run_erase(unlisted=True)
        self.assertEqual(r["exit"], 0)
        self.assertIn("store locked", r["stderr"])
        self.assertIn("olivares-selinux: semodule could not list the SELinux policy store", r["stderr"])

    def test_varrun_convert_runs_only_where_it_exists(self):
        r = run_erase(varrun=True)
        self.assertEqual((r["varrun"], r["extra_varrun"]), (["targeted"], False))
        r = run_erase(varrun=False)
        self.assertEqual((r["varrun"], r["extra_varrun"]), ([], True))
        self.assertNotIn("varrun-convert", r["stderr"])

    def test_without_selinux_enabled_the_store_changes_and_nothing_is_loaded_or_relabeled(self):
        r = run_erase(enabled=False)
        self.assertIn("import -S targeted -N", r["semanage"])
        self.assertEqual(r["semodule"][-1], "-n -X 200 -s targeted -r olivares")
        self.assertEqual((r["load_policy"], r["restorecon"]), (0, []))


if __name__ == "__main__":
    unittest.main()
