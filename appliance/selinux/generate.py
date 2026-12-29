#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""generate.py writes the product's and the appliance's SELinux policy modules from their rule tables.

Every row of the three tables names its module in the `module` column (a table without the column is all olivares):
olivares, which the product's rpm pulls on any host with the targeted policy (the engine, its sessions, the person's
terminal, the tools and the product's data), and olivares_appliance, which only the Server installs beside it (first
boot, return points, the host administrator, the Cockpit and PAM helpers, and the appliance's own files and port
records). The tables are validated whole and each module is written from its rows: olivares.te/.fc/.if and
olivares_appliance.te/.fc/.if. olivares_appliance takes the olivares types it names from that module (its
gen_require); olivares names no type olivares_appliance declares, and a domain or a type is declared by one module.

access.tsv holds one row per rule: an allow, a type_transition or the boolean, fixed base-policy interface calls,
whose source and target are their arguments and whose perms column is the interface name, and role rows: system_r
(source) holding a domain application_domain or the command domain declares (target), written after the rules
(neither declaration authorizes a role).
contexts.tsv holds one row per file or port context, with how the module declares the type. From them this
script writes olivares.te, olivares.fc and olivares.if. Rows whose `via` column names a base-policy macro
(init_daemon_domain and init_nnp_daemon_domain for a service, application_domain for a program users run) are
written as that macro, once per domain; every other row is one rule, preceded by a comment with its id and
reason. The fixed PAM shadow row also calls the base policy's native reader assertion before its explicit read rule.
Rows whose via is command_domain are the command domain's entry points on bin_t and shell_exec_t: they declare
COMMAND_DOMAIN with domain_type and are written as rules. The hook_domain row is HOOK_DOMAIN's entry point on the engine's
program and declares it the same way, and the dr_domain row is DR_DOMAIN's.
The interface row is written inside optional_policy, after the rules. Python's standard library only.
expected-denials.tsv lists the refusals of denied.tsv a supported journey reaches. Each row is written as one dontaudit,
after the declarations, and nothing else writes a dontaudit: the access stays refused and leaves no AVC. A dontaudit
names no object, so it covers every object of the row's target type and class, not only the row's name.

It refuses a table the module must not carry, and then writes nothing: a rule kind other than allow,
type_transition, boolean or interface; a permissive or unconfined term outside the one interface call and the engine's
allow rows on its user manager (SCOPE_RUNNER on USER_MANAGER, USER_MANAGER_ACCESS alone); an interface
call other than INTERFACES' one, a second one, or one with a condition or via; a permission set that is not plain permission
names; the execution of a generic command type (bin_t, shell_exec_t), except by the command domain and, only into it,
by COMMAND_CALLERS, by the engine only into the terminal domain, which its helper names for the exec of a shell
(no type transition on the engine's exec of shell_exec_t), and by PORT_LABELER and SCOPE_RUNNER of bin_t in place,
never as an entry; the
execution of journalctl (JOURNALCTL) by any domain but JOURNAL_READER, or other than in place; a row by which the command domain enters another domain; a module type nothing declares; a
condition without its boolean; a backquote in text it copies (it would end an m4 quote); a repeated id; a
macro or declaration it does not write; a condition on a row a macro writes (the macro would drop it); a domain
under both a service macro and application_domain; an expected denial with a repeated id, a type or class that is not a
plain name, a module type nothing declares, a permission that is not one plain name or a backquote.

Usage:
  generate.py [--access FILE] [--contexts FILE] [--expected FILE] [--out DIR] [--check] [--declarations-only]
    writes <module>.te, <module>.fc and <module>.if for each module the tables have rows for
    --access, --contexts, --expected
                           the tables (default: access.tsv, contexts.tsv and expected-denials.tsv beside this script)
    --out DIR              where the files are written or compared (default: beside this script)
    --check                compare instead of writing; exit 1 when a committed file differs
    --declarations-only    write the module without the row rules: the baseline the hosted check subtracts. It keeps the
                           expected denials' dontaudit rules, so they cancel there like the declarations
Exit 0: written or equal. Exit 1: a refused table or a differing file. Exit 2: usage or an unreadable table.
"""
import argparse
import copy
import json
import os
import re
import sys

MODULE_NAME = "olivares"
APPLIANCE_MODULE = "olivares_appliance"
# The product's module first: olivares_appliance requires its types.
MODULES = (MODULE_NAME, APPLIANCE_MODULE)
MODULE_SUMMARIES = {
    MODULE_NAME: "Olivares AI: the product engine, its sessions, the person's terminal, the AI tools and the product's data.",
    APPLIANCE_MODULE: "Olivares AI Server: first boot, return points, the host administrator, the Cockpit and PAM helpers"
                      " and the appliance's own files and ports.",
}
MODULE_VERSION = "1.0.0"
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
# packaging/selinux: what scripts/build-selinux-package.sh builds olivares-selinux from in the Community export, which
# never holds appliance/ (it ships in olivares-server): the two modules' sources, this directory's spec (a release
# builds it --without appliance; the package channels build olivares-appliance-selinux from it too while no Server
# release of the version is published) and builder.json, the recipe's pinned almalinux:10 builder and the selinux-policy
# builds of its lock that build-rpm.sh installs. Written and held (--check) here, so the export builds the modules the
# Server carries.
PACKAGING = os.path.join(ROOT, "packaging", "selinux")
TOOLCHAIN = os.path.join(ROOT, "appliance", "images", "toolchain", "almalinux10")
# The installed-confinement gate's reading of the refusals the dontaudit rules hide (scripts/confinement-gate/hidden.py)
# runs in the Community export too, which holds no appliance/: its table is written beside it, from expected-denials.tsv
# (each rule and the names its row gives) and denied.tsv (the accesses refused on purpose), and held (--check) here.
GATE_TABLE = os.path.join(ROOT, "scripts", "confinement-gate", "denials.tsv")
DENIED_COLUMNS = ("id", "source", "target", "class", "perm")
BUILDER_PACKAGES = ("selinux-policy", "selinux-policy-targeted", "selinux-policy-devel")
# The build tools the spec's build needs (rpmbuild, the policy Makefile's make, checkpolicy and m4, the .pp's bzip2).
# They and every package dnf installs or upgrades with them on the pinned almalinux:10 image are the lock's
# policy_builder_packages (relock-almalinux.py moves them), so the policy package is built from the lock alone.
BUILDER_TOOLS = ("rpm-build", "make", "bzip2", "checkpolicy", "m4")

KINDS = ("allow", "type_transition", "boolean", "interface", "role")
# A role row authorizes system_r, the role of the service that executes the domain (TOOL-09); no other role.
ROLE = re.compile(r"^system_r$")
# Fixed base-policy interface calls: the host-administrator helper uses the distribution's useradd and passwd.
# unconfined_run_to is the one call admitted with an unconfined term; no row makes it since the operator's CLI was
# removed, and test_generate.py holds the refusals around it. Repeating one call is refused, and no other interface is
# admitted.
INTERFACES = (("unconfined_run_to", "olivares_cli_t", "olivares_cli_exec_t"),
              ("usermanage_domtrans_useradd", "olivares_host_admin_t", "-"),
              ("usermanage_domtrans_passwd", "olivares_host_admin_t", "-"),)
# The optional blocks declare every external type or attribute their expansions reference.
INTERFACE_REQUIRES = {
    "usermanage_domtrans_useradd": "type useradd_t, useradd_exec_t;",
    "usermanage_domtrans_passwd": "type passwd_t, passwd_exec_t;",
}
# The base policy's native assertion is separate from the explicit read-only shadow rule.
SHADOW_READER = "auth_reader_shadow"
# Tool commands and engine commands have separate process labels: tool process monitoring
# must never reach an engine child carrying credentials.
COMMAND_DOMAIN, COMMAND_VIA = "olivares_cmd_t", "command_domain"
ENGINE_COMMAND_DOMAIN = "olivares_engine_cmd_t"
COMMAND_CALLERS = ("olivares_tool_t", "olivares_t")
# The engine's network git runs in two more generic-entry domains (the regression), gitpublish's and the skills import's: bin_t
# is their entry point and they enter no other domain, like the command domain, but no type transition reaches them: only
# NET_GIT_CALLER enters them, by naming one for its next exec (process setexec, then transition).
NET_GIT_DOMAINS, NET_GIT_CALLER = ("olivares_gitpub_t", "olivares_git_import_t"), "olivares_t"
# A person's terminal shell: shell_exec_t is its entry point and it enters no other domain. No type transition reaches it
# either: the engine's confine helper names it for its exec of the shell, so a shell the engine runs without naming it
# (the engine has no execute_no_trans on shell_exec_t) is refused, and only this domain writes a person's home.
TERMINAL_DOMAIN = "olivares_terminal_t"
# A session's checkpoint git: a generic-entry domain like the network git's, which only NET_GIT_CALLER enters by naming it
# for its exec of git, and which writes only the engine's checkpoint repositories and has no network. Every other generic
# program the engine runs (its MCP stdio servers among them) stays in the engine's command domain, which may not reach them.
CHECKPOINT_GIT_DOMAIN = "olivares_checkpoint_git_t"
# The engine's PostgreSQL client programs (pg_dump for a backup; pg_restore to check a dump, read its folders, restore it
# and drill a restore): a generic-entry domain like the checkpoint git's, which only NET_GIT_CALLER enters by naming it for
# its exec of one of them. It alone of the engine's programs reaches the engine's database (postgresql_port_t, the local
# server's socket) and the dump's descriptor in backups/, and it reaches no session; the engine's command domain, where
# its MCP stdio servers run, reaches neither (N-ENGCMD-ENGINE-DB).
PG_BACKUP_DOMAIN = "olivares_pgbackup_t"
# The llama.cpp or vLLM an administrator installed, which the engine runs (olivares tool start): a generic-entry domain
# that the engine's confine helper names for its exec of the program, as for the terminal's shell. It alone of the engine's
# programs listens, and it alone reaches its folder below model-servers/ and the sockets its processes make there; the
# engine's command domain, where the MCP stdio servers and a session's Git run, does neither.
MODEL_SERVER_DOMAIN = "olivares_model_server_t"
NAMED_DOMAINS = NET_GIT_DOMAINS + (CHECKPOINT_GIT_DOMAIN, PG_BACKUP_DOMAIN, MODEL_SERVER_DOMAIN, TERMINAL_DOMAIN)
GENERIC_DOMAINS = (COMMAND_DOMAIN, ENGINE_COMMAND_DOMAIN) + NAMED_DOMAINS
# A native session's scope (modules/sessions/session_scope_linux.go): the engine names its own domain for its exec of
# systemd-run --user --scope, which asks the engine user's user manager for the scope and runs the engine's own program
# in it, so the chain never changes domain (a change would have the kernel check every descriptor the engine hands the
# session again). SCOPE_RUNNER may therefore execute bin_t in place (IN_PLACE_PERMS, never as an entry point); a plain
# exec still enters the engine's command domain by its type transition.
SCOPE_RUNNER = "olivares_t"
# The engine user's user manager (systemd --user) runs in the domain the targeted policy gives that account's login:
# unconfined_t for a service account (measured on AlmaLinux 10.2 with selinux-policy 42.1.27, 2026-12-03). SCOPE_RUNNER
# alone connects to it and is checked by it (its system class): these allow rows are the module's one exception to the
# refusal of an unconfined term, and no other source, class or permission on it is admitted.
USER_MANAGER = "unconfined_t"
USER_MANAGER_ACCESS = frozenset({("unix_stream_socket", "connectto"), ("system", "start"), ("system", "status")})
# A backup's accounts tree, the persons' homes in it included: the engine packs and restores it in a child of its own
# program in this domain. Only the engine enters it, by naming it for that exec (process setexec, then transition, as for
# NAMED_DOMAINS); that program is its one entry point; it enters no other domain.
DR_DOMAIN, DR_ENTRY, DR_VIA = "olivares_dr_t", "olivares_exec_t", "dr_domain"
# The user-mode network stack of a session's route (pasta, modules/sessions/egress/route_linux.go) runs in the domain
# the distribution's passt-selinux gives it; the engine enters it only by executing pasta_exec_t.
ROUTE_DOMAIN = "pasta_t"
# The offline document converter (core/runtime/documents/convert.go): the engine's confine helper runs the packaged
# standalone Python interpreter in this domain via its own entry point (olivares_documents_exec_t). It has no network
# and reaches no engine data, workspace or tool home; it reads document bytes from stdin and writes Markdown to stdout.
DOCUMENTS_DOMAIN = "olivares_documents_t"
# setexec lets the engine name any domain it may transition to, so that set is pinned.
ENGINE_TARGETS = ("olivares_tool_t", DOCUMENTS_DOMAIN, ENGINE_COMMAND_DOMAIN, ROUTE_DOMAIN) + NAMED_DOMAINS + (DR_DOMAIN,)
# Base-policy attributes a row may name as its target, each declared as an attribute in the module's requirements:
# port_type, every port label, for a session's commands and a person's terminal, which reach the organisation's network
# on any port (ROUTE rows), and for the engine's outbound TCP (PROD-78), since which hosts and ports a server reaches is
# the organisation's network's to decide. exec_type, every program's type, for the engine's getattr alone (PROD-81): the
# confine helper's PATH judgement stats the program each link of the system's program folders leads to. filesystem_type,
# every file system, and file_type, the label of one mounted with context=, for the engine's remount alone (SCOPE-20,
# SCOPE-26): a confined child's mounts are made read-only, but for a /proc (LEFT_OUT).
EXTERNAL_ATTRIBUTES = ("port_type", "exec_type", "filesystem_type", "file_type")
# A row whose target is port_type and whose source is not the engine itself is written without the ports the engine and
# the Server use on the host itself: its
# console, gRPC, node listener and model runtime ports, Nginx Proxy Manager's admin UI, and the engine's database (a local PostgreSQL
# listens only on a postgresql_port_t port under SELinux, its default 5432 or a configured one). A folder's terminal and
# the commands of a session on the server's network share the host's loopback, where those listen, and SELinux checks a
# port, not an address: a terminal never reaches the engine's database, password or not.
# A PostgreSQL elsewhere on 5432 is out of reach for the same reason; a project's own database on another port is not.
SERVER_PORTS = ("olivares_app_admin_port_t", "olivares_console_port_t", "olivares_grpc_port_t",
                "olivares_model_runtime_port_t", "olivares_node_port_t", "postgresql_port_t")
# The types an attribute is written without. proc_t is both a filesystem_type and a file_type, and the engine remounts no
# /proc (N-PVIEW-REMOUNT; kernelFilesystems, core/runtime/confine/rest_read_only_linux.go).
LEFT_OUT = {"port_type": SERVER_PORTS, "filesystem_type": ("proc_t",), "file_type": ("proc_t",)}


def target_expression(target, source=None):
    """The target as the module writes it: an attribute of LEFT_OUT less its types, except port_type in the engine's own
    rows (PROD-78: the Server's ports are its own), any other target as it is."""
    if target not in LEFT_OUT or (target == "port_type" and source == "olivares_t"):
        return target
    return "{ " + target + " " + " ".join("-" + t for t in LEFT_OUT[target]) + " }"
# The PEP hook client: the command domain's exec of the engine's program enters the hook domain, whose one entry point
# that program is. It is entered no other way and enters no other domain.
HOOK_DOMAIN, HOOK_ENTRY, HOOK_VIA = "olivares_hook_t", "olivares_exec_t", "hook_domain"
# The in-container hook has the host hook's narrow program contract, but MCS limits its
# container_file_t access to its own container's categories.
CONTAINER_HOOK_DOMAIN, CONTAINER_HOOK_VIA = "olivares_container_hook_t", "mcs_constrained"
CONTAINER_HOOK_ENTRY = "olivares_container_hook_exec_t"
CONTAINER_RELAY_DOMAIN, CONTAINER_RELAY_VIA = "olivares_container_relay_t", "container_relay"
# The types of the installed programs the relay may enter olivares_tool_t through.
RELAY_TOOL_TYPES = ("olivares_tool_exec_t", "olivares_tool_claude_exec_t", "olivares_tool_opencode_exec_t", "olivares_tool_vibe_exec_t")
NO_EXIT_DOMAINS = GENERIC_DOMAINS + (HOOK_DOMAIN, CONTAINER_HOOK_DOMAIN, DR_DOMAIN, DOCUMENTS_DOMAIN)
MACROS = ("init_daemon_domain", "init_nnp_daemon_domain", "application_domain", SHADOW_READER, COMMAND_VIA, HOOK_VIA,
          CONTAINER_HOOK_VIA, CONTAINER_RELAY_VIA, DR_VIA)
DECLARATIONS = ("init_daemon_domain", "application_domain", "files_type", "entrypoint_file", "files_config_file", "files_security_file",
                "systemd_unit_file", "corenet_port")
FILE_TYPES = ("all", "--", "-d", "-s", "-l", "-p", "-b", "-c")
GENERIC_COMMANDS = ("bin_t", "shell_exec_t", "container_file_t")
# The Cockpit sessions helper runs the distribution's journalctl, which the pinned base policy labels journalctl_exec_t (its
# own journalctl module; manifest M-1096, checked against the installed file contexts by compare_rules labels). It runs
# it in place, in its own domain: execute and execute_no_trans, never as an entry point and with no transition, so
# journalctl holds exactly the helper's rows (read the journal, answer the engine's connection). No other domain runs it,
# and the helper runs no generic command type.
JOURNAL_READER, JOURNALCTL = "olivares_helper_cockpit_t", "journalctl_exec_t"
IN_PLACE_PERMS = {"execute", "execute_no_trans", "getattr", "map", "open", "read"}
# The console port helper's domain runs semodule, which runs the distribution's sefcontext_compile (bin_t), in place.
PORT_LABELER = "olivares_port_label_t"
EXECUTE = ("execute", "execute_no_trans", "entrypoint")
FORBIDDEN = re.compile(r"permissive|unconfined", re.I)
NAME = re.compile(r"^[a-z][a-z0-9_]*$")
# The base policy names some types with capitals (NetworkManager_t, networkmanager.te); the module's own types stay lowercase.
TYPE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
PORT = re.compile(r"^(tcp|udp) [0-9]+(-[0-9]+)?$")
ACCESS_COLUMNS = ("id", "kind", "source", "target", "class", "perms", "condition", "via", "rationale", "module")
CONTEXTS_COLUMNS = ("id", "path", "file_type", "type", "entry", "declare", "base_type", "used_by", "note", "module")
EXPECTED_COLUMNS = ("deny", "source", "target", "class", "perm", "name", "reason", "module")
# A column a table may leave out, and the value its rows then have.
OPTIONAL_COLUMNS = {"module": MODULE_NAME}

LICENSE = "# SPDX-FileCopyrightText: 2026 Olivares AI\n# SPDX-License-Identifier: AGPL-3.0-only\n"


class Refused(Exception):
    """A table the module must not carry; each reason names the row."""

    def __init__(self, reasons):
        super().__init__("\n".join(reasons))
        self.reasons = reasons


def read_table(path, columns):
    """Returns the rows of a tab-separated table as dicts of the named columns. Lines starting with # are
    comments; other columns are ignored, so the evidence copies of the tables read the same."""
    try:
        with open(path, encoding="utf-8") as f:
            lines = [line.rstrip("\n") for line in f if line.strip() and not line.startswith("#")]
    except OSError as e:
        raise SystemExit(f"generate.py: cannot read {path}: {e}") from None
    if not lines:
        raise SystemExit(f"generate.py: {path} has no header")
    header = lines[0].split("\t")
    missing = [c for c in columns if c not in header and c not in OPTIONAL_COLUMNS]
    if missing:
        raise SystemExit(f"generate.py: {path} lacks the columns {', '.join(missing)}")
    index = {c: header.index(c) for c in columns if c in header}
    rows = []
    # A row may leave out the optional columns that end the header (a row added to a table written before them).
    optional_tail = 0
    while optional_tail < len(header) and header[len(header) - 1 - optional_tail] in OPTIONAL_COLUMNS:
        optional_tail += 1
    for n, line in enumerate(lines[1:], start=2):
        fields = line.split("\t")
        if len(header) - optional_tail <= len(fields) < len(header):
            fields += [OPTIONAL_COLUMNS[c] for c in header[len(fields):]]
        if len(fields) != len(header):
            raise SystemExit(f"generate.py: {path}: data line {n} has {len(fields)} fields, the header {len(header)}")
        row = {c: fields[i] for c, i in index.items()}
        for c in columns:
            row.setdefault(c, OPTIONAL_COLUMNS.get(c, ""))
        rows.append(row)
    return rows


class Module:
    """The module a validated pair of tables describes."""

    def __init__(self, access, contexts, expected=()):
        self.access, self.contexts, self.expected = access, contexts, list(expected)
        self.name = MODULE_NAME
        self.reasons = []
        self.domains = []       # (domain, entry type, [row ids], nnp) in table order
        self.macro = {}         # domain -> the macro that declares it: init_daemon_domain or application_domain
        self.types = []         # (type, declaration, [context ids]) in table order
        self.booleans = {}      # name -> (default, row)
        self.rules = []         # rows written as rules, in table order
        self.interfaces = []    # fixed base-policy interface rows, written inside optional_policy
        self.interface_calls = set()
        self.roles = []         # role rows, written after the rules
        self.command = {}       # generic-entry domain -> its entry rows (via command_domain), which declare it
        self.hook = []          # the hook domain's entry row (via hook_domain), which declares it
        self.containerHook = []  # the in-container hook's entry row (via mcs_constrained)
        self.containerRelay = []  # the container network relay's engine entry row (via container_relay)
        self.dr = []            # the backup trees' domain's entry row (via dr_domain), which declares it
        self._validate()
        if not self.reasons:
            self._split()
        if self.reasons:
            raise Refused(self.reasons)

    # --- the two modules ----------------------------------------------------------------------------------
    def declared(self):
        """The module types this module declares: its domains, their entry points and its file and port types."""
        names = {d for d, _, _, _ in self.domains} | {e for _, e, _, _ in self.domains} | {t for t, _, _ in self.types}
        names |= set(self.command)
        names |= {HOOK_DOMAIN} if self.hook else set()
        names |= {CONTAINER_HOOK_DOMAIN} if self.containerHook else set()
        names |= {CONTAINER_RELAY_DOMAIN} if self.containerRelay else set()
        names |= {DR_DOMAIN} if self.dr else set()
        return names

    def _module_of(self):
        """Each row id's and context id's module, and each declared type's: the module of the rows that declare it."""
        of = {r["id"]: r["module"] for r in self.access}
        of.update({c["id"]: c["module"] for c in self.contexts})
        owner = {}
        for d, e, ids, _ in self.domains:
            owner[d] = owner[e] = of[ids[0]]
        for domain, ids in self.command.items():
            owner[domain] = of[ids[0]]
        for domain, ids in ((HOOK_DOMAIN, self.hook), (CONTAINER_HOOK_DOMAIN, self.containerHook),
                            (CONTAINER_RELAY_DOMAIN, self.containerRelay), (DR_DOMAIN, self.dr)):
            if ids:
                owner[domain] = of[ids[0]]
        for t, _, ids in self.types:
            owner.setdefault(t, of[ids[0]])
        return of, owner

    def _split(self):
        """Refuses a row of an unknown module, a domain declared from rows of both modules, and a row or an expected
        denial of olivares that names a type olivares_appliance declares."""
        of, owner = self._module_of()
        for rid, module in of.items():
            if module not in MODULES:
                self.refuse(rid, f"module {module!r} is not {' or '.join(MODULES)}")
        for d, e, ids, _ in self.domains:
            if len({of[i] for i in ids}) > 1:
                self.refuse(ids[0], f"{d} is declared by rows of both modules")
        for c in self.contexts:
            if c["entry"] == "module" and c["declare"] in ("init_daemon_domain", "application_domain") and \
                    owner.get(c["type"]) != c["module"]:
                self.refuse(c["id"], f"{c['type']} is the entry point of a domain of {owner.get(c['type'])}, "
                                     f"not of {c['module']}")
        for r in self.rules + self.interfaces + self.roles:
            names = [r["source"], r["target"]]
            if r["kind"] == "type_transition":
                names.append(r["perms"].split(" ", 1)[0])
            for t in names:
                if r["module"] == MODULE_NAME and owner.get(t) == APPLIANCE_MODULE:
                    self.refuse(r["id"], f"{t} is a type of {APPLIANCE_MODULE}; a row of {MODULE_NAME} cannot name it")
        for e in self.expected:
            for t in (e["source"], e["target"]):
                if e["module"] == MODULE_NAME and owner.get(t) == APPLIANCE_MODULE:
                    self.refuse(e["deny"], f"{t} is a type of {APPLIANCE_MODULE}; a denial of {MODULE_NAME} cannot name it")

    def modules(self):
        """The module each name of MODULES has rows for, in that order, each written from its own rows."""
        of, owner = self._module_of()
        parts = {}
        for name in MODULES:
            part = copy.copy(self)
            part.name = name
            part.domains = [d for d in self.domains if of[d[2][0]] == name]
            part.macro = {d: m for d, m in self.macro.items() if owner.get(d) == name}
            part.types = [t for t in self.types if owner.get(t[0]) == name]
            part.booleans = {b: v for b, v in self.booleans.items() if v[1]["module"] == name}
            part.rules = [r for r in self.rules if r["module"] == name]
            part.interfaces = [r for r in self.interfaces if r["module"] == name]
            part.roles = [r for r in self.roles if r["module"] == name]
            part.command = {d: ids for d, ids in self.command.items() if owner[d] == name}
            part.hook = self.hook if owner.get(HOOK_DOMAIN) == name else []
            part.containerHook = self.containerHook if owner.get(CONTAINER_HOOK_DOMAIN) == name else []
            part.containerRelay = self.containerRelay if owner.get(CONTAINER_RELAY_DOMAIN) == name else []
            part.dr = self.dr if owner.get(DR_DOMAIN) == name else []
            part.expected = [e for e in self.expected if e["module"] == name]
            part.contexts = [c for c in self.contexts if c["module"] == name]
            part.access = [r for r in self.access if r["module"] == name]
            if part.access or part.contexts:
                parts[name] = part
        return parts

    def refuse(self, rid, reason):
        self.reasons.append(f"{rid}: {reason}")

    # --- validation ---------------------------------------------------------------------------------------
    def _validate(self):
        seen, callers = set(), []
        for r in self.access:
            rid = r["id"]
            if rid in seen:
                self.refuse(rid, "repeated row id")
            seen.add(rid)
            call = r["kind"] == "interface" and (r["perms"], r["source"], r["target"]) in INTERFACES
            # The engine's access to its user manager, the one target that may name an unconfined type.
            manager = ((r["kind"], r["source"], r["target"]) == ("allow", SCOPE_RUNNER, USER_MANAGER) and
                       not r["condition"] and not r["via"] and bool(r["perms"].split()) and
                       all((r["class"], p) in USER_MANAGER_ACCESS for p in r["perms"].split()))
            for column in ("kind", "source", "target", "class", "perms", "condition", "via"):
                if FORBIDDEN.search(r[column]) and not (call and column == "perms") and not (manager and column == "target"):
                    self.refuse(rid, f"{column} names permissive or unconfined outside the one interface call")
            for column in ("rationale",):
                if "`" in r[column]:
                    self.refuse(rid, "a backquote would break the module's m4 quoting")
            if r["kind"] not in KINDS:
                self.refuse(rid, f"rule kind {r['kind']!r} is not allow, type_transition, boolean, interface or role")
                continue
            if r["kind"] == "role":
                if not ROLE.match(r["source"]) or not NAME.match(r["target"]) or (r["class"], r["perms"]) != ("-", "-") \
                        or r["condition"] or r["via"]:
                    self.refuse(rid, "a role row is the role system_r and a domain, with no class, permissions, "
                                     "condition or via")
                else:
                    self.roles.append(r)
                continue
            if r["kind"] == "interface":
                if not call or r["class"] != "-":
                    name, _, _ = INTERFACES[0]
                    self.refuse(rid, f"interface {r['perms']}({r['source']}, {r['target']}) is not the one call the module "
                                     f"makes, {name}({INTERFACES[0][1]}, {INTERFACES[0][2]})")
                elif r["condition"] or r["via"]:
                    self.refuse(rid, "an interface row carries no condition and no via")
                elif (r["perms"], r["source"], r["target"]) in self.interface_calls:
                    self.refuse(rid, "a second interface row with the same call")
                else:
                    self.interfaces.append(r)
                    self.interface_calls.add((r["perms"], r["source"], r["target"]))
                continue
            if r["via"] and r["via"] not in MACROS and not FORBIDDEN.search(r["via"]):
                self.refuse(rid, f"via {r['via']} is not a macro the generator writes")
            if r["via"] in MACROS and r["condition"]:
                self.refuse(rid, f"condition {r['condition']} on a row the {r['via']} macro writes; "
                                 "the macro cannot carry a condition")
            if r["via"] == SHADOW_READER and (
                    (r["kind"], r["source"], r["target"], r["class"]) !=
                    ("allow", "olivares_native_pam_t", "shadow_t", "file") or
                    set(r["perms"].split()) != {"getattr", "open", "read"}):
                self.refuse(rid, "auth_reader_shadow is only the fixed worker's read on shadow_t:file")
            if r["kind"] == "boolean":
                if not NAME.match(r["source"]) or r["perms"] not in ("true", "false"):
                    self.refuse(rid, "a boolean row is <name> with the default true or false")
                else:
                    self.booleans[r["source"]] = (r["perms"], r)
                continue
            for column in ("source", "target", "class"):
                self._name(rid, column, r[column], NAME if column == "class" else TYPE_NAME)
            if r["kind"] == "allow":
                perms = r["perms"].split()
                if not perms or any(not NAME.match(p) for p in perms):
                    self.refuse(rid, "permission set is not plain permission names")
                elif r["source"] == CONTAINER_RELAY_DOMAIN and r["target"] == "container_file_t" and r["class"] == "file" and "map" in perms:
                    self.refuse(rid, "olivares_container_relay_t may not map an image program")
                elif (r["target"] in GENERIC_COMMANDS and r["class"] == "file"
                      and any(p in EXECUTE for p in perms)):
                    if r["source"] in COMMAND_CALLERS and not {"execute_no_trans", "entrypoint"} & set(perms):
                        callers.append(r)
                    elif r["source"] == CONTAINER_RELAY_DOMAIN and r["target"] == "container_file_t" and perms == ["execute"]:
                        pass
                    elif r["source"] == PORT_LABELER and r["target"] == "bin_t" \
                            and set(perms) <= IN_PLACE_PERMS and not r["via"]:
                        pass
                    elif r["source"] == SCOPE_RUNNER and r["target"] == "bin_t" \
                            and set(perms) <= IN_PLACE_PERMS and not r["via"]:
                        pass  # systemd-run in place, by the engine naming its own domain (SCOPE_RUNNER)
                    elif r["source"] not in GENERIC_DOMAINS:
                        self.refuse(rid, f"{r['source']} may not execute {r['target']}, a generic command type")
                elif (r["target"] == JOURNALCTL and r["class"] == "file" and any(p in EXECUTE for p in perms)
                      and (r["source"] != JOURNAL_READER or not set(perms) <= IN_PLACE_PERMS or r["via"])):
                    self.refuse(rid, f"only {JOURNAL_READER} runs {JOURNALCTL}, in place and never as an entry point")
            else:
                parts = r["perms"].split(" ", 1)
                if not TYPE_NAME.match(parts[0]) or (len(parts) == 2 and not re.match(r'^"[^"`\s]+"$', parts[1])):
                    self.refuse(rid, "a type_transition row names one type and at most one quoted object name")
        entered = {(r["source"], r["target"]) for r in self.access if (r["kind"], r["class"], r["perms"]) ==
                   ("type_transition", "process",
                    ENGINE_COMMAND_DOMAIN if r["source"] == "olivares_t" else COMMAND_DOMAIN)
                   and r["source"] in COMMAND_CALLERS}
        missing_transition = next((r for r in self.access if r["kind"] == "allow" and r["class"] == "file" and
                                  "entrypoint" in r["perms"].split() and r["target"] == "container_file_t" and
                                  ("olivares_tool_t", "container_file_t") not in entered), None)
        if missing_transition is not None:
            self.refuse(missing_transition["id"], f"{missing_transition['source']} may execute container_file_t only into {COMMAND_DOMAIN}")
        # The engine executes a shell only into the terminal domain, which its helper names for that exec.
        terminal_shell = any((r["kind"], r["source"], r["target"], r["class"], r["via"]) ==
                             ("allow", TERMINAL_DOMAIN, "shell_exec_t", "file", COMMAND_VIA) for r in self.access)
        for r in callers:
            if (r["source"], r["target"]) == (NET_GIT_CALLER, "shell_exec_t") and terminal_shell:
                continue
            if (r["source"], r["target"]) not in entered:
                self.refuse(r["id"], f"{r['source']} may execute {r['target']} only into {ENGINE_COMMAND_DOMAIN if r['source'] == 'olivares_t' else COMMAND_DOMAIN}")
        hook_exec = any((r["kind"], r["source"], r["target"], r["class"], r["perms"]) ==
                        ("type_transition", COMMAND_DOMAIN, HOOK_ENTRY, "process", HOOK_DOMAIN) for r in self.access)
        container_hook_exec = {r["source"] for r in self.access if
                               (r["kind"], r["target"], r["class"], r["perms"]) ==
                               ("type_transition", CONTAINER_HOOK_ENTRY, "process", CONTAINER_HOOK_DOMAIN)}
        for r in self.access:
            perms = set(r["perms"].split())
            if ((r["kind"] == "type_transition" and r["class"] == "process" and
                   r["perms"].split(" ", 1)[0] in NAMED_DOMAINS) or
                  (r["kind"] == "allow" and r["target"] in NAMED_DOMAINS and r["source"] != NET_GIT_CALLER and
                   (r["class"] == "process2" or (r["class"] == "process" and
                    {"transition", "dyntransition"} & perms)))):
                target = r["perms"].split(" ", 1)[0] if r["kind"] == "type_transition" else r["target"]
                self.refuse(r["id"], f"{target} is entered only by {NET_GIT_CALLER} naming it for its next exec")
            elif (r["kind"] == "allow" and r["target"] == ENGINE_COMMAND_DOMAIN and
                  r["source"] != "olivares_t" and
                  (r["class"] == "process2" or
                   (r["class"] == "process" and {"transition", "dyntransition"} & perms))):
                self.refuse(r["id"], f"{ENGINE_COMMAND_DOMAIN} is entered only by olivares_t")
            elif (r["kind"] == "allow" and r["source"] == NET_GIT_CALLER and r["target"] not in ENGINE_TARGETS and
                  r["target"] != CONTAINER_RELAY_DOMAIN and
                  (r["class"] == "process2" or (r["class"] == "process" and
                   {"transition", "dyntransition"} & perms))):
                self.refuse(r["id"], f"{NET_GIT_CALLER} enters only {', '.join(ENGINE_TARGETS[:-1])} or {ENGINE_TARGETS[-1]}")
            elif r["source"] == CONTAINER_RELAY_DOMAIN and (
                    (r["kind"] == "type_transition" and r["class"] == "process") or
                    (r["kind"] == "allow" and (r["class"] == "process2" or (r["class"] == "process" and
                     {"transition", "dyntransition", "setexec"} & perms)))):
                if not (
                        (r["kind"] == "type_transition" and
                         r["target"] in RELAY_TOOL_TYPES and
                         r["perms"].split(" ", 1)[0] == "olivares_tool_t") or
                        (r["kind"] == "allow" and r["target"] == "olivares_tool_t" and
                         ((r["class"] == "process" and perms == {"transition"}) or
                          (r["class"] == "process2" and perms <= {"nnp_transition", "nosuid_transition"})))):
                    self.refuse(r["id"], f"{CONTAINER_RELAY_DOMAIN} exits only to olivares_tool_t through {', '.join(RELAY_TOOL_TYPES[:-1])} or {RELAY_TOOL_TYPES[-1]}")
            elif ((r["kind"] == "type_transition" and r["class"] == "process" and
                 r["perms"].split(" ", 1)[0] == CONTAINER_RELAY_DOMAIN) or
                    (r["kind"] == "allow" and r["target"] == CONTAINER_RELAY_DOMAIN and r["source"] != CONTAINER_RELAY_DOMAIN and
                     (r["class"] == "process2" or (r["class"] == "process" and {"transition", "dyntransition"} & perms)))):
                if (r["source"] != "container_runtime_t" or r["kind"] != "allow" or not (
                        (r["class"] == "process" and perms == {"transition"}) or
                        (r["class"] == "process2" and perms <= {"nnp_transition", "nosuid_transition"}))):
                    self.refuse(r["id"], f"{CONTAINER_RELAY_DOMAIN} is entered only by runc, never by a tool")
            elif ((r["kind"] == "type_transition" and r["class"] == "process" and
                 r["perms"].split(" ", 1)[0] == CONTAINER_HOOK_DOMAIN) or
                    (r["kind"] == "allow" and r["target"] == CONTAINER_HOOK_DOMAIN and r["source"] != CONTAINER_HOOK_DOMAIN and
                     (r["class"] == "process2" or (r["class"] == "process" and {"transition", "dyntransition"} & perms)))):
                if (r["source"] not in (COMMAND_DOMAIN, COMMAND_CALLERS[0]) or not (
                        (r["kind"] == "type_transition" and r["target"] == CONTAINER_HOOK_ENTRY) or
                        (r["kind"] == "allow" and r["class"] == "process" and perms == {"transition"}) or
                        (r["kind"] == "allow" and r["class"] == "process2" and
                         perms <= {"nnp_transition", "nosuid_transition"}))):
                    self.refuse(r["id"], f"{CONTAINER_HOOK_DOMAIN} is entered only by a container command's exec of {CONTAINER_HOOK_ENTRY}")
            elif ((r["kind"] == "type_transition" and r["class"] == "process" and
                 r["perms"].split(" ", 1)[0] == HOOK_DOMAIN) or
                    (r["kind"] == "allow" and r["target"] == HOOK_DOMAIN and r["source"] != HOOK_DOMAIN and
                     (r["class"] == "process2" or (r["class"] == "process" and {"transition", "dyntransition"} & perms)))):
                if r["source"] != COMMAND_DOMAIN or not (
                        (r["kind"] == "type_transition" and r["target"] == HOOK_ENTRY) or
                        (r["kind"] == "allow" and r["class"] == "process" and perms == {"transition"}) or
                        (r["kind"] == "allow" and r["class"] == "process2" and
                         perms <= {"nnp_transition", "nosuid_transition"})):
                    self.refuse(r["id"], f"{HOOK_DOMAIN} is entered only by {COMMAND_DOMAIN}'s exec of {HOOK_ENTRY}")
            elif r["source"] == "olivares_tool_t" and r["target"] == HOOK_ENTRY:
                self.refuse(r["id"], "olivares_tool_t has no right on the engine binary")
            elif (r["kind"] == "allow" and r["source"] in (COMMAND_DOMAIN, "container_t", COMMAND_CALLERS[0]) and
                  (r["target"] == HOOK_ENTRY or r["target"] == CONTAINER_HOOK_ENTRY) and
                  r["class"] == "file" and (perms & {"execute_no_trans", "entrypoint"} or
                                           ("execute" in perms and not (
                                               hook_exec if r["target"] == HOOK_ENTRY else r["source"] in container_hook_exec)))):
                self.refuse(r["id"], f"{r['source']} may execute {r['target']} only into " +
                            (HOOK_DOMAIN if r["target"] == HOOK_ENTRY else CONTAINER_HOOK_DOMAIN))
            elif (r["kind"] == "allow" and r["source"] == CONTAINER_HOOK_DOMAIN and r["class"] == "file" and
                  "entrypoint" in perms and (r["via"] != CONTAINER_HOOK_VIA or r["target"] != CONTAINER_HOOK_ENTRY)):
                self.refuse(r["id"], f"{CONTAINER_HOOK_DOMAIN}'s one entry point is {CONTAINER_HOOK_ENTRY}, by its {CONTAINER_HOOK_VIA} row")
            elif (r["kind"] == "allow" and r["source"] == HOOK_DOMAIN and r["class"] == "file" and "entrypoint" in perms
                  and (r["via"] != HOOK_VIA or r["target"] != HOOK_ENTRY)):
                self.refuse(r["id"], f"{HOOK_DOMAIN}'s one entry point is {HOOK_ENTRY}, by its {HOOK_VIA} row")
            elif ((r["kind"] == "type_transition" and r["class"] == "process" and
                   r["perms"].split(" ", 1)[0] == DR_DOMAIN) or
                    (r["kind"] == "allow" and r["target"] == DR_DOMAIN and r["source"] != DR_DOMAIN and
                     (r["class"] == "process2" or (r["class"] == "process" and {"transition", "dyntransition"} & perms)))):
                if r["kind"] != "allow" or r["source"] != NET_GIT_CALLER or not (
                        (r["class"] == "process" and perms == {"transition"}) or
                        (r["class"] == "process2" and perms <= {"nnp_transition", "nosuid_transition"})):
                    self.refuse(r["id"], f"{DR_DOMAIN} is entered only by {NET_GIT_CALLER} naming it for its exec of {DR_ENTRY}")
            elif (r["kind"] == "allow" and r["source"] == DR_DOMAIN and r["class"] == "file" and "entrypoint" in perms
                  and (r["via"] != DR_VIA or r["target"] != DR_ENTRY)):
                self.refuse(r["id"], f"{DR_DOMAIN}'s one entry point is {DR_ENTRY}, by its {DR_VIA} row")
            elif r["source"] in NO_EXIT_DOMAINS and (
                    (r["kind"] == "type_transition" and r["class"] == "process") or
                    (r["kind"] == "allow" and (r["class"] == "process2" or (r["class"] == "process" and
                     {"transition", "dyntransition", "setexec"} & perms)))):
                self.refuse(r["id"], f"{r['source']} enters no other domain")
            elif (r["kind"], r["source"], r["target"], r["class"]) == ("type_transition", NET_GIT_CALLER, "shell_exec_t", "process"):
                self.refuse(r["id"], f"{NET_GIT_CALLER}'s exec of shell_exec_t enters only {TERMINAL_DOMAIN}, by naming it")
            elif (r["kind"] == "type_transition" and r["class"] == "process" and
                  r["perms"].split(" ", 1)[0] in (COMMAND_DOMAIN, ENGINE_COMMAND_DOMAIN) and
                  (r["source"] != ("olivares_t" if r["perms"] == ENGINE_COMMAND_DOMAIN else "olivares_tool_t") or
                   r["target"] not in GENERIC_COMMANDS)):
                self.refuse(r["id"], f"only the exec of bin_t or shell_exec_t by "
                            f"{'olivares_t' if r['perms'] == ENGINE_COMMAND_DOMAIN else 'olivares_tool_t'} enters {r['perms']}")
            elif (r["kind"] == "allow" and r["source"] in GENERIC_DOMAINS and r["class"] == "file" and
                  "entrypoint" in r["perms"].split() and r["via"] != COMMAND_VIA):
                self.refuse(r["id"], f"{r['source']}'s entry points are its command_domain rows")
        for r in self.access:
            if r["kind"] != "boolean" and r["condition"] and r["condition"] not in self.booleans:
                self.refuse(r["id"], f"condition {r['condition']} is not a boolean row")
        self._domains()
        self._contexts()
        declared = {d for d, _, _, _ in self.domains} | {e for _, e, _, _ in self.domains} | {t for t, _, _ in self.types}
        entry_types = {e for _, e, _, _ in self.domains} | {t for t, declaration, _ in self.types if declaration == "entrypoint_file"}
        for r in self.access:
            if (r["kind"] == "allow" and r["class"] == "file" and "entrypoint" in r["perms"].split() and
                    r["target"] in declared and r["target"] not in entry_types):
                self.refuse(r["id"], f"entrypoint target {r['target']} is declared without entry_type")
        for domain in self.command:
            self.macro[domain] = COMMAND_VIA
        if self.hook:
            self.macro[HOOK_DOMAIN] = HOOK_VIA
        if self.containerHook:
            self.macro[CONTAINER_HOOK_DOMAIN] = CONTAINER_HOOK_VIA
        if self.containerRelay:
            self.macro[CONTAINER_RELAY_DOMAIN] = CONTAINER_RELAY_VIA
        if self.dr:
            self.macro[DR_DOMAIN] = DR_VIA
        for r in self.roles:
            if self.macro.get(r["target"]) not in ("application_domain", COMMAND_VIA, HOOK_VIA, CONTAINER_HOOK_VIA, CONTAINER_RELAY_VIA,
                                                   DR_VIA):
                self.refuse(r["id"], f"role row names {r['target']}, not a module domain application_domain or the "
                                     "command domain declares")
        declared |= set(self.command)
        declared |= {HOOK_DOMAIN} if self.hook else set()
        declared |= {CONTAINER_HOOK_DOMAIN} if self.containerHook else set()
        declared |= {CONTAINER_RELAY_DOMAIN} if self.containerRelay else set()
        declared |= {DR_DOMAIN} if self.dr else set()
        for r in self.rules + self.interfaces:
            names = [r["source"], r["target"]]
            if r["kind"] == "type_transition":
                names.append(r["perms"].split(" ", 1)[0])
            for t in names:
                if t.startswith(MODULE_NAME + "_") and t not in declared:
                    self.refuse(r["id"], f"{t} is a module type that nothing declares")
        seen = set()
        for e in self.expected:
            deny = e["deny"]
            if deny in seen:
                self.refuse(deny, "repeated expected denial")
            seen.add(deny)
            for column in ("source", "target", "class"):
                value = e[column]
                if not (NAME if column == "class" else TYPE_NAME).match(value):
                    self.refuse(deny, f"{column} {value!r} is not a plain name")
                elif value.startswith(MODULE_NAME + "_") and value not in declared:
                    self.refuse(deny, f"{value} is a module type that nothing declares")
            if not NAME.match(e["perm"]):
                self.refuse(deny, f"perm {e['perm']!r} is not one plain permission name")
            if "`" in e["name"] + e["reason"]:
                self.refuse(deny, "a backquote would break the module's m4 quoting")

    def _name(self, rid, column, value, pattern):
        """A plain name; a module type must also be lowercase. Returns whether it passed."""
        if value.lower().startswith(MODULE_NAME + "_") and not NAME.match(value):
            self.refuse(rid, f"{column} {value!r} is a module type that is not lowercase")
            return False
        if not pattern.match(value) and not FORBIDDEN.search(value):
            self.refuse(rid, f"{column} {value!r} is not a plain name")
            return False
        return True

    def _domains(self):
        entry, nnp, ids, macros = {}, set(), {}, {}
        for r in self.access:
            if r["kind"] in ("boolean", "interface", "role"):
                continue
            if not r["via"] or r["via"] == SHADOW_READER:
                self.rules.append(r)
                continue
            if r["via"] == COMMAND_VIA:
                if (r["kind"], r["class"]) != ("allow", "file") or r["source"] not in GENERIC_DOMAINS or (
                        r["target"] not in GENERIC_COMMANDS or "entrypoint" not in r["perms"].split()):
                    self.refuse(r["id"], f"a command_domain row is the entrypoint of {', '.join(GENERIC_DOMAINS[:-1])} or {GENERIC_DOMAINS[-1]} on bin_t or "
                                         "shell_exec_t")
                    continue
                self.command.setdefault(r["source"], []).append(r["id"])
                self.rules.append(r)
                continue
            if r["via"] == CONTAINER_RELAY_VIA:
                if (r["kind"], r["source"], r["target"], r["class"]) != ("allow", CONTAINER_RELAY_DOMAIN, HOOK_ENTRY, "file") or (
                        "entrypoint" not in r["perms"].split()):
                    self.refuse(r["id"], f"a {CONTAINER_RELAY_VIA} row is {CONTAINER_RELAY_DOMAIN}'s entrypoint on {HOOK_ENTRY}")
                    continue
                self.containerRelay.append(r["id"])
                self.rules.append(r)
                continue
            if r["via"] == CONTAINER_HOOK_VIA:
                if (r["kind"], r["source"], r["target"], r["class"]) != ("allow", CONTAINER_HOOK_DOMAIN, CONTAINER_HOOK_ENTRY, "file") or (
                        "entrypoint" not in r["perms"].split()):
                    self.refuse(r["id"], f"a {CONTAINER_HOOK_VIA} row is {CONTAINER_HOOK_DOMAIN}'s entrypoint on {HOOK_ENTRY}")
                    continue
                self.containerHook.append(r["id"])
                self.rules.append(r)
                continue
            if r["via"] == HOOK_VIA:
                if (r["kind"], r["source"], r["target"], r["class"]) != ("allow", HOOK_DOMAIN, HOOK_ENTRY, "file") or (
                        "entrypoint" not in r["perms"].split()):
                    self.refuse(r["id"], f"a {HOOK_VIA} row is {HOOK_DOMAIN}'s entrypoint on {HOOK_ENTRY}")
                    continue
                self.hook.append(r["id"])
                self.rules.append(r)
                continue
            if r["via"] == DR_VIA:
                if (r["kind"], r["source"], r["target"], r["class"]) != ("allow", DR_DOMAIN, DR_ENTRY, "file") or (
                        "entrypoint" not in r["perms"].split()):
                    self.refuse(r["id"], f"a {DR_VIA} row is {DR_DOMAIN}'s entrypoint on {DR_ENTRY}")
                    continue
                self.dr.append(r["id"])
                self.rules.append(r)
                continue
            if r["via"] not in MACROS:
                continue
            if r["via"] == "init_daemon_domain":
                if r["kind"] == "allow" and r["class"] == "file" and "entrypoint" in r["perms"].split():
                    domain = r["source"]
                    entry[domain] = r["target"]
                elif r["kind"] == "allow" and r["source"] == "init_t" and r["class"] == "process":
                    domain = r["target"]
                elif r["kind"] == "type_transition" and r["source"] == "init_t" and r["class"] == "process":
                    domain = r["perms"]
                else:
                    self.refuse(r["id"], "not a row init_daemon_domain writes")
                    continue
            elif r["via"] == "application_domain":
                if r["kind"] == "allow" and r["class"] == "file" and "entrypoint" in r["perms"].split():
                    domain = r["source"]
                    entry[domain] = r["target"]
                else:
                    self.refuse(r["id"], "not a row application_domain writes")
                    continue
            else:
                if r["kind"] == "allow" and r["source"] == "init_t" and r["class"] == "process2":
                    domain = r["target"]
                    nnp.add(domain)
                else:
                    self.refuse(r["id"], "not a row init_nnp_daemon_domain writes")
                    continue
            family = "application_domain" if r["via"] == "application_domain" else "init_daemon_domain"
            if macros.setdefault(domain, family) != family:
                self.refuse(r["id"], f"{domain} is declared by both application_domain and init_daemon_domain")
                continue
            ids.setdefault(domain, []).append(r["id"])
        for domain, rows in ids.items():
            if domain not in entry:
                self.refuse(rows[0], f"{domain} has no entry point row (allow ... file entrypoint)")
                continue
            self.domains.append((domain, entry[domain], rows, domain in nnp))
            self.macro[domain] = macros[domain]

    def _contexts(self):
        seen, declared = set(), {}
        for c in self.contexts:
            cid = c["id"]
            if cid in seen:
                self.refuse(cid, "repeated context id")
            seen.add(cid)
            for column in ("type", "base_type", "declare", "entry"):
                if FORBIDDEN.search(c[column]):
                    self.refuse(cid, f"{column} names permissive or unconfined outside the one interface call")
            for column in ("path", "note", "used_by"):
                if "`" in c[column]:
                    self.refuse(cid, "a backquote would break the module's m4 quoting")
            if not self._name(cid, "type", c["type"], TYPE_NAME):
                continue
            if c["entry"] == "base":
                continue
            if c["entry"] not in ("module", "runtime"):
                self.refuse(cid, f"entry {c['entry']!r} is not module, runtime or base")
                continue
            if c["declare"] not in DECLARATIONS:
                self.refuse(cid, f"declare {c['declare']} is not an interface the generator writes")
                continue
            if c["entry"] == "runtime":
                if c["file_type"] != "-" or c["declare"] not in ("files_type", "files_config_file", "files_security_file"):
                    self.refuse(cid, "a runtime type carries file_type '-' and a file-type declaration")
                    continue
            elif c["file_type"] == "port":
                if not PORT.match(c["path"]) or c["declare"] != "corenet_port":
                    self.refuse(cid, "a port row is 'tcp N' or 'udp N' declared by corenet_port")
            elif c["file_type"] not in FILE_TYPES:
                self.refuse(cid, f"file type {c['file_type']!r} is not a file-context type")
            if c["declare"] in ("init_daemon_domain", "application_domain"):
                if c["type"] not in {e for d, e, _, _ in self.domains if self.macro[d] == c["declare"]}:
                    self.refuse(cid, f"{c['type']} is declared by {c['declare']} but no row makes it an entry point")
                continue
            if c["type"] in declared:
                if declared[c["type"]][0] != c["declare"]:
                    self.refuse(cid, f"{c['type']} is declared twice, differently")
                declared[c["type"]][1].append(cid)
                continue
            declared[c["type"]] = (c["declare"], [cid])
            self.types.append((c["type"], c["declare"], declared[c["type"]][1]))

    # --- output -------------------------------------------------------------------------------------------
    def requires(self):
        types, classes = set(), {}
        for r in self.rules:
            names = [r["source"], r["target"]]
            if r["kind"] == "type_transition":
                names.append(r["perms"].split(" ", 1)[0])
            names += LEFT_OUT.get(r["target"], ())
            types.update(names)
            perms = r["perms"].split() if r["kind"] == "allow" else []
            classes.setdefault(r["class"], set()).update(perms)
        for e in self.expected:
            types.update((e["source"], e["target"]))
            classes.setdefault(e["class"], set()).add(e["perm"])
        # The base policy's types and, for olivares_appliance, the olivares types it names; port_type is an attribute.
        lines = [f"\ttype {t};" for t in sorted(types - self.declared() - set(EXTERNAL_ATTRIBUTES))]
        lines += [f"\tattribute {a};" for a in sorted(types & set(EXTERNAL_ATTRIBUTES))]
        lines += [f"\trole {role};" for role in sorted({r["source"] for r in self.roles})]
        if any(declaration == "entrypoint_file" for _, declaration, _ in self.types):
            lines.append("\tattribute entry_type;")
        for cls in sorted(classes):
            perms = sorted(classes[cls])
            if not perms:
                raise Refused([f"class {cls} is used only by a type_transition; the module needs an allow on it"])
            lines.append(f"\tclass {cls} {{ {' '.join(perms)} }};")
        return "gen_require(`\n" + "\n".join(lines) + "\n')\n"

    @staticmethod
    def rule(r):
        if r["kind"] == "type_transition":
            parts = r["perms"].split(" ", 1)
            name = f" {parts[1]}" if len(parts) == 2 else ""
            return f"type_transition {r['source']} {r['target']}:{r['class']} {parts[0]}{name};"
        target = "self" if r["target"] == r["source"] else target_expression(r["target"], r["source"])
        perms = r["perms"].split()
        perm = perms[0] if len(perms) == 1 else "{ " + " ".join(perms) + " }"
        return f"allow {r['source']} {target}:{r['class']} {perm};"

    def te(self, declarations_only=False):
        out = [LICENSE, "#\n",
               f"# The SELinux policy module {self.name}.\n# {MODULE_SUMMARIES.get(self.name, '')}\n",
               f"# GENERATED by generate.py from the rows of access.tsv, contexts.tsv and expected-denials.tsv whose module\n",
               f"# is {self.name}: change a row there, run python3 appliance/selinux/generate.py and commit both; do not\n",
               "# edit this file. Each rule follows the id of the row that requires it and the row's reason.\n\n",
               f"policy_module({self.name}, {MODULE_VERSION})\n\n",
               section("Types and classes the rules take from the base policy (olivares_appliance: and from olivares)"), self.requires(), "\n",
               section("Declarations")]
        for name, (default, r) in self.booleans.items():
            out.append(f"# {r['id']}: {r['rationale']}\n## <desc>\n##\t<p>\n##\t{r['rationale']}\n##\t</p>\n## </desc>\n")
            out.append(f"gen_tunable({name}, {default})\n\n")
        for domain, entry, rows, nnp in self.domains:
            out.append(f"# {' '.join(rows)}\ntype {domain};\ntype {entry};\n"
                       f"{self.macro[domain]}({domain}, {entry})\n")
            if domain == "olivares_tool_t":
                out.append(f"mcs_constrained({domain})\n")
            if nnp:
                out.append(f"init_nnp_daemon_domain({domain})\n")
            out.append("\n")
        for domain, ids in self.command.items():
            out.append(f"# {' '.join(ids)}\ntype {domain};\ndomain_type({domain})\n")
            if domain == COMMAND_DOMAIN:
                out.append(f"mcs_constrained({domain})\n")
            out.append("\n")
        if self.hook:
            out.append(f"# {' '.join(self.hook)}\ntype {HOOK_DOMAIN};\ndomain_type({HOOK_DOMAIN})\n\n")
        if self.dr:
            out.append(f"# {' '.join(self.dr)}\ntype {DR_DOMAIN};\ndomain_type({DR_DOMAIN})\n\n")
        if self.containerHook:
            out.append(f"# {' '.join(self.containerHook)}\ntype {CONTAINER_HOOK_DOMAIN};\n"
                       f"domain_type({CONTAINER_HOOK_DOMAIN})\nmcs_constrained({CONTAINER_HOOK_DOMAIN})\n\n")
        if self.containerRelay:
            out.append(f"# {' '.join(self.containerRelay)}\ntype {CONTAINER_RELAY_DOMAIN};\n"
                       f"domain_type({CONTAINER_RELAY_DOMAIN})\nmcs_constrained({CONTAINER_RELAY_DOMAIN})\n\n")
        for t, declaration, ids in self.types:
            if declaration == "entrypoint_file":
                out.append(f"# {' '.join(ids)}\ntype {t};\ncorecmd_executable_file({t})\ntypeattribute {t} entry_type;\n\n")
            else:
                out.append(f"# {' '.join(ids)}\ntype {t};\n{declaration}({t})\n\n")
        if self.expected:
            out.append(section("Expected denials: refused, not audited"))
            out.append("# One rule per row of expected-denials.tsv; the access stays refused and leaves no AVC. A rule names no\n"
                       "# object, so it covers every object of its target type and class, not only the row's name.\n\n")
            for e in self.expected:
                target = "self" if e["target"] == e["source"] else e["target"]
                out.append(f"# {e['deny']}: {e['reason']}\ndontaudit {e['source']} {target}:{e['class']} {e['perm']};\n\n")
        if not declarations_only:
            out.append(section("Rules, one per row"))
            group = None
            for r in self.rules:
                prefix = r["id"].rsplit("-", 1)[0]
                if prefix != group:
                    group = prefix
                    out.append(f"# ---- {prefix} ----\n\n")
                out.append(f"# {r['id']}: {r['rationale']}\n")
                if r["via"] == SHADOW_READER:
                    out.append(f"{SHADOW_READER}({r['source']})\n")
                if r["condition"]:
                    out.append(f"tunable_policy(`{r['condition']}',`\n\t{self.rule(r)}\n')\n\n")
                else:
                    out.append(self.rule(r) + "\n\n")
            for r in self.roles:
                out.append(f"# {r['id']}: {r['rationale']}\nrole {r['source']} types {r['target']};\n\n")
            for r in self.interfaces:
                out.append(section("Base-policy interface calls"))
                args = r["source"] if r["target"] == "-" else f"{r['source']}, {r['target']}"
                require = INTERFACE_REQUIRES.get(r["perms"], "")
                if require:
                    out.append(f"# {r['id']}: {r['rationale']}\noptional_policy(`\nrequire {{\n{require}\n}}\n\t{r['perms']}({args})\n')\n\n")
                elif r["perms"] == "unconfined_run_to":
                    out.append(f"# {r['id']}: {r['rationale']}\noptional_policy(`\n\t{r['perms']}({args})\n')\n\n")
                else:
                    out.append(f"# {r['id']}: {r['rationale']}\n{r['perms']}({args})\n\n")
        return "".join(out).rstrip("\n") + "\n"

    def fc(self):
        out = [LICENSE, "#\n",
               "# File contexts of an Olivares AI SELinux policy module. GENERATED by generate.py from contexts.tsv;\n",
               "# do not edit. Ports are semanage records written by the package, not file contexts.\n\n"]
        for c in self.contexts:
            if c["entry"] != "module" or c["file_type"] == "port":
                continue
            ftype = "" if c["file_type"] == "all" else c["file_type"] + "\t"
            out.append(f"# {c['id']}: {c['note']}\n{c['path']}\t{ftype}gen_context(system_u:object_r:{c['type']},s0)\n")
        return "".join(out)

    def interface(self):
        return (LICENSE + "#\n# GENERATED by generate.py; do not edit.\n\n"
                f"## <summary>{MODULE_SUMMARIES.get(self.name, 'Olivares AI.')}</summary>\n"
                "## <desc>\n##\t<p>\n##\tThis module exports no interface.\n##\t</p>\n## </desc>\n")


def modules(access, contexts, expected=()):
    """The modules the tables describe, by name: the tables are validated whole (Refused), then split by their rows'
    module column."""
    return Module(access, contexts, expected).modules()


BARE_NOTE = ("# GENERATED by appliance/selinux/generate.py from the commented module of the same name in appliance/selinux\n"
             "# (it ships in olivares-server), without its comments: the same rules; do not edit.\n")
# The module's version in packaging/selinux: the spec's %prep puts %{version} there, which equals MODULE_VERSION (both
# 1.0.0, held below). The public tree's release check reads a number right after the product's name as a release claim;
# here the name is the module's, so the number comes from the spec's own Version line.
VERSION_PLACEHOLDER = "@POLICY_MODULE_VERSION@"


def bare(text):
    """A module source without its comment lines (each row's id and reason, which may name a record that does not ship),
    under the license header: the rules alone, which is all the policy compiler reads, so it builds the same module."""
    rules = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    return LICENSE + BARE_NOTE + "\n" + "\n".join(rules) + "\n"


def packaging_files(product, appliance):
    """packaging/selinux's files, by name: the three sources of the product's module and of the appliance's (each: its
    te, fc and if text; the te and fc bare), the spec without its %changelog history (release coordinates and records
    that do not ship), and builder.json from the recipe's Containerfile and input-lock.json (the image, the policy
    builds and the build tools' transaction the Server's build-rpm.sh uses). Only public locations: docker.io and the
    AlmaLinux repositories."""
    with open(os.path.join(TOOLCHAIN, "Containerfile"), encoding="utf-8") as f:
        image = re.search(r"^FROM (docker\.io/library/almalinux:10@sha256:[0-9a-f]{64})$", f.read(), re.MULTILINE)
    if not image:
        raise Refused(["the recipe's Containerfile names no pinned docker.io/library/almalinux:10 image"])
    with open(os.path.join(TOOLCHAIN, "input-lock.json"), encoding="utf-8") as f:
        lock = json.load(f)
    pinned = {**lock["distribution"]["system_packages"], **lock["image_packages"]}
    tools = lock["distribution"].get("policy_builder_packages") or {}
    missing = [name for name in BUILDER_TOOLS if name not in tools]
    if missing:
        raise Refused([f"input-lock.json's policy_builder_packages has no {', '.join(missing)}"])
    packages = []
    for name in (*BUILDER_PACKAGES, *sorted(tools)):
        entry = (tools if name in tools else pinned).get(name) or {}
        if not re.fullmatch(r"https://repo\.almalinux\.org/almalinux/[^\s]+\.(noarch|x86_64)\.rpm", entry.get("url", "")) or \
                not re.fullmatch(r"[0-9a-f]{64}", entry.get("sha256", "")):
            raise Refused([f"input-lock.json has no AlmaLinux build of {name} with its sha256"])
        packages.append({"name": name, "url": entry["url"], "sha256": entry["sha256"]})
    builder = {"generated_by": "appliance/selinux/generate.py", "image": image.group(1), "packages": packages}
    with open(os.path.join(HERE, "olivares-selinux.spec"), encoding="utf-8") as f:
        spec = f.read()
    stated = re.search(r"^Version:[ \t]+(\S+)$", spec, re.MULTILINE)
    if not stated or stated.group(1) != MODULE_VERSION:
        raise Refused([f"olivares-selinux.spec's Version is not the module's version {MODULE_VERSION}"])
    sources = {}
    for name, (te, fc, interface) in (("olivares", product), ("olivares_appliance", appliance)):
        te = bare(te)
        head = f"policy_module({name}, {MODULE_VERSION})"
        if te.count(head) != 1:
            raise Refused([f"the module {name} names its version in no single policy_module line"])
        sources[f"{name}.te"] = te.replace(head, f"policy_module({name}, {VERSION_PLACEHOLDER})")
        sources[f"{name}.fc"], sources[f"{name}.if"] = bare(fc), interface
    if "\n%changelog\n" not in spec:
        raise Refused(["olivares-selinux.spec has no %changelog section to leave out of packaging/selinux"])
    spec = spec[:spec.index("\n%changelog\n") + 1]
    return {**sources, "olivares-selinux.spec": spec, "builder.json": json.dumps(builder, indent=1) + "\n"}


def section(title):
    return f"########################################\n#\n# {title}\n#\n\n"


def gate_table(expected, denied):
    """scripts/confinement-gate/denials.tsv: one "hidden" row per dontaudit rule with the names its row gives, one
    "refused" row per access denied.tsv refuses on purpose."""
    lines = ["# SPDX-FileCopyrightText: 2026 Olivares AI", "# SPDX-License-Identifier: AGPL-3.0-only",
             "# Written by appliance/selinux/generate.py from expected-denials.tsv and denied.tsv; do not edit. Read by",
             "# hidden.py: a record the dontaudit rules hid is accounted for by a hidden row that names it, or, when no",
             "# rule of the module hides that access, by a refused row.",
             "kind\tsource\ttarget\tclass\tperm\tnames"]
    lines += [f"hidden\t{e['source']}\t{e['target']}\t{e['class']}\t{e['perm']}\t{' '.join(e['name'].split())}"
              for e in expected]
    lines += sorted({f"refused\t{d['source']}\t{d['target']}\t{d['class']}\t{perm}\t"
                     for d in denied for perm in d["perm"].split()})
    return "\n".join(lines) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(prog="generate.py", description="Write the product's and the appliance's SELinux policy modules.")
    p.add_argument("--access", default=os.path.join(HERE, "access.tsv"))
    p.add_argument("--contexts", default=os.path.join(HERE, "contexts.tsv"))
    p.add_argument("--expected", default=os.path.join(HERE, "expected-denials.tsv"))
    p.add_argument("--denied", default=os.path.join(HERE, "denied.tsv"))
    p.add_argument("--out", default=HERE)
    p.add_argument("--check", action="store_true")
    p.add_argument("--declarations-only", action="store_true")
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    try:
        access = read_table(args.access, ACCESS_COLUMNS)
        contexts = read_table(args.contexts, CONTEXTS_COLUMNS)
        expected = read_table(args.expected, EXPECTED_COLUMNS)
        denied = read_table(args.denied, DENIED_COLUMNS)
    except SystemExit as e:
        print(e, file=sys.stderr)
        return 2
    try:
        parts = modules(access, contexts, expected)
        files = {}
        for name, part in parts.items():
            files.update({f"{name}.te": part.te(args.declarations_only), f"{name}.fc": part.fc(),
                          f"{name}.if": part.interface()})
        # The Community export's inputs come with the modules this directory holds, never with a baseline (--out).
        packaged = {}
        if os.path.abspath(args.out) == HERE and not args.declarations_only:
            packaged = {os.path.join(PACKAGING, name): text for name, text in packaging_files(
                *(tuple(files[f"{name}.{kind}"] for kind in ("te", "fc", "if"))
                  for name in ("olivares", "olivares_appliance"))).items()}
            packaged[GATE_TABLE] = gate_table(expected, denied)
    except Refused as e:
        for reason in e.reasons:
            print(f"generate.py: refused: {reason}")
        return 1
    every = {os.path.join(args.out, name): text for name, text in files.items()}
    every.update(packaged)
    if args.check:
        differ = []
        for path, text in every.items():
            try:
                with open(path, encoding="utf-8") as f:
                    if f.read() != text:
                        differ.append(os.path.relpath(path, ROOT))
            except OSError:
                differ.append(os.path.relpath(path, ROOT))
        for name in differ:
            print(f"generate.py: {name} is not the generator's output; run generate.py and commit it")
        return 1 if differ else 0
    os.makedirs(args.out, exist_ok=True)
    if packaged:
        os.makedirs(PACKAGING, exist_ok=True)
    for path, text in every.items():
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    for name, part in parts.items():
        print(f"generate.py: wrote {name}.te, {name}.fc and {name}.if to {args.out}: {len(part.rules)} rules, "
              f"{len(part.domains)} domains, {len(part.types)} declared types, {len(part.expected)} dontaudit")
    return 0


if __name__ == "__main__":
    sys.exit(main())
