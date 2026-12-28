#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""compare_rules.py checks that the compiled SELinux module holds exactly the rows of access.tsv.

cil mode compares the module with the rows. The module and the same module built with generate.py
--declarations-only are converted to CIL (/usr/libexec/selinux/hll/pp); the rules of the first minus those of the
second are the rules the rows wrote, and they must equal the row rules atom for atom: one permission of one rule,
with its condition. The declarations and the base policy macros they call are in both and cancel. The one interface row
stands for the rules its base-policy interface writes (INTERFACE_RULES). A rule in the module that no row asks for, or a
row the module does not hold, fails.

policy mode checks the installed policy with setools (the library sesearch uses): every row, the macro rows
included, is granted (a conditional row with its boolean on), every type transition and the boolean's default are
present, the interface row's rules, transition and role and each role row's role are there, a row kind the check does not read is refused, and no access of denied.tsv is granted in any state the check evaluates: the policy's defaults, and each
boolean the module declares at true and at false. Conditional rules count in the states where their expression
puts them in force; a denied row may name the one state it is allowed in (allowed_when); a condition that cannot be
evaluated is refused. A denied access the policy grants (a base policy may grant it to every domain) still holds when a
constrain statement refuses it for its types whatever the users, roles and levels are: the module carries one for each
such access (olivares-selinux.spec, %build).

Each module is compared with its own rows (the access.tsv module column): cil --name olivares_appliance compares
olivares_appliance.cil. policy --only olivares checks a host with olivares alone, as the product's rpm installs it:
the rows of olivares, and the denied accesses that name no type olivares_appliance declares.

Usage:
  compare_rules.py cil --module MODULE.cil --baseline DECLARATIONS.cil [--name olivares] [--access access.tsv]
  compare_rules.py policy --policy /etc/selinux/targeted/policy/policy.N [--only MODULE] [--access access.tsv]
                   [--denied denied.tsv]
  compare_rules.py base --policy /etc/selinux/targeted/policy/policy.N [--te olivares.te]
  compare_rules.py labels [--manifest manifest.tsv]

base mode reads the binary policy of the distribution the image installs (selinux-policy-targeted and
container-selinux at the versions of toolchain/almalinux10/input-lock.json, without this module) and refuses every
type or attribute olivares.te requires that it does not declare: semodule would refuse the whole module.

labels mode reads the same installed policy's file contexts (matchpathcon) and refuses every manifest row whose
expected label, for a path the base policy labels (its label_basis begins with a distribution .fc file), is not the
label that policy gives the path. A row's grant names its expected label, so a base policy that relabels a program
leaves the grant in force and the access refused on the image: policy mode cannot see it, this mode does.
Exit 0: equal. Exit 1: a difference, each printed. Exit 2: usage or unreadable input.
"""
import argparse
from functools import cache
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import generate  # noqa: E402

RULE_HEADS = ("allow", "auditallow", "dontaudit", "neverallow", "allowx", "auditallowx", "dontauditx",
              "neverallowx", "typetransition", "typechange", "typemember")
BLOCK_HEADS = ("optional", "block", "in", "tunableif")
DENIED_COLUMNS = ("id", "source", "target", "class", "perm", "allowed_when", "reason")
LOGIN = "unconfined_t"
# What the targeted policy's unconfined_run_to(domain, entry) writes (unconfineduser.if): domtrans_pattern from the login
# domain (misc_patterns.spt: mmap_exec_file_perms on the entry, the transition, the type transition, and the new
# domain's fd use, inherited fifo and sigchld back to the login), the role, and userdom_use_user_terminals
# (userdomain.if, rw_term_perms). (source, target, class, permissions); {d} and {e} are the arguments.
INTERFACE_RULES = {
    "unconfined_run_to": {
        "allow": [(LOGIN, "{e}", "file", "getattr open map read execute ioctl"),
                  (LOGIN, "{d}", "process", "transition"),
                  ("{d}", LOGIN, "fd", "use"),
                  ("{d}", LOGIN, "fifo_file", "getattr read write append ioctl lock"),
                  ("{d}", LOGIN, "process", "sigchld"),
                  ("{d}", "user_tty_device_t", "chr_file", "getattr lock read write append ioctl open"),
                  ("{d}", "user_devpts_t", "chr_file", "getattr lock read write append ioctl open")],
        "type_transition": [(LOGIN, "{e}", "process", "{d}")],
        "role": [("unconfined_r", "{d}")],
    },
}


MEASURED_COLUMNS = ("interface", "kind", "source", "target", "class", "perms", "condition", "name", "new")


def measured_interfaces(path):
    """The native interfaces' rules as interface-rules.tsv records them, measured once on the pinned policy, so
    expanding a row needs no checkmodule. {d} is the row's domain."""
    spec = {}
    for r in generate.read_table(path, MEASURED_COLUMNS):
        rules = spec.setdefault(r["interface"], {"allow": [], "type_transition": [], "role": [], "dontaudit": []})
        if r["kind"] in ("allow", "dontaudit"):
            rules[r["kind"]].append((r["source"], r["target"], r["class"], r["perms"], r["condition"]))
        elif r["kind"] == "type_transition":
            rules["type_transition"].append((r["source"], r["target"], r["class"], r["name"], r["new"]))
        elif r["kind"] == "role":
            rules["role"].append((r["source"], r["target"]))
        else:
            raise ValueError(f"{path}: {r['interface']}: kind {r['kind']!r} is not allow, dontaudit, type_transition or role")
    return spec


INTERFACE_RULES.update(measured_interfaces(os.path.join(HERE, "interface-rules.tsv")))

# Interfaces expanded by compiling against the distribution Makefile (checkmodule). None: every interface a row
# calls is in INTERFACE_RULES, and test_compare_rules compares the table with expanded_interface where it can.
DYNAMIC_INTERFACES = ()


def expanded_interface(r):
    """Expand one native interface through the distribution Makefile, with and without its call."""
    if shutil.which("checkmodule") is None:
        raise ValueError(f"{r['id']}: checkmodule is required to expand {r['perms']}")
    args = r["source"] if r["target"] == "-" else f"{r['source']}, {r['target']}"
    call = f"{r['perms']}({args})"
    count = 0
    for name in generate.MODULES:
        with open(os.path.join(HERE, f"{name}.te"), encoding="utf-8") as handle:
            count += handle.read().count(call)
    if count != 1:
        raise ValueError(f"{r['id']}: expected one {r['perms']} call in {' and '.join(generate.MODULES)}")

    def compile_cil(work, source):
        os.mkdir(work)
        for extension in ("if", "fc"):
            shutil.copyfile(os.path.join(HERE, "olivares." + extension),
                            os.path.join(work, "olivares." + extension))
        with open(os.path.join(work, "olivares.te"), "w", encoding="utf-8") as handle:
            handle.write(source)
        subprocess.run(["make", "-f", "/usr/share/selinux/devel/Makefile", "olivares.pp"], cwd=work,
                       check=True, capture_output=True, text=True, timeout=120)
        result = subprocess.run(["/usr/libexec/selinux/hll/pp", os.path.join(work, "olivares.pp")],
                                check=True, capture_output=True, text=True, timeout=120)
        return result.stdout

    declarations = f"type {r['source']};\n"
    if r["target"] != "-":
        declarations += f"type {r['target']};\n"
    requires = generate.INTERFACE_REQUIRES.get(r["perms"], "")
    invocation = (f"optional_policy(`\nrequire {{\n{requires}\n}}\n\t{call}\n')\n" if requires else call + "\n")
    module = "policy_module(olivares, 1.0.0)\n" + declarations
    with tempfile.TemporaryDirectory(prefix="interface-expand-") as work:
        expanded = compile_cil(os.path.join(work, "expanded"), module + invocation)
        baseline = compile_cil(os.path.join(work, "baseline"), module)
        atoms = cil_atoms(parse_cil(expanded)) - cil_atoms(parse_cil(baseline))
    allows = [atom[1:] for atom in atoms if atom[0] in ("allow", "auditallow")]
    dontaudits = [atom[1:] for atom in atoms if atom[0] == "dontaudit"]
    transitions = [(atom[1], atom[2], atom[3], atom[4], atom[5]) for atom in atoms if atom[0] == "type_transition"]
    roles = [(atom[1], atom[2]) for atom in atoms if atom[0] == "role"]
    return allows, transitions, roles, dontaudits


def interface_rules(r):
    """The rules an interface row stands for, its two arguments filled in."""
    if r["perms"] in DYNAMIC_INTERFACES:
        return expanded_interface(r)
    spec = INTERFACE_RULES.get(r["perms"])
    if spec is None:
        raise ValueError(f"{r['id']}: no rules are known for interface {r['perms']}")
    fill = lambda x: x.format(d=r["source"], e=r["target"])  # noqa: E731
    # A rule written by hand has no condition or transition name; a measured one carries both fields.
    allows = [tuple(fill(x) for x in rule) + (("",) if len(rule) == 4 else ()) for rule in spec["allow"]]
    transitions = [tuple(fill(x) for x in (rule[:3] + ("",) + rule[3:] if len(rule) == 4 else rule))
                   for rule in spec["type_transition"]]
    return (allows, transitions, [tuple(fill(x) for x in rule) for rule in spec["role"]],
            [tuple(fill(x) for x in rule) for rule in spec.get("dontaudit", [])])


# --- CIL ----------------------------------------------------------------------------------------------------
def parse_cil(text):
    """Returns the list of top-level S-expressions of a CIL text; atoms are strings, quoted strings keep quotes."""
    tokens = re.findall(r'"[^"]*"|[()]|[^\s()";]+|;[^\n]*', text)
    stack, top = [], []
    for tok in tokens:
        if tok.startswith(";"):
            continue
        if tok == "(":
            stack.append([])
        elif tok == ")":
            if not stack:
                raise ValueError("unbalanced ) in CIL")
            node = stack.pop()
            (stack[-1] if stack else top).append(node)
        else:
            (stack[-1] if stack else top).append(tok)
    if stack:
        raise ValueError("unbalanced ( in CIL")
    return top


def _expr(node):
    if isinstance(node, list):
        if len(node) == 1:
            return _expr(node[0])
        return "(" + " ".join(_expr(n) for n in node) + ")"
    return node


def _flat(node):
    if isinstance(node, list):
        return [t for n in node for t in _flat(n)]
    return [node]


def written_attributes(nodes):
    """The attributes the compiler made for the module's type sets, by the row target they stand for: a set written
    as an attribute less exactly the types it leaves out (generate.target_expression) reads as that attribute."""
    names = {}
    for node in nodes:
        if not isinstance(node, list) or not node:
            continue
        if node[0] in BLOCK_HEADS:
            names.update(written_attributes(node[1:]))
        elif node[0] == "typeattributeset" and len(node) == 3 and isinstance(node[2], list):
            tokens = _flat(node[2])
            left_out = generate.LEFT_OUT.get(tokens[1]) if tokens[:1] == ["and"] else None
            if left_out and "not" in tokens and set(tokens[tokens.index("not") + 1:]) == set(left_out):
                names[node[1]] = tokens[1]
    return names


def cil_atoms(nodes, condition="", attributes=None):
    """The rules of CIL nodes as atoms: (kind, source, target, class, permission, condition) for access rules,
    (type_transition, source, target, class, name, new type, condition) for type transitions."""
    if attributes is None:
        attributes = written_attributes(nodes)
    atoms = set()
    for node in nodes:
        if not isinstance(node, list) or not node:
            continue
        head = node[0]
        if head in ("booleanif", "tunableif") and len(node) >= 3:
            expr = _expr(node[1])
            for branch in node[2:]:
                if isinstance(branch, list) and branch and branch[0] in ("true", "false"):
                    atoms |= cil_atoms(branch[1:], f"{expr}:{branch[0]}", attributes)
            continue
        if head in BLOCK_HEADS:
            atoms |= cil_atoms(node[1:], condition, attributes)
            continue
        if head == "roletype" and len(node) == 3:
            atoms.add(("role", node[1], node[2], "", "", condition))
            continue
        if head not in RULE_HEADS:
            continue
        if head == "typetransition":
            if len(node) == 6:
                _, s, t, c, name, new = node
                atoms.add(("type_transition", s, t if t != "self" else s, c, name.strip('"'), new, condition))
            elif len(node) == 5:
                _, s, t, c, new = node
                atoms.add(("type_transition", s, t if t != "self" else s, c, "", new, condition))
            continue
        if len(node) != 4:
            atoms.add((head, "unparsed", repr(node), "", "", condition))
            continue
        _, s, t, perms = node
        t = s if t == "self" else attributes.get(t, t)
        if isinstance(perms, list) and len(perms) == 2 and isinstance(perms[1], list):
            for p in perms[1]:
                atoms.add((head, s, t, perms[0], p, condition))
        else:
            atoms.add((head, s, t, "named", _expr(perms), condition))
    return atoms


def row_atoms(rows):
    """The atoms the row rules must produce; rows written by a base-policy macro are left to the policy check."""
    atoms = set()
    for r in rows:
        if r["via"] not in ("", generate.SHADOW_READER, generate.COMMAND_VIA, generate.HOOK_VIA,
                            generate.CONTAINER_HOOK_VIA, generate.CONTAINER_RELAY_VIA, generate.DR_VIA) or r["kind"] == "boolean":
            continue
        if r["kind"] == "role":
            atoms.add(("role", r["source"], r["target"], "", "", ""))
            continue
        if r["kind"] == "interface":
            allows, transitions, roles, dontaudits = interface_rules(r)
            for kind, rules in (("allow", allows), ("dontaudit", dontaudits)):
                for s, t, c, perms, cond in rules:
                    atoms |= {(kind, s, t, c, p, cond) for p in perms.split()}
            atoms |= {("type_transition", s, t, c, name, new, "") for s, t, c, name, new in transitions}
            atoms |= {("role", role, t, "", "", "") for role, t in roles}
            continue
        cond = f"{r['condition']}:true" if r["condition"] else ""
        if r["kind"] == "allow":
            for p in r["perms"].split():
                atoms.add(("allow", r["source"], r["target"], r["class"], p, cond))
        else:
            parts = r["perms"].split(" ", 1)
            name = parts[1].strip('"') if len(parts) == 2 else ""
            atoms.add(("type_transition", r["source"], r["target"], r["class"], name, parts[0], cond))
    return atoms


def compare_cil(module_text, baseline_text, rows):
    """Returns (extra, missing): atoms in the module that neither the declarations nor a row account for, and
    row atoms the module lacks."""
    module = cil_atoms(parse_cil(module_text))
    baseline = cil_atoms(parse_cil(baseline_text))
    rows_ = row_atoms(rows)
    return module - baseline - rows_, rows_ - module


def describe(atom):
    if atom[0] == "role":
        return f"role {atom[1]} types {atom[2]}"
    if atom[0] == "type_transition":
        _, s, t, c, name, new, cond = atom
        text = f"type_transition {s} {t}:{c} {new}" + (f' "{name}"' if name else "")
    else:
        kind, s, t, c, p, cond = atom
        text = f"{kind} {s} {t}:{c} {p}"
    return text + (f" under {cond}" if cond else "")


# --- the base policy's names ------------------------------------------------------------------------------------
def required_names(te_text):
    """The (kind, name) pairs olivares.te takes from the base policy: its gen_require and require blocks."""
    blocks = (re.findall(r"gen_require\(`(.*?)'\)", te_text, re.S)
              + re.findall(r"^require \{\n(.*?)^\}", te_text, re.S | re.M))
    names = set()
    for block in blocks:
        for kind, body in re.findall(r"^\s*(type|attribute) ([^;]+);", block, re.M):
            names.update((kind, name.strip()) for name in body.split(","))
    return names


def missing_from_base(names, declared):
    """Each required name the base policy does not declare. semodule refuses the whole module at the first one, and
    an optional block that requires one is left out without a word."""
    return sorted(f"{kind} {name}" for kind, name in names if not declared(kind, name))


def base_declares(path):
    """declared(kind, name) for the binary policy at path, aliases included, through setools."""
    import setools  # pylint: disable=import-outside-toplevel
    policy = setools.SELinuxPolicy(path)
    lookups = {"type": policy.lookup_type, "attribute": policy.lookup_typeattr}

    def declared(kind, name):
        try:
            lookups[kind](name)
        except setools.exception.InvalidSymbol:
            return False
        return True
    return declared


# --- the base policy's labels -----------------------------------------------------------------------------------
MANIFEST_COLUMNS = ("id", "path", "class", "expected_label", "label_basis")
# The object classes a file context names, as matchpathcon -m spells them.
LOOKUP_MODES = {"file": "file", "dir": "dir", "lnk_file": "lnk_file", "sock_file": "sock_file", "chr_file": "chr_file",
                "blk_file": "blk_file", "fifo_file": "pipe"}
PLACEHOLDER = re.compile(r"[<>*?\[\]\s]")


def base_labelled(manifest):
    """The manifest rows whose expected label is the base policy's own, for one literal path: label_basis begins with a
    file-context file of the distribution (corecommands.fc, files.fc), not one of the modules' (olivares.fc), and the
    path names one file of a class a file context labels."""
    own = {f"{name}.fc" for name in generate.MODULES}
    picked = []
    for m in manifest:
        basis = m["label_basis"].split(maxsplit=1)[0].rstrip(";,") if m["label_basis"].strip() else ""
        if (basis.endswith(".fc") and basis not in own and m["class"] in LOOKUP_MODES
                and m["path"].startswith("/") and not PLACEHOLDER.search(m["path"])):
            picked.append(m)
    return picked


def looked_up_at(path, cls):
    """Where a fresh image's label of PATH is read: a link is labeled itself, anything else at what the path resolves
    to on this host (the kernel checks an exec of /usr/bin/sh on bash's label)."""
    return path if cls == "lnk_file" else os.path.realpath(path)


def file_context(path, cls):
    """The type the installed policy's file contexts give PATH for an object of class CLS: the label a freshly
    installed image gives it (matchpathcon reads the contexts, not the file's present label)."""
    out = subprocess.run(["matchpathcon", "-n", "-m", LOOKUP_MODES[cls], path], capture_output=True, text=True,
                         check=True).stdout.strip()
    parts = out.split(":")
    if len(parts) < 3:
        raise ValueError(f"matchpathcon gave no context for {path}: {out!r}")
    return parts[2]


def label_drift(rows, lookup):
    """Each row whose expected label is not the one the base policy's file contexts give its path."""
    failures = []
    for m in rows:
        at = looked_up_at(m["path"], m["class"])
        got = lookup(at, m["class"])
        if got != m["expected_label"]:
            seen = m["path"] if at == m["path"] else f"{m['path']} (at {at})"
            failures.append(f"{m['id']} {seen} ({m['class']}): the manifest expects {m['expected_label']}, the "
                            f"installed policy labels it {got} ({m['label_basis']})")
    return failures


# --- the installed policy -------------------------------------------------------------------------------------
class SetoolsView:
    """The installed policy through setools. Imported only in policy mode: the hosted container has it."""

    def __init__(self, path):
        import setools  # pylint: disable=import-outside-toplevel
        self.setools = setools
        self.policy = setools.SELinuxPolicy(path)

    @cache
    def _scan(self, ruletype):
        # TERuleQuery walks the whole policy in Python on every results() call, so a query per source cost 33 walks
        # (158 s on the hosted runner, 37 s on the lab VM). Walk once per rule type and file the rules, original
        # conditional ones included, under the symbol they are written for, with the types that symbol expands to.
        filed = {}
        for rule in self.setools.TERuleQuery(self.policy, ruletype=(ruletype,)).results():
            name = str(rule.source)
            if name not in filed:
                filed[name] = (frozenset(rule.source.expand()), [])
            filed[name][1].append(rule)
        return tuple(filed.values())

    @cache
    def _source_rules(self, ruletype, source):
        # What TERuleQuery(source=...) matches by default (util.match_indirect_regex): a rule written for the source
        # itself or for an attribute that holds it. Share the result across this source's targets, permissions and
        # boolean states.
        types = frozenset(self.policy.lookup_type_or_attr(source).expand())
        return tuple(rule for expanded, rules in self._scan(ruletype) if types & expanded for rule in rules)

    @cache
    def _rules(self, ruletype, source, target, cls, default=None):
        # Match attributes indirectly, just as TERuleQuery does by default.
        targets = set(self.policy.lookup_type_or_attr(target).expand())
        tclass = self.policy.lookup_class(cls)
        defaults = set(self.policy.lookup_type_or_attr(default).expand()) if default else None
        return tuple(rule for rule in self._source_rules(ruletype, source)
                     if rule.tclass == tclass and targets.intersection(rule.target.expand())
                     and (defaults is None or defaults.intersection(rule.default.expand())))

    def rules(self, source, target, cls):
        """Every allow rule that applies to source, target and class, conditional or not, as setools returns it."""
        return list(self._rules("allow", source, target, cls))

    def matches_condition(self, rule, condition):
        expression, separator, branch = condition.rpartition(":")
        if not separator:
            expression, branch = condition, "true"
        cond, block = condition_of(rule)
        if expression:
            return cond is not None and str(cond) == expression and block == (branch == "true")
        return cond is None


    def has_access(self, kind, source, target, cls, perm, condition):
        for rule in self._rules(kind, source, target, cls):
            if perm not in {str(p) for p in rule.perms}:
                continue
            cond, _ = condition_of(rule)
            if self.matches_condition(rule, condition):
                return True
        return False

    def has_transition(self, source, target, cls, name, new_type, condition):
        for rule in self._rules("type_transition", source, target, cls, default=new_type):
            if str(getattr(rule, "filename", "") or "") != name:
                continue
            cond, _ = condition_of(rule)
            if self.matches_condition(rule, condition):
                return True
        return False

    def role_has_type(self, role, type_):
        for r in self.policy.roles():
            if str(r) == role:
                return type_ in {str(t) for t in r.types()}
        return False

    def boolean_default(self, name):
        for b in self.policy.bools():
            if str(b) == name:
                return bool(b.state)
        return None

    @cache
    def _constraints(self, cls):
        return tuple(self.setools.ConstraintQuery(self.policy, ruletype=("constrain",), tclass=(cls,)).results())

    def denies(self, source, target, cls, perm):
        """Whether a constrain statement refuses perm on target:cls to source whatever the user, role and level of
        either context, for every type source and target name."""
        held = [c for c in self._constraints(cls) if perm in {str(p) for p in c.perms}]
        if not held:
            return False
        sources = {str(t) for t in self.policy.lookup_type_or_attr(source).expand()}
        targets = {str(t) for t in self.policy.lookup_type_or_attr(target).expand()}
        for c in held:
            postfix = [frozenset(str(t) for name in token for t in (name.expand() if hasattr(name, "expand") else [name]))
                       if isinstance(token, (set, frozenset)) else str(token) for token in c.expression]
            if all(constraint_value(postfix, s, t) is False for s in sources for t in targets):
                return True
        return False


# --- evaluating constraints -----------------------------------------------------------------------------------
TYPE_TERMS = ("t1", "t2")
COMPARISONS = ("==", "!=", "dom", "domby", "incomp")


def constraint_value(postfix, source, target):
    """A constraint's expression (postfix, as setools gives it: operands, name sets and operators) for a source
    context of type source (t1) and a target context of type target (t2): True or False when the types decide it
    whatever the users, roles and levels are, None when they do not, or when the expression is not one this check
    reads. Unknown values combine as in three-valued logic: false and unknown is false, true or unknown is true."""
    types_of = {"t1": source, "t2": target}
    stack = []
    for token in postfix:
        if isinstance(token, frozenset) or token not in COMPARISONS + ("and", "or", "not"):
            stack.append(("operand", token))
            continue
        if token == "not":
            if not stack or stack[-1][0] != "value":
                return None
            value = stack.pop()[1]
            stack.append(("value", None if value is None else not value))
            continue
        if len(stack) < 2:
            return None
        (right_kind, right), (left_kind, left) = stack.pop(), stack.pop()
        if token in ("and", "or"):
            if left_kind != "value" or right_kind != "value":
                return None
            values = (left, right)
            if token == "and":
                value = False if False in values else (True if values == (True, True) else None)
            else:
                value = True if True in values else (False if values == (False, False) else None)
            stack.append(("value", value))
            continue
        if left_kind != "operand" or right_kind != "operand":
            return None
        value = None
        if token in ("==", "!=") and left in TYPE_TERMS:
            if isinstance(right, frozenset):
                value = types_of[left] in right
            elif right in TYPE_TERMS:
                value = types_of[left] == types_of[right]
            if value is not None and token == "!=":
                value = not value
        stack.append(("value", value))
    if len(stack) != 1 or stack[0][0] != "value":
        return None
    return stack[0][1]


# --- evaluating conditional rules ---------------------------------------------------------------------------
class Unevaluable(Exception):
    """A rule's condition names a boolean without a known value, or is an expression without evaluate()."""


def condition_of(rule):
    """Returns (conditional expression, block) of a rule, or (None, None) for an unconditional rule. setools raises
    RuleNotConditional when an unconditional rule's .conditional is read; rule facts may also carry None."""
    try:
        cond = rule.conditional
    except Exception:  # pylint: disable=broad-except
        return None, None
    if cond is None:
        return None, None
    return cond, bool(rule.conditional_block)


def enabled(rule, value_of):
    """Whether the rule is in force when each boolean has the value value_of gives it: an unconditional rule always;
    a conditional rule when its expression's truth equals the block it sits in."""
    cond, block = condition_of(rule)
    if cond is None:
        return True
    names = sorted(str(b) for b in cond.booleans)
    values = {}
    for name in names:
        value = value_of(name)
        if value is None:
            raise Unevaluable(" ".join(names))
        values[name] = bool(value)
    if hasattr(cond, "evaluate"):
        truth = bool(cond.evaluate(**values))
    elif len(names) == 1:
        truth = values[names[0]]
    else:
        raise Unevaluable(" ".join(names))
    return truth == block


def states(module_booleans):
    """The states the denial check evaluates: the policy's defaults, then each boolean the module declares at true
    and at false, the others at their defaults. Returns (label, overrides) pairs."""
    out = [("the defaults", {})]
    for name in module_booleans:
        out += [(f"{name}=true", {name: True}), (f"{name}=false", {name: False})]
    return out


def value_in(view, overrides):
    return lambda name: overrides[name] if name in overrides else view.boolean_default(name)


def grants(view, source, target, cls, perm, value_of):
    """Whether some rule in force grants perm; only rules that carry perm are evaluated."""
    return any(perm in {str(p) for p in rule.perms} and enabled(rule, value_of)
               for rule in view.rules(source, target, cls))


def unconditional_perms(view, source, target, cls):
    perms = set()
    for rule in view.rules(source, target, cls):
        if condition_of(rule)[0] is None:
            perms |= {str(p) for p in rule.perms}
    return perms


ALLOWED_WHEN = re.compile(r"^([a-z0-9_]+)=(true|false)$")
INTERFACE_CONDITION = re.compile(r"([a-z0-9_]+):(true|false)")


def compare_policy(view, rows, denied):
    failures = []
    module_booleans = [r["source"] for r in rows if r["kind"] == "boolean"]
    for r in rows:
        if r["kind"] == "boolean":
            default = view.boolean_default(r["source"])
            if default is None:
                failures.append(f"{r['id']}: the policy has no boolean {r['source']}")
            elif default != (r["perms"] == "true"):
                failures.append(f"{r['id']}: boolean {r['source']} defaults to {str(default).lower()}, the row says "
                                f"{r['perms']}")
        elif r["kind"] == "allow":
            for p in r["perms"].split():
                if r["condition"]:
                    try:
                        ok = grants(view, r["source"], r["target"], r["class"], p,
                                    value_in(view, {r["condition"]: True}))
                    except Unevaluable:
                        ok = False
                else:
                    ok = p in unconditional_perms(view, r["source"], r["target"], r["class"])
                if not ok:
                    failures.append(f"{r['id']}: the policy does not grant {p} on {r['target']}:{r['class']}"
                                    + (f" under {r['condition']}" if r["condition"] else ""))
        elif r["kind"] == "type_transition":
            parts = r["perms"].split(" ", 1)
            name = parts[1].strip('"') if len(parts) == 2 else ""
            if not view.has_transition(r["source"], r["target"], r["class"], name, parts[0], r["condition"]):
                failures.append(f"{r['id']}: the policy has no type_transition {r['source']} {r['target']}:{r['class']} "
                                f"{r['perms']}")
        elif r["kind"] == "interface":
            allows, transitions, roles, dontaudits = interface_rules(r)
            for s, t, c, perms, cond in allows:
                if cond:
                    # Granted with the boolean in that state, as a conditional allow row is. The linker drops a
                    # conditional rule when the same access is already unconditional, so the exact rule may not exist.
                    parsed = INTERFACE_CONDITION.fullmatch(cond)
                    if not parsed:
                        failures.append(f"{r['id']}: interface condition {cond!r} is not <boolean>:true or "
                                        f"<boolean>:false; refused ({r['perms']})")
                        continue
                    boolean, branch = parsed.groups()
                    for p in perms.split():
                        try:
                            ok = grants(view, s, t, c, p, value_in(view, {boolean: branch == "true"}))
                        except Unevaluable:
                            ok = False
                        if not ok:
                            failures.append(f"{r['id']}: the policy does not grant {p} on {t}:{c} to {s} under {cond} ({r['perms']})")
                    continue
                held = unconditional_perms(view, s, t, c)
                for p in perms.split():
                    if p not in held:
                        failures.append(f"{r['id']}: the policy does not grant {p} on {t}:{c} to {s} ({r['perms']})")
            for s, t, c, perms, cond in dontaudits:
                if not view.has_access("dontaudit", s, t, c, perms, cond):
                    failures.append(f"{r['id']}: the policy lacks dontaudit {perms} on {t}:{c} to {s} under {cond} ({r['perms']})")
            for s, t, c, name, new in transitions:
                if not view.has_transition(s, t, c, name, new, ""):
                    failures.append(f"{r['id']}: the policy has no type_transition {s} {t}:{c} {new}"
                                    + (f' "{name}"' if name else "") + f" ({r['perms']})")
            for role, t in roles:
                if not view.role_has_type(role, t):
                    failures.append(f"{r['id']}: role {role} does not hold {t} ({r['perms']})")
        elif r["kind"] == "role":
            if not view.role_has_type(r["source"], r["target"]):
                failures.append(f"{r['id']}: role {r['source']} does not hold {r['target']}")
        else:
            failures.append(f"{r['id']}: rule kind {r['kind']!r} is not one this check reads; refused")
    # A row may name several permissions: each one is an access the policy must not grant.
    for d in (dict(row, perm=perm) for row in denied for perm in row["perm"].split()):
        allowed_when = d.get("allowed_when", "")
        allowed = ALLOWED_WHEN.match(allowed_when) if allowed_when else None
        if allowed_when and not allowed:
            failures.append(f"{d['id']}: allowed_when {allowed_when!r} is not <boolean>=true or <boolean>=false")
            continue
        reached = []
        try:
            for label, overrides in states(module_booleans):
                value_of = value_in(view, overrides)
                if allowed and value_of(allowed.group(1)) == (allowed.group(2) == "true"):
                    continue
                if grants(view, d["source"], d["target"], d["class"], d["perm"], value_of):
                    reached.append(label)
        except Unevaluable as e:
            failures.append(f"{d['id']}: a rule granting {d['perm']} on {d['target']}:{d['class']} to {d['source']} has "
                            f"a condition this check cannot evaluate ({e}); refused")
            continue
        if reached and not view.denies(d["source"], d["target"], d["class"], d["perm"]):
            failures.append(f"{d['id']}: the policy grants {d['perm']} on {d['target']}:{d['class']} to {d['source']} in "
                            f"{', '.join(reached)} ({d['reason']})")
    return failures


def read_denied(path):
    return generate.read_table(path, DENIED_COLUMNS)


def only(name, rows, denied, tables):
    """The rows of one module, and the denied accesses that name no type another module declares: what a host with
    that module and the modules it requires holds. tables is the directory of contexts.tsv and expected-denials.tsv."""
    contexts = generate.read_table(os.path.join(tables, "contexts.tsv"), generate.CONTEXTS_COLUMNS)
    expected = generate.read_table(os.path.join(tables, "expected-denials.tsv"), generate.EXPECTED_COLUMNS)
    modules = generate.modules(rows, contexts, expected)
    # A module and those before it in MODULES: olivares_appliance requires olivares.
    kept = generate.MODULES[:generate.MODULES.index(name) + 1]
    foreign = set().union(*(m.declared() for n, m in modules.items() if n not in kept))
    return ([r for r in rows if r["module"] in kept],
            [d for d in denied if d["source"] not in foreign and d["target"] not in foreign])


def main(argv=None):
    p = argparse.ArgumentParser(prog="compare_rules.py")
    sub = p.add_subparsers(dest="mode", required=True)
    c = sub.add_parser("cil")
    c.add_argument("--module", required=True)
    c.add_argument("--baseline", required=True)
    c.add_argument("--access", default=os.path.join(HERE, "access.tsv"))
    c.add_argument("--name", default=generate.MODULE_NAME, choices=generate.MODULES)
    q = sub.add_parser("policy")
    q.add_argument("--policy", required=True)
    q.add_argument("--only", choices=generate.MODULES)
    q.add_argument("--access", default=os.path.join(HERE, "access.tsv"))
    q.add_argument("--denied", default=os.path.join(HERE, "denied.tsv"))
    b = sub.add_parser("base")
    b.add_argument("--policy", required=True)
    b.add_argument("--te", default=os.path.join(HERE, "olivares.te"))
    lab = sub.add_parser("labels")
    lab.add_argument("--manifest", default=os.path.join(HERE, "manifest.tsv"))
    try:
        args = p.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code else 0
    try:
        if args.mode == "labels":
            rows = base_labelled(generate.read_table(args.manifest, MANIFEST_COLUMNS))
            if not rows:
                print(f"FAIL no row of {args.manifest} names a path the base policy labels: the check would hold nothing")
                return 1
            failures = label_drift(rows, file_context)
            for f in failures:
                print(f"FAIL {f}")
            print(f"RESULT {'PASS' if not failures else 'FAIL'}: {len(rows)} paths the base policy labels, "
                  f"{len(failures)} labeled otherwise")
            return 1 if failures else 0
        if args.mode == "base":
            with open(args.te, encoding="utf-8") as f:
                names = required_names(f.read())
            if not names:
                print(f"FAIL no required names read from {args.te}: the check would hold nothing")
                return 1
            missing = missing_from_base(names, base_declares(args.policy))
            for name in missing:
                print(f"FAIL the base policy does not declare the required {name}")
            print(f"RESULT {'PASS' if not missing else 'FAIL'}: {len(names)} required names, {len(missing)} missing")
            return 1 if missing else 0
        rows = generate.read_table(args.access, generate.ACCESS_COLUMNS)
        if args.mode == "cil":
            rows = [r for r in rows if r["module"] == args.name]
            with open(args.module, encoding="utf-8") as f:
                module_text = f.read()
            with open(args.baseline, encoding="utf-8") as f:
                baseline_text = f.read()
            extra, missing = compare_cil(module_text, baseline_text, rows)
            for atom in sorted(extra):
                print(f"FAIL in the module but in no row: {describe(atom)}")
            for atom in sorted(missing):
                print(f"FAIL a row the module does not hold: {describe(atom)}")
            held = len(row_atoms(rows)) - len(missing)
            print(f"RESULT {'PASS' if not extra and not missing else 'FAIL'}: {held} row atoms held, "
                  f"{len(extra)} extra, {len(missing)} missing")
            return 1 if extra or missing else 0
        denied = read_denied(args.denied)
        if args.only:
            rows, denied = only(args.only, rows, denied, os.path.dirname(os.path.abspath(args.access)))
        failures = compare_policy(SetoolsView(args.policy), rows, denied)
    except (OSError, ValueError, SystemExit, ImportError, subprocess.CalledProcessError) as e:
        print(f"compare_rules.py: {e}", file=sys.stderr)
        return 2
    for f in failures:
        print(f"FAIL {f}")
    accesses = sum(len(d["perm"].split()) for d in denied)
    print(f"RESULT {'PASS' if not failures else 'FAIL'}: {len(rows)} rows and {accesses} denied accesses checked, "
          f"{len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
