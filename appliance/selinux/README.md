# The SELinux policy modules of the product and the appliance

The AlmaLinux appliance runs with SELinux enforcing and the targeted policy, and so may any host the product's `.rpm`
is installed on. This directory holds two policy modules, generated from one set of tables (each row names its
module in the `module` column), and the spec that packages them:

- `olivares`, in `olivares-selinux`, which the product's rpm requires on every host with the targeted policy
  at this spec's Version-Release or newer (`(olivares-selinux >= VERSION-RELEASE if selinux-policy-targeted)`, which
  test_spec.py keeps equal to the spec, so an upgrade of the product alone brings its policy): the engine, its session helpers, a person's terminal, the AI tools,
  their commands, hooks and Git, and the product's files. Of the host's other services it names the system bus alone, over
  which the engine asks the system manager whether the host is going down (below). It adds a
  port record only where no record holds the port (`semanage port -a`) and modifies none, so nothing has to be
  relabeled by hand. Where the base policy keeps a port, two booleans, both on by default, let the product use it by
  its own type: `olivares_engine_bind_http` lets the engine bind 8443 as `http_port_t` (PROD-70, PROD-53; nowhere
  else, N-PROD-PORT), and `olivares_engine_connect_local_models` grants on the local model runtimes' default ports, as
  the pinned policy types them (1234 `monopd_port_t`, 8000 `soundd_port_t` and 8080 `http_cache_port_t`), exactly what
  the module grants on `olivares_model_runtime_port_t`: a session's tool connects (PROD-58 to PROD-60; the engine's
  PROD-55 to PROD-57 are held by PROD-78 too), and the session's network helper, the container relay and a managed
  runtime listen (PROD-61 to PROD-69), so a session bound to a runtime there starts; no other port type for the tool
  and the listeners (N-TOOL-LOCAL-OTHER, N-*-BIND-OTHER). The engine's own outbound TCP is not narrowed by this
  module: it may connect to every port type (PROD-78), because which hosts and ports a server reaches is the
  organisation's network's to decide (its router, firewall and DNS), so a provider, an MCP server, a directory or a
  database is reached on the port the administrator names. It binds only its own ports (N-ENGINE-BIND-*).
- `olivares_appliance`, in `olivares-appliance-selinux`, which requires `olivares-selinux` and which only the Server
  installs: first boot, the return points, the host administrator, the Cockpit sessions helper, the native PAM worker,
  the SSH host public keys, the cloud-init drop-in, the appliance's files and port 81. It moves 8443, 1234, 8000, 8080
  and 81 to their Olivares types (`semanage port -m`) and turns both booleans off.

The Community release builds `olivares-selinux` in its exported tree, which never holds `appliance/` (it ships in
olivares-server). `generate.py` therefore also writes `packaging/selinux/`: both modules' sources, this directory's
spec, which `scripts/build-selinux-package.sh` builds `--without appliance` for a release, and `builder.json`, the
recipe's pinned `almalinux:10` builder, the `selinux-policy` builds of its lock and the build tools' whole transaction
(`distribution.policy_builder_packages`: `rpm-build`, `make`, `bzip2`, `checkpolicy` and every package dnf installs or
upgrades with them), the files that `build-rpm.sh` installs too, with every repository disabled. Its
`--check` holds them, and `test_manifest.py` (which pull-request checks run on every change) fails on a copy that is not
the generator's output, so the export builds the modules the Server carries.

An installed Server takes a new `olivares-selinux` only with `olivares-appliance-selinux` of the same version and
release. While no Server release of a version is published, its package channel serves the second one built from
`packaging/selinux/` too (`scripts/build-selinux-package.sh --appliance-for`), in one rpmbuild whose `olivares-selinux`
must be the release's signed one in every file, dependency and scriptlet. `olivares-appliance-base` stays as installed.

## What it confines

| Domain | Runs | Started by |
|---|---|---|
| `olivares_snapshotcore_t` | the return-point observe, good, verify and excluded-state guard units | PID 1 |
| `olivares_firstboot_t` | first boot and its readiness unit | PID 1 |
| `olivares_host_admin_t` | the one-shot host-administrator helper (`olivares-host-admin.service`): it checks the engine's request against root's files, runs the distribution's `useradd`, `userdel` and `chpasswd` in `useradd_t` and `passwd_t`, and writes only its closing marker | `olivares-host-admin.path`, when the engine writes its request |
| `olivares_t` | the product engine (`olivares.service`) | PID 1, enabled by first boot |
| `olivares_tool_t` | an AI tool the engine installed (`/var/lib/olivares/tools`), in a session, a sign-in or an install probe | the engine's confine helper, by its exec of the tool |
| `olivares_cmd_t` | a shell or generic program (`bin_t`, `shell_exec_t`) such a tool runs: its Bash tool and the programs it calls | the tool's exec of the program |
| `olivares_engine_cmd_t` | generic programs the engine runs, including local session Git and MCP stdio servers | the engine's exec of a generic program |
| `olivares_checkpoint_git_t` | a session's checkpoint git: git init, each turn's snapshot, the turns' diff and a rewind, on the engine's checkpoint repositories alone | the engine, which names it for its exec of git |
| `olivares_pgbackup_t` | the engine's PostgreSQL client programs: `pg_dump` for a backup, `pg_restore` to check a dump, read its folders, restore it and drill a restore; they alone of the engine's programs reach its database and the dump in `backups/` | the engine, which names it for its exec of the program |
| `olivares_model_server_t` | the llama.cpp (`llama-server`) or vLLM an administrator installed and the engine runs, and the workers it starts; it alone of the engine's programs listens | the engine's confine helper, which names it for its exec of the program |
| `olivares_terminal_t` | a person's terminal shell in a registered folder, and the commands the person types in it | the engine's confine helper, which names it for its exec of the shell |
| `olivares_dr_t` | the child that packs a backup's accounts tree, persons' homes included, and restores it (`olivares dr tree-pack`, `dr tree-unpack`) | the engine, which names it for its exec of its own program |
| `olivares_hook_t` | Claude Code's PEP hook, `olivares claude-hook`: it reads the tool call, resolves the paths it names and asks the engine's PEP | the command domain's exec of `/usr/bin/olivares` (the hook line runs through `sh`) |
| `olivares_helper_cockpit_t` | the Cockpit sessions helper, one instance per connection: it attests the engine alone, runs journalctl in place (the pinned base policy labels it `journalctl_exec_t`; `generate.py` lets this domain alone run it, never as an entry point, and refuses the helper any generic command type) and reads the system journal; it writes nothing | `olivares-cockpit-sessions.socket` |

Every unit's program has its own entry type, so no appliance service runs in a catch-all domain. The booted-root
capture runs in the initrd, before the policy is loaded. The module adds no permissive domain and one boolean,
`olivares_operate_runtime`, off by default: it lets the product run a conducted runtime that needs executable
memory, and is set with the Operate drop-in.

First boot's cloud-init host-owner drop-in has its own type, so first boot writes no other file in `/etc`.

The guestinfo carrier asks the VMware tools with `vmtoolsd --cmd`, which first boot runs in its own domain (FBOOT-107)
with the tools' vsock channel to the hypervisor (FBOOT-108). It never enters the tools' domain, `vmtools_t`, which the
base policy leaves unconfined (N-FBOOT-VMTOOLS-DOMAIN), and never runs `vmware-rpctool`, a generic command. Its lookup
of `/etc/vmware-tools/tools.conf` stays refused, because the directory has the type of the tools' unconfined scripts: the
query runs on the tools' defaults, and the refusal is an expected denial that leaves no AVC (N-FBOOT-VMTOOLS-CONF). The
tools' policy gives `/usr/bin/VGAuthService` the same type as `vmtoolsd`, so FBOOT-107 admits it too; the carriers'
closed program list runs `vmtoolsd` and never `VGAuthService`.

Before each confined launch, the confine helper judges the PATH it hands the child (`modules/sessions/confine/path_tools.go`):
it follows every link of the system's program folders to the program it leads to, which stats that program. The engine
holds `getattr` on every program type for it (PROD-81, the `exec_type` attribute), and nothing more on them.

Every Go program reads its cgroup limits and the huge page size before `main`, whatever domain it runs in: each
domain holds `search` on `cgroup_t` directories and `open read` on the `sysfs_t` huge page file (`GORT-*`). `getattr` was never
asked for. A
program that runs directly in the system slice or in a login session, where the cpu controller is on, also reads
`cpu.max` of its cgroup: first boot, the engine and the host-administrator helper hold that
read too. A helper instance sits in its template's slice, which has no `cpu.max`, so the other helpers do not hold it.
`test_manifest.py` requires exactly the first two reads of every domain with an entry point except the snapshot core,
whose program is not in this tree (the test fails when it appears), and names the domains of the third. The grants
are as narrow as the base policy's types let them be, which is wider than the files: `cgroup_t` labels every cgroup
control file, so those domains can also read, for example, `cgroup.procs` and `memory.stat`, and `sysfs_t` every sysfs file
that has no type of its own. A module cannot type one file, and the generator writes a `dontaudit` only for a row of
`expected-denials.tsv`.

An installed AI tool runs in `olivares_tool_t`. It executes its own program (`olivares_tool_exec_t`), keeps its state
in its account's home (`/var/lib/olivares/accounts`, `olivares_tool_home_t`), works in its session's folder
(`olivares_workspace_t`) and uses a TMPDIR the engine makes for it under `/var/lib/olivares/tool-tmp` (`olivares_tmp_t`).
It reads, and never changes, the agents, commands and skills the engine delivers into a session's private HOME
(`/var/lib/olivares/session-skill-homes`, `olivares_skill_home_t`), and follows the links the engine makes there: the
Gemini CLI's `$HOME/.gemini` to the account's selected configuration home, and one link to each of the account's own
skills, beside the assigned ones; the engine makes them, reads the Gemini CLI's settings through its link before the
launch and removes them (TOOL-151), and the tool follows them (TOOL-152); it makes, replaces and removes none of them
(N-TOOL-SKILLHOME-LINK), and its commands do not follow them (N-CMD-SKILLHOME-LINK). The HOME's `.cache` and `.local`,
the two folders Landlock lets the tool write there, are made by the engine with the type the same folders have in an
account's home, `olivares_tool_home_t`, by name (TOOL-149, TOOL-150, C145, C146); a folder of either name that a
delivered skill carries deeper in the HOME gets that type too, and Landlock keeps it read only. The engine's own git
repositories of a session's turns (`/var/lib/olivares/session-checkpoints`, `olivares_checkpoint_t`) are written by
the engine and by the checkpoint git, `olivares_checkpoint_git_t`, alone (CKGIT-*): the engine names that domain for
its exec of git on a checkpoint repository (`StartInDomain`, as for `olivares_dr_t`), and every other generic program
it runs, its MCP stdio servers among them, stays in `olivares_engine_cmd_t`, which reaches no checkpoint repository
(N-ECMD-CKPT) and neither traces nor kills the checkpoint git (N-ECMD-CKGIT-*). So none of them can rewrite a session's
rewind history.
The checkpoint git has no network and never reaches a session's folder (N-CKGIT-*): the engine reads the folder and
hands git the bytes. No session domain reaches either.
The engine's database is reached by the engine and by its PostgreSQL client programs alone: `pg_dump` and `pg_restore`
run in `olivares_pgbackup_t` (PGBKP-*), which the engine names for each exec (`runPgClient`, `StartInDomain`), so the
engine's command domain, where its MCP stdio servers run, connects neither to `postgresql_port_t` (N-ENGCMD-ENGINE-DB) nor
to a local server's socket (N-ECMD-PGSOCK), and reads or writes no dump (N-ECMD-BACKUPS-RW). The dump travels on the
descriptor the engine opened in `backups/`; the client programs open no backup, reach no session and no port but
PostgreSQL's (N-PGBKP-*), and no session domain traces, kills or inspects them. Not measured: these rows have not been
through an enforcing run in their own domain yet; they were measured in the engine's command domain (ECMD-114 to ECMD-127).
Tool process monitoring can read the tool command domain's process files, but cannot search or read
process files in the engine command, Git publication, Git import, checkpoint git, PostgreSQL client or model server domains. Engine children do not
share the process label of a tool's commands, even when their UID and PID namespace match.
Claude Code's installed program has `olivares_tool_claude_exec_t`, OpenCode's `olivares_tool_opencode_exec_t` (OpenCode 2
re-executes itself for its private server) and Mistral Vibe's `olivares_tool_vibe_exec_t` (a PyInstaller program, which
executes itself once at start): both native and container-relay entry still select `olivares_tool_t`. The second
program of Antigravity's release, which its ACP server starts for each session, has `olivares_tool_antigravity_exec_t` and is
no entry point. Neither is Ollama's model runner, `llama-server`, which has `olivares_tool_ollama_exec_t`. These five, with
OpenCode's ripgrep, are the only installed programs the tool domain may execute without a transition.
The Ollama the engine runs is in the tool domain too, and so is the runner it starts for each model. It writes its home and its
models, `/var/lib/olivares/ollama/home` and `/var/lib/olivares/ollama/models` (`olivares_tool_home_t`). `started.json` beside
them, the engine's record of who started it, keeps the data directory's type, which no tool writes.
The llama.cpp and the vLLM the engine runs are not in the tool domain: an administrator installs `llama-server` or `vllm` with
the host's own programs (`bin_t`), and each runs in a domain of its own, `olivares_model_server_t`. It writes its home, its
TMPDIR and the models it downloads in `/var/lib/olivares/model-servers/llama-cpp` or `/var/lib/olivares/model-servers/vllm`
(`olivares_model_server_var_lib_t`), which no session, terminal, MCP server or session Git reaches (N-*-MSRV-*), and not the
engine's record of who started it, `<kind>.json` beside that folder (N-MSRV-DATA-WRITE). It listens on a free loopback port of
the ephemeral range and binds no port that has a type (N-MSRV-BIND-*); no other program the engine runs listens (N-ECMD-LISTEN).
A model that lies anywhere else needs the type of that folder. The command prints the label and changes nothing when another
service has the folder:

```sh
sudo stat -c %C /srv/models | awk -F: '$3 !~ /^((cephfs|cifs|default|fusefs|mnt|nfs|tmp|unlabeled|user_home|user_tmp|usr|var)_t|olivares_model_server_var_lib_t)$/ {print; n=1} END {exit (n || !NR)}' && sudo semanage fcontext -a -t olivares_model_server_var_lib_t '/srv/models(/.*)?' && sudo restorecon -RF /srv/models
```

Not measured: these rows (MSRV-*) were read in the code and have not been through an enforcing run yet. They grant no GPU
device and no shared memory (`/dev/shm`), so on an enforcing host a server that needs either is not known to start.
A file a tool keeps in memory only (memfd_create) has `olivares_tool_memfd_t`: Antigravity's ACP server maps its native
libraries from such files, and a tool starts no program from them.
It reaches the engine's egress proxy over loopback TCP, never one of the engine's own sockets, and it reads nothing in
`/etc/olivares` or the engine's data. The engine's own scratch in `/tmp` (the egress proxy's socket, signature checks,
DR restores) has a type of its own, `olivares_engine_tmp_t`, which no tool rule names. A shell or generic program the
tool starts runs in `olivares_cmd_t`: it works in the session's folder and the TMPDIR, may run what it builds there,
and reads none of the account's login files; it never enters the tool's domain again. A command may enter only the native
or in-container hook domain, and only by running that hook's engine entrypoint: Claude Code's PEP hook reads names and links
in the session's folder and TMPDIR, never a file's contents, and makes one TCP connection to the PEP. Limits of this release:

- Native sessions and provider accounts are not separated from each other by SELinux: every native tool runs in the one
  domain, so their separation is the confine helper's (Landlock and the session's own folder). Container sessions are
  MCS-constrained on `container_file_t`: one container's tool, command and hook cannot read or change another
  container's labelled files. Two types hold every native session's files alike: `olivares_workspace_t`, every
  session's folder, and `olivares_skill_home_t`, every session's private HOME with its delivered agents, commands and
  skills; the HOME's `.cache` and `.local` have `olivares_tool_home_t`, the type of every account's home. What keeps one
  native session off another's folder and HOME is the session's Landlock grant alone: its own folder, and its own private
  HOME read only but for those two folders (`spec.Confinement.ReadOnly`, `modules/sessions/session_skills.go`).
  Neither DAC (every session runs as the engine's user) nor MCS (native sessions carry no categories) separates them.
- The Gemini CLI does not start under this module (measured on an enforcing AlmaLinux 10 host, 2026-11-28): its
  installed program is the product's `/bin/sh` launcher (`cmd/olivares/internal/toolinstall/gemini.go`), which runs
  the host's Node.js. In `olivares_tool_t` the shell is refused as an interpreter (`map` on `shell_exec_t`), so the
  install's probe ends with SIGSEGV, and `node` (`bin_t`) would enter the command domain. Its private HOME's link is
  made and read by the engine (TOOL-151) and readable by the tool (TOOL-152); the tool's own read of it is unmeasured.
- The image ships no `git`, so a session's commands cannot use it until it is installed.
- The tool and its commands share the session's folder and the TMPDIR, so a command (a repository's build script) can
  write files the tool later loads in its own domain, such as its configuration or plugins. The command domain keeps a
  command itself off the account's login files; it does not keep the tool from loading what a command wrote.
- The hook domain may connect to an ephemeral-range port on any host, not only the PEP's: the PEP listens on a port the
  kernel chooses, and SELinux checks a port's label, not its address. Only `/usr/bin/olivares` runs in that domain; in
  it the program refuses every command but `olivares claude-hook` before it runs, and claude-hook refuses an endpoint
  off loopback before it dials (both exit 2). An unreadable SELinux context denies every other command too, and the
  hook client follows neither redirects nor environment proxies, so only a compromised `olivares` binary could reach
  a remote port. A file-labeled endpoint (a unix socket) would close it in the policy.
- The engine runs `podman` as a client of the engine user's rootless podman service for `isolation=container`
  (DOCK-01, DOCK-02, PODM-01..06): its unit sets `CONTAINER_HOST` to that user's socket, so `newuidmap` runs in the
  service and never in the engine. The engine has no access to the Docker daemon: its user is not in the docker group, and
  `container_var_run_t` (`/run/docker.sock`) is closed to it (N-ENGINE-DOCKER-SOCK). The socket carries the runtime's
  label, `container_runtime_t`, which the Docker daemon shares; the node's type is what tells the two apart. The engine
  user's systemd manager exists (it starts that service). The engine finds it by its `systemd/private` socket and asks
  it for each session's scope (below); its look at the manager's `bus` socket stays refused (N-ENGINE-USERBUS, an
  expected denial, not audited). podman is given an `XDG_RUNTIME_DIR` of its own (`/var/lib/olivares/podman-client`),
  so the podman client looks for no manager.
- A session's container runs its tool in the tool's own domain (CTR-03..05), with
  the native session's Olivares rules plus only measured image-file access, not upstream `container_domain` or
  `svirt_sandbox_domain` rules. The container starts in the relay domain (`--security-opt
  label=type:olivares_container_relay_t`): its first process is the engine's folder check, which only stats each mounted
  folder and the check's own directory (RELAY-36..39) and enters the tool's domain by its exec of the tool only when every
  mount is the one the engine checked. runc has no transition into the tool's domain (N-CTR-TOOL-DIRECT). Its tool, command and in-container hook are MCS-constrained. Olivares-labelled tool and
  workspace mounts keep their types (`NoRelabel`), so a container session cannot take them from native sessions; other
  paths get the container's labels. Plain `container_t` gets no access to accounts' files or workspaces and cannot enter
  the hook domain (N-CONTAINER-HOME, N-CONTAINER-WORKSPACE, N-CHOOK-CONTAINER-ENTRY). The service that starts it is the
  engine user's rootless podman (`container_runtime_t`, as the Docker daemon was), outside this module's domains.
- A local MCP server's test probe runs from the engine with its folder in the engine's `/tmp` scratch, not in the tool
  or command domain, so it is not covered by these rules.
- The policy package relabels `/var/lib/olivares` recursively at the end of its install or upgrade transaction,
  including folders the engine made before the policy knew their types. The models of an Ollama that runs in a container
  keep the label its runtime gave them, `container_file_t`: `restorecon` changes no type the distribution lists in
  `customizable_types` unless it is given `-F`. No manual relabel is needed unless the package reports a failure.
- A person's own folder, «My files» (`/var/lib/olivares/files/tenant-<id>/<person>`), is a registered folder with the
  workspaces' type: the engine makes the `files` root by name (TOOL-153) and the package's relabel keeps it (C148). Before
  these rows it had the data directory's type, which a person's terminal and a session's tool cannot list or write.
- A workspace registered outside `/var/lib/olivares/workspaces` keeps its own label, which the tool domain cannot use.
  Label it once as olivares_workspace_t with the command of `INSTALL.md`, which reads the present label first and stops at
  a folder of another service, with `[[:space:]]` for a space in the path: `semanage` takes none.

A native session runs under its memory and task ceilings in a transient systemd scope that the engine user's user
manager makes (`systemd-run --user --scope`, `modules/sessions/session_scope_linux.go`): past its memory ceiling the kernel
kills that session alone, and past its task ceiling it cannot fork. That manager, the account's `user@<uid>.service`, runs in
`unconfined_t` on the targeted policy (measured on AlmaLinux 10.2 with selinux-policy 42.1.27, 2026-12-03), so whatever may
talk to it may have it start a unit outside every confinement. The engine alone does (SCOPE-01 to SCOPE-12). It finds the
manager by its private socket, and names its own domain for its exec of `systemd-run` (`StartInDomain`), which connects
to that socket, passes the manager's own `start` and `status` checks of `system`, and runs the scope's environment stage
and the session guard, both the engine's own program, in the scope. So the chain never changes domain: a change would
have the kernel check every descriptor the engine hands the session again, and the session's held folder failed that
check (measured with a domain of its own for the chain, which is why there is none). A plain exec of a generic program
still enters `olivares_engine_cmd_t`, so the engine's MCP stdio servers reach neither the manager nor its runtime
directory (N-ECMD-USERMGR, N-ECMD-USERRUN), and no session domain reaches its socket (N-TOOL-USERMGR, N-CMD-USERMGR,
N-TERM-USERMGR, N-HOOK-USERMGR). Every confined child's mount layer covers the user's runtime directory with an empty
file system (SCOPE-02); the engine's mount probe first binds its own directory read-only and covers it the same way
(SCOPE-03, SCOPE-04: the bind is made read-only by a bind remount, the unit's system call filter refusing
`mount_setattr`; SCOPE-09 and SCOPE-10 on a host whose `/tmp` is a tmpfs, measured with `tmp.mount` started), and covers
`/etc/ssh/ssh_config.d` with a read-only tmpfs holding copies of root's trusted SSH client drop-ins (SCOPE-11 for `mounton`
on `etc_t:dir`, SCOPE-12 for `open` and `read` on the newly mounted `tmpfs_t:dir` so `coverWithCopies` can open it
`O_DIRECTORY` before creating each copy and remounting it read-only; session domains keep `tmpfs_t:dir` restricted to
`getattr` and `search`). The copies that a local MCP server sees of the programs of a read-only package are made on a
tmpfs over its TMPDIR, with the TMPDIR's label (PTMP-10), which is unmounted before the server starts (SCOPE-28, read
from the kernel's hooks and not yet measured on an enforcing host). `generate.py` admits the engine's two rows on the
manager (`USER_MANAGER`, SCOPE-06 and SCOPE-07) as the module's one unconfined target, and its exec of `bin_t` in place
(`SCOPE_RUNNER`, never as an entry point). Limits of this release:

- A compromised engine can use the manager to start a unit outside its own confinement, as the account it runs as. It
  already drives that account's rootless podman service for container sessions, whose policy may start a container in
  `spc_t`, an unconfined type (`allow container_runtime_domain spc_t:process transition`), so the scope adds no kind of
  reach the engine did not have; it is a door all the same, and only the engine's domain holds it.
- A host that maps the engine's account to a confined SELinux user gives its manager another domain: there the scope is
  refused, with an AVC, and sessions run without their ceilings, which `olivares doctor` names.
- An engine of an earlier release under this module finds the manager and covers its directory, but runs `env` and
  `systemd-run` in `olivares_engine_cmd_t`, which is refused at `/run/user` (one AVC per launch): its sessions keep
  running without their ceilings until the engine of this release replaces it.

When a session's tool ends and nobody asked for it, the engine asks the system manager whether the host is going down
(`systemctl is-system-running`, `hostStopping` in the same file): at a reboot systemd may end the sessions before it stops the
engine, and a tool that ends with 0 on SIGTERM (Codex) gives no other sign, so its session goes on at the next start only
when the manager answered. `systemctl` runs in the engine's own domain, connects to the system bus and reads the manager's
state (NPAM-56, NPAM-59 to NPAM-68; the Server reads the native PAM worker's main process with the same rows). The engine
tells the manager nothing: it starts, stops and changes neither the manager nor a unit (N-ENGINE-MANAGER-CONTROL,
N-ENGINE-UNIT-CONTROL), and no session domain reaches the bus.

A person's terminal runs in `olivares_terminal_t`. The engine opens the pty (`ptmx_t`, `devpts_t`), and its confine
helper names the terminal domain for its exec of the shell (`core/runtime/confine`, `Policy.ExecDomain`): there is no type
transition on the engine's exec of `shell_exec_t` and no `execute_no_trans`, so any other shell the engine runs is refused.
The shell uses the pty it inherits, which `less`, `man` and the git pager open again as `/dev/tty` (TERM-75), works in
its folder and its TMPDIR, and runs what the person types in place. Another person's pty is out of its reach by the
view, not by type: on a server of two or more people each terminal has a devpts instance of its own that holds its pty
alone (PVIEW-06, PVIEW-08), and a terminal started with the host's view is ended once a second person joins. Its home, `/var/lib/olivares/accounts/.persons/<tenant>/<person>/home`, has the type `olivares_person_home_t`,
and only this domain writes in it. The engine creates that folder, and the persons and tenant folders above it
(`olivares_person_dir_t`), by name, so they never inherit a tool login's `olivares_tool_home_t`. The engine adds no name
in a home and opens no file there; when a person is removed, it removes their home with what it holds (TERM-78 to
TERM-84: it lists each folder and unlinks each name, which the kernel checks as `read`, `write` and `remove_name` on
the folder). No tool, command, hook or Git domain searches the persons folder. A backup packs the
accounts tree, and a restore writes it back, in a child of the engine's program that the engine starts in
`olivares_dr_t` (DRT-01 to DRT-33): it lists, reads and remakes the accounts' and persons' homes, gives a restored
persons folder, home and launchers folder their types by name as the engine does, writes the sealed tree only through
the descriptor the engine hands it (the file the engine made in the backup directory, or the bundle member it opened)
and has no network (N-DR-*). Not measured: none of these rows has been through an enforcing run yet. Limits of this release:

- The terminal's network is outbound only (TERM-48 to TERM-59, ROUTE-19, ROUTE-22): the network is the
  organisation's, so it connects on any port (`port_type`), Git over SSH included, the resolver's files and the system
  trust store read only. A port type names no host, so which hosts it reaches is not this policy's to say: the
  organisation's router and firewall decide, and the session's own route (pasta or slirp4netns, `pasta_t`, ROUTE-01 to
  ROUTE-10; ROUTE-30 for the engine's exec of pasta under the unit's `NoNewPrivileges`) never reaches the host's loopback, where the engine's and a local database's listeners are. A folder's own
  terminal shares the host's network, so the grant leaves out the port labels of the Server's own services
  (`generate.py` SERVER_PORTS): it never connects to the engine's console or gRPC ports (8443, 8444), Nginx Proxy
  Manager's loopback admin UI (81, `olivares_app_admin_port_t`), a local model runtime or the engine's database, which as
  a local PostgreSQL listens only on a `postgresql_port_t` port (N-TERM-CONSOLE-PORT, N-TERM-GRPC-PORT,
  N-TERM-APP-ADMIN-PORT, N-TERM-MODEL-PORT, N-TERM-ENGINE-DB). SELinux checks a port, not an address, so a PostgreSQL
  elsewhere on 5432 is out of reach too; a project's own database on another port is not. The console's public address
  on 443 is a host on 443 like any other and asks for sign-in, as from the person's browser. The commands of a session
  (ROUTE-18, ROUTE-20) have the same grant, less the same ports (N-CMD-ENGINE-DB, N-ENGCMD-ENGINE-DB), and git over
  SSH in a tool's Bash resolves its host from the same files and sets its sockets' options as the terminal does
  (ROUTE-16, ROUTE-17, ROUTE-31 to ROUTE-33; the resolver's files read only, N-CMD-NETCONF-WRITE). It binds,
  listens on and accepts nothing (N-TERM-INBOUND, N-TERM-NODE-BIND, N-TERM-UDP-BIND, N-TERM-PORT-BIND), so a tool's
  sign-in must use its device-code or pasted-code flow, not a callback on a local port (for example
  `codex login --device-auth`). SELinux checks no port on UDP send or connect, so the terminal can send UDP to any host
  and port, as the engine and the tool domain can. It opens no raw or packet socket. The engine's own outbound TCP is
  its own (PROD-78), not the terminal's.
- The terminal runs a managed AI tool the person may use in place, in its own domain (TERM-44 to TERM-47): the tool
  never enters the tool domain (N-TERM-TOOL-DOMAIN), so it reaches no tool login, and the terminal changes nothing in
  the tools tree (N-TERM-TOOL-WRITE, N-TERM-TOOLDIR-WRITE, N-TERM-CLAUDE-WRITE). Every release has one type, so which
  releases it reaches (each offered tool's `bin` and `lib/<program>`, never another version, a staging folder or a
  receipt) is the confine helper's Landlock grant, as is which person's home. The tools' JIT runtimes need executable
  memory in the terminal domain, as in the tool domain. Claude Code there reads and watches what it does in a session
  (TERM-100 to TERM-103), the server's managed settings in `/etc/claude-code` included (TERM-105, TERM-106). It also
  watches the folder's own `.claude/settings.json` and `.claude/settings.local.json` (TERM-104), as in a session, which
  loads neither (TOOL-203). What it asks for and works without stays refused, without an AVC: the engine's processes in
  `/proc`, a `.gitignore` in the engine's data directory, `rpm`, and a link in its TMPDIR to a sub-agent's transcript
  (N-TERM-ENGINE-PROCSEARCH, N-TERM-DATA-GETATTR, N-TERM-RPM-EXEC, N-TERM-TMP-LINK).
- The terminal cannot run the engine's program (N-TERM-ENGINE-EXEC) or OpenCode's sessions' ripgrep (N-TERM-RG-EXEC), and it
  never signals or traces the engine (N-TERM-ENGINE-PROC) or lists, reads or changes its data
  (N-TERM-DATA-LIST, N-TERM-DATA-READ, N-TERM-DATA-WRITE). `compare_rules.py policy` measures each of these against
  the installed policy, base rules included.
- The shell is a login shell (`modules/sessions/terminal.go`), so it reads AlmaLinux's `/etc/profile` and `/etc/profile.d`:
  `tty` names its pty through `/dev/pts` (TERM-65), `find`, `df` and `stat -f` read their file system's statistics
  (TERM-66), and `hostname` runs in place (TERM-67), as the profile asks it for HOSTNAME. The profile asks
  `hostnamectl --transient` first; its look into systemd's `/run/systemd` stays refused without an AVC
  (N-TERM-SYSTEMD-RUN, an expected denial), so it fails and the profile falls back to `hostname`.
- Host names: a program that looks up a name itself reads `/etc/resolv.conf`, which is often a link (TOOL-228, ROUTE-32,
  TERM-54, ECMD-124, GPUB-27, PGBKP-20). NetworkManager may keep the file in `/run/NetworkManager`, which every domain that
  looks up names may search (TOOL-229, ROUTE-33, TERM-56, ECMD-144, GPUB-32, PGBKP-25). The engine may also stat that folder
  (PROD-41): the confinement helper resolves each link of `/etc` before it grants the file behind it, and no session
  started without that. systemd-resolved, which Fedora has, keeps the file in `/run/systemd/resolve`, and no session domain
  may search `/run/systemd` above it (N-TOOL-SYSTEMD-RUN, N-CMD-SYSTEMD-RUN, N-TERM-SYSTEMD-RUN). Those refusals stay: the
  mount layer of every confined child covers `/run/systemd` with a read-only tmpfs that holds the resolver's folder and
  nothing else (SCOPE-27; `showResolver`, `modules/sessions/confine/resolver_linux.go`). Where a host gives a session no
  mount namespace, such a program finds no names there; one that uses the session's proxy does. The engine's own Git and its
  PostgreSQL client programs run outside a session, without that cover: they pass through `/run/systemd` to the resolver's
  folder (ECMD-145, GPUB-33, PGBKP-26) and write to no socket of the system manager's there (N-ECMD-SYSTEMD-SOCK,
  N-GPUB-SYSTEMD-SOCK, N-PGBKP-SYSTEMD-SOCK). On Fedora the C library's modules for names also try a datagram socket and
  `/proc/net/if_inet6`: the first stays refused without an AVC in the managed Ollama (N-TOOL-UNIX-DGRAM), the second in a
  command and a terminal (N-CMD-PROCNET-LINK, N-TERM-PROCNET-LINK).
- Everyday commands work in the terminal and in a tool's Bash (`olivares_cmd_t`) alike: `ps`, `top` and `pgrep` list
  `/proc` and read the kernel's counters and the machine's CPU and memory nodes (TERM-68 to TERM-71, TOOL-154 to
  TOOL-156); `ssh-keygen` and `ip` run in place (TERM-72 to TERM-74, TOOL-157 to TOOL-159), never in `ssh_keygen_t` or
  `ifconfig_t`; `ssh` reads root's client drop-ins from the read-only copies over `/etc/ssh/ssh_config.d` (TERM-76,
  TOOL-160); `hostname` is found on a tool's Bash PATH (TOOL-97); `timeout` and `setsid` in a tool's Bash give a command a
  process group of its own (TOOL-163) and its commands read their file system's statistics (TOOL-164); a person reads `/etc/hostname` in the terminal (TERM-85). `ip` answers «Cannot open netlink socket: Operation not
  permitted»: the session's socket filter refuses netlink by design and the shell holds no network capability. What
  stays refused, without an AVC, as expected denials: the engine's and the tool's own processes in `/proc` (their
  environment holds what a session must not see), the host's logins in `/run/utmp`, the mail spool and systemd's runtime
  folder (N-TERM-ENGINE-PROCDIR, N-CMD-ENGINE-PROCDIR, N-CMD-TOOL-PROCDIR, N-TERM-UTMP, N-CMD-UTMP, N-TERM-MAILSPOOL,
  N-CMD-SYSTEMD-RUN). `ps` lists the processes the person may see.
- Every person's shell runs in the one domain. What keeps one person out of another's home is the confine helper's
  Landlock grant of that home alone, as for native sessions.
- The worktree setup command runs `/bin/sh` from the engine without naming a domain, so the appliance refuses it.
- The engine holds the key that seals a backup's trees and starts the backup trees' child itself, so a compromised
  engine can still pack or remake whole accounts trees, persons' homes included, through the child's two fixed
  commands (`olivares dr tree-pack`, `olivares dr tree-unpack`). `olivares_dr_t` narrows what a compromise of the
  engine reaches; it is not a wall against the engine.

On a server of two or more people the engine starts each session, terminal, SFTP session, Git command and MCP server
in a PID and an IPC namespace of its own, so it sees only its own processes. The first process there is the engine's
program in the engine's domain. Before it runs anything of the session it mounts a `/proc`, a `/dev/shm` and a
`/dev/pts` of the session's own (`core/runtime/confine`, `MountPrivateProc`), in namespaces the engine made for that
session. `olivares_t` holds those mounts and nothing wider (PVIEW-01 to PVIEW-09): `mount` on the `proc_t`, `tmpfs_t`
and `devpts_t` filesystems; `mounton` over those three directories, over the root for the change that keeps the mounts
in the session's own namespace, over `/dev/ptmx`, and over a pty's name in the session's own devpts instance (a
terminal keeps the device name it was given). The engine holds its capabilities only in the user namespace of that
process (TOOL-61), so the kernel refuses it a mount in the host's namespace whatever the policy says. No domain a
session runs in mounts (N-PVIEW-TOOL-MOUNT, N-PVIEW-CMD-MOUNT, N-PVIEW-TERM-MOUNT), and the engine neither remounts a
`/proc` nor mounts a disk filesystem (N-PVIEW-REMOUNT, N-PVIEW-DISK-MOUNT); `compare_rules.py policy` holds each of
these against the installed policy. Without the rows no session starts on a server of two or more people: the engine
refuses it and names this package.

- Measured on an enforcing AlmaLinux 10.2 guest with selinux-policy-targeted 42.1.18-4.el10_2.4, the engine in
  `olivares_t` under the installed unit: with the module of 1.0.0-34 the engine's own check of the view is refused at
  the first mount; with PVIEW-01 to PVIEW-08 it is refused at the bind over `/dev/ptmx` (`ptmx_t` in the unit's
  private `/dev`); with PVIEW-01 to PVIEW-09 it builds the view.
- Not measured: the rows one at a time between those two, PVIEW-08 (the engine's check opens no terminal), and the
  appliance image itself. The enforcing run on the image, with a second person's session and a terminal, is still
  to be made.

A session, terminal or SFTP session on the host's network (no network boundary of its own) can make unix sockets, and
Landlock does not govern `connect(2)` to a socket at a path. Each person has one TMPDIR, shared by that person's sessions
and terminals: `/var/lib/olivares/tool-tmp/p-<hex>-<n>`, made by the engine (0700) and labelled `olivares_tmp_t` by the
root's file context, as a child's own TMPDIR is, and removed when the person's last session and terminal end. So, on a
server of two or more people, the same first process also covers the root of the confined children's TMPDIRs
(`olivares_tmp_t`, PTMP-02) with an empty tmpfs of the session's own (`MountPrivateTemp`), binds back, at its own path,
its person's TMPDIR and what the launch hands the session (its folder, what its confinement grants, its program), and
binds its person's TMPDIR over `/tmp` (`tmp_t`, PTMP-01); when the launch hands it a path under `/tmp`, `/tmp` gets an
empty tmpfs with that path bound back instead. It makes the mount points in its tmpfs (PTMP-03 for directories, PTMP-04
for a kept file or socket) and binds a directory over a `tmpfs_t` one as PVIEW-04 already allows. Another person's
TMPDIR, and the sockets that person's tools made there, are not in the session's view. The rows name `tmpfs_t`, the type
of every tmpfs, the host's `/dev/shm` included; the engine makes nothing there.
The session's TMPDIR, and a HOME-less child's HOME in it, keep their real path below the covered root, so each domain
a session runs in (`olivares_tool_t`, `olivares_terminal_t`, `olivares_cmd_t`, `olivares_engine_cmd_t`,
`olivares_hook_t`) searches the cover's root and reads what it is (`getattr search` on `tmpfs_t` directories, PTMP-05 to
PTMP-09). None may list or write a `tmpfs_t` directory, so the cover's listing stays closed. The cover keeps the
`tmpfs_t` label rather than a `rootcontext=` of `olivares_tmp_t`: whether the session's user namespace may set a
context on its mount was not measured, and the search rows ask nothing of it. What a program then makes in its TMPDIR
is what the domain's `olivares_tmp_t` rows allow: directories and files. No session domain has `sock_file` on
`olivares_tmp_t`, and `test_terminal.py` refuses the terminal any unix socket, so a tmux server or an ssh agent is
refused at `bind` on the Server, as before 1.0.0-47.

Symbolic links in a TMPDIR need care, because one type labels every session's TMPDIR and the policy cannot tell whose
link it is. A session's commands and a local MCP server make and follow them there: npm links a package's programs in
`.bin`, uv and `venv` an environment's `python` (TOOL-212, ECMD-130). A link gives its reader nothing: the kernel checks
what it leads to as if the reader had named it. What must not happen is that the engine, which reaches more, follows one:
it may look at such a link and remove it with the folder (ECMD-131), and reads none (N-ENGINE-TMP-LNK-READ), as in a
session's folder (N-ENGINE-WORKSPACE-LNK-READ). A tool and a person's terminal make none (N-TOOL-TMP-LINK,
N-TERM-TMP-LINK).

- Not measured: none of PTMP-01 to PTMP-09 has been through an enforcing run. Each is read from the kernel's hooks: a
  mount checks `mounton` on its target, and a `mkdir` or `mknod` creates in its parent. Without them a session on the
  host's network does not start on a server of two or more people (the first process ends before the session runs).
  PTMP-05 to PTMP-09 are read from the kernel's path walk (each directory on the way is searched, a `stat` of it is
  `getattr`): without them such a session starts, but `mktemp` and any file in its TMPDIR or HOME fail. With them, a
  unix socket there is still refused (no `sock_file` on `olivares_tmp_t`).

## Files

- `access.tsv`: one row per rule, with its id, the rule and its reason; an `interface` row is one of the base policy interface
  calls `generate.py` admits, the host administrator helper's useradd and passwd (its source and target are the two
  arguments, its perms column the interface's name). `contexts.tsv`: one row per file or port
  context, with how the module declares the type and the type the base policy gives the path or port without the module.
- `generate.py`: validates the tables whole, then writes `olivares.te`, `olivares.fc` and `olivares.if`, and
  `olivares_appliance.te`, `.fc` and `.if`, each from its module's rows; `olivares_appliance` takes the olivares types it
  names from that module, and a row of `olivares` that names a type of `olivares_appliance` is refused. The six are
  committed and never edited by hand; `generate.py --check` compares them.
- `olivares-selinux.spec`: the two noarch packages, built with the devel Makefile of selinux-policy-devel and installed at
  priority 200 by the `selinux-policy` RPM macros. `olivares-selinux` adds, on install and upgrade alike, the record of
  each product port no record holds: 8444 and 11434, which the base policy covers only by its unreserved range. On
  erase it deletes every local record of its port types before its module leaves. `olivares-appliance-selinux` records
  on first install, in one `semanage import`, `port -m` for 8443 and 81, which the base policy holds as exact records in
  `http_port_t`, and for the local model runtimes' 1234, 8000 and 8080 (exact records in `monopd_port_t`,
  `soundd_port_t` and `http_cache_port_t`), and both booleans off; an upgrade adds any of the five that is missing, and
  erase gives them back. On a Server upgraded from the one-module release, `olivares-selinux` first deletes the record
  of 81, whose type only the appliance's module declares now. A failed import is named on stderr and the
  scriptlet still exits 0. It requires `container-selinux`, which defines the container runtime types the engine's
  rows name (`selinux-policy-targeted` has none of them); without it `semodule` refuses the module at the first
  unresolved type and `semanage` then calls `olivares_grpc_port_t` "not a port type".
- Local model runtimes: a session bound to a provider on a loopback address relays to it from the session's own network,
  which needs the provider's port to be one the engine may bind. The policy labels the local model runtimes' default
  ports `olivares_model_runtime_port_t`: 11434 (Ollama), 1234 (LM Studio), 8000 (vLLM) and 8080 (llama.cpp's
  `llama-server`). A loopback runtime on any other port cannot be relayed until the administrator labels it, and the session's error
  names the command (`hostcmd.LabelPort`). It looks for the port in `semanage port -l` first and stops where another
  service has it, because `semanage port -a` changes an existing label on Enterprise Linux 10. No unreserved port is bindable by default.
  A provider on another machine of the network needs nothing here: the engine connects to it on its own port (PROD-78).
- `denied.tsv`: accesses the compiled policy must not grant, at least one per domain. A row may name the one boolean
  state it is allowed in (`allowed_when`): the engine's executable memory only with `olivares_operate_runtime=true`.
- `expected-denials.tsv`: the refusals of `denied.tsv` a supported journey reaches: Claude Code's shell snapshot
  (N-CMD-HOME-WRITE), the engine's look at its user manager's D-Bus socket (N-ENGINE-USERBUS), first
  boot's lookup of the VMware tools' configuration (N-FBOOT-VMTOOLS-CONF) and the container relay's DMI lookup by rs/xid
  when the session image's machine id is empty (N-RELAY-DMI). `generate.py` writes one `dontaudit` per
  row and no other, so each stays refused and leaves no AVC: on a healthy server `ausearch -m avc -ts boot` prints
  nothing for them, and any AVC it prints is a denial nobody expected. A `dontaudit` names no object, so it silences
  the row's source, target type, class and permission on every object of that type, not only the row's name (every
  directory write of a tool command in an account's home, not only `shell-snapshots`). To see these denials while
  diagnosing, `semodule -DB` builds the policy without `dontaudit` rules and `semodule -B` restores them.
  `test_generate.py` fails when a row has no `dontaudit` or the module holds one no row names; `test_manifest.py`
  ties each row to its deny row, granted by no row of `access.tsv`.
- `compare_rules.py`: the hosted check that the compiled module holds exactly the rows, and that the installed policy
  grants every row and none of `denied.tsv` in the policy's defaults or with a boolean the module declares at true or
  at false; conditional rules count where their condition puts them in force. A conditional rule of an interface row counts
  as granted when the installed policy grants the access with that boolean in that state: the linker drops a conditional
  rule that an unconditional one already covers. SETools walks the policy once per rule
  kind and each source takes its rules from that walk, with indirect attribute matching preserved. The workflow bounds the installed-policy step to four
  minutes, reports its duration and fails with a diagnostic on timeout; the job limit remains 30 minutes.
- `manifest.tsv`: the accesses the enforcing image must show, each with its source line, domain, path, class,
  permissions, the label the base policy gives the path and the rows that hold it, and the accesses it must refuse.
  `test_manifest.py` holds it against the tables.
- `recipe-pins.json`: the image recipe's container digest and selinux-policy build (the lock's URL and sha256), which the image workflow must use
  (this repository holds no image workflow).

## Changing a rule

1. Edit the row in `access.tsv` (or `contexts.tsv`); its reason names what in the product needs it.
2. Run `python3 appliance/selinux/generate.py` and `python3 -m unittest discover -s appliance/selinux -p 'test_*.py'`.
3. Commit the tables and the three generated files together.

The generator refuses a permissive or unconfined term (but the scope chain's rows on the user manager), a wildcard
permission, an execution of `bin_t` or
`shell_exec_t` outside the generic-entry domains and their entries (the engine's of `shell_exec_t` only by naming the
terminal domain), and a module type nothing declares. `ci-check.sh` (the `appliance-selinux` workflow) compiles the module in an AlmaLinux 10
container, runs SELint, compares the compiled rules with the rows and checks the installed policy; it does not build, install or erase the package.

A backup carries the network folders' systemd units: the engine lists `/etc/systemd/system` and reads each automount
and its mount (PROD-47, PROD-48). Every unit has that type, so it may read any unit; it writes none
(N-ENGINE-UNIT-WRITE), and a folder's SMB credential file in `/etc/olivares/netfolders` stays closed to it
(N-ENGINE-NETFOLDER-CRED, N-ENGINE-NETFOLDER-DIR): that folder has a type of its own, `olivares_netfolder_cred_t`,
declared like the configuration's, so the mount reads it as before, and `olivares netfolder add` relabels the folder
before it writes a credential there.

The engine reads its configuration in `/etc/olivares` (`olivares_etc_t`) and writes none of it (N-ENGINE-ETC-WRITE):
`olivares setup` writes the engine's DSNs as `file:` references in `/etc/olivares/secrets`, and the operator's TLS
pair and audit signing key live there too (PROD-72, PROD-73). It reaches them by name and lists no folder but the
installation's trust, `/etc/olivares/trust`, which has a type of its own (`olivares_trust_t`, C147): it opens it and
reads the signed release receipt, its signature and the pin (TRUST-01, TRUST-02), writes none of them
(N-ENGINE-TRUST-*), and no session domain reaches it. Root writes it with `olivares release install-trust`, which must
give the directory it stages and exchanges that type, as `olivares netfolder add` relabels its folder: a directory made
in `/etc/olivares` inherits `olivares_etc_t`, which the engine does not list. On
PostgreSQL it connects to its server on `postgresql_port_t` (tcp 5432, local or remote) or by the local server's
socket in `/run/postgresql` (PROD-74 to PROD-77).

## The base policy

The module is built and checked against AlmaLinux 10's `selinux-policy` 42.1.27-2.el10_3.2 (the build the image recipe's lock
pins on AlmaLinux 10.3), which is RHEL 10's policy source rebuilt. On that policy build the module compiles with the
`selinux-policy-devel` Makefile, `compare_rules.py cil` holds its 3839 row atoms
with 0 extra and 0 missing, the package links it into the targeted store at priority 200 and its `semanage` import records all
eight ports, and `compare_rules.py policy` passes (1212 rows and 279 denied accesses, 0 failures). On the same build
`matchpathcon` gives the labels that `manifest.tsv` records for `systemd-networkd.service` and `.socket` (FBOOT-91/92) and for
the `file_contexts.subs_dist` alias of `/etc/systemd/system`. After the merge of main's Cockpit stack, which removed the
Appliance Console's domains, `ci-check.sh` on the same build (2026-11-16, in the pinned container on a runner, checkpolicy
3.11-2.el10): the unit tests pass, `compare_rules.py cil` holds 2155 row atoms with 0 extra and 0 missing, the module links at
priority 200, and `compare_rules.py policy` passes (692 rows and 214 denied accesses, 0 failures). The AVCs that `manifest.tsv` dates on 42.1.18 or on AlmaLinux 10.2
were measured on 10.2 images and are not yet re-measured on a 10.3 image.

Measured on 42.1.18-4.el10_2.4, the AlmaLinux 10.2 build pinned before the move (2026-10-17): the module compiles with the
`selinux-policy-devel` Makefile, links into the targeted store at priority 200, `compare_rules.py policy` passes (664 rows and
80 denied accesses, 0 failures), the four port records need the same `semanage` operations (8443 is an exact `http_port_t`
record, 9443 lies in `pki_ca_port_t`'s 9443-9447, 8444 and 11434 only in the unreserved range), and every label the
manifest expects of a path that the base policy labels is the label `matchpathcon` gives on the shipped `file_contexts`. One
access is new: the image does not install systemd-resolved, NetworkManager writes `resolv.conf` (a link into `/run/NetworkManager`
when it makes the file, the target `net_conf_t` like the link), and row PROD-41 lets the engine search that directory.
