// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license/activation"
	"github.com/olivaresai/olivares/core/license/dnfrefresh"
	"github.com/olivaresai/olivares/core/license/entitledrepo"
)

// productBinary is the installed product; a development binary elsewhere is never run by this command.
const productBinary = "/usr/bin/olivares"

// reportLimit bounds the product's printed report, which carries identifiers and never a credential.
const reportLimit = 64 << 10

// live is the environment of an installed appliance.
func live() env {
	logSlot := &writerSlot{w: os.Stderr}
	volume := entitled.LiveDataVolume(hostSnapshotRun)
	volume.UnitState = productUnitState
	volume.StopProduct = stopProduct
	volume.EnableProduct = enableProduct
	volume.StartProduct = startProduct
	volume.VerifyPackages = verifyPrevious
	volume.InstallPackages = installPrevious
	volume.Log = logSlot
	return env{
		HandoffDir:    dnfrefresh.HandoffDir,
		RepoDir:       repoDirPath,
		DataDir:       "/var/lib/olivares",
		EnvFile:       envFilePath,
		AirgapRepoDir: defaultAirgapRepoDir,
		RepoKeyPath:   repoKeyPath,
		Product:       "olivares",
		Invocation:    os.Getenv("INVOCATION_ID"),
		Now:           time.Now,
		Lookup:        lookup,
		Chown:         os.Lchown,
		RunProduct:    runProduct,

		Installed:   installed,
		Swap:        dnfSwap,
		SwapOffered: dnfSwapOffered,
		CheckUnit: func(ctx context.Context) error {
			_, err := volume.ReadUnitState(ctx)
			return err
		},
		Snapshot: func(ctx context.Context) (point, error) {
			p, err := volume.Before(ctx)
			return &p, err
		},
		ProbeChannel:     dnfProbeChannel,
		UpgradeAvailable: dnfUpgradeAvailable,
		Upgrade:          dnfUpgrade,
		RetainPrevious:   retainPrevious,
		Rollback:         volume.Rollback,
		setLog:           func(w io.Writer) { logSlot.w = w },
	}
}

// The host tools and repository paths, by absolute path; tests point them at stubs and temporary directories.
var (
	rpmPath       = "/usr/bin/rpm"
	rpmkeysPath   = "/usr/bin/rpmkeys"
	dnfPath       = "/usr/bin/dnf"
	systemctlPath = "/usr/bin/systemctl"
	repoDirPath   = entitledrepo.DNFRepoDir
	repoKeyPath   = entitledrepo.DNFKey
	envFilePath   = "/etc/olivares/olivares.env"
)

// hostEnv is the environment of the package manager and the service manager: a fixed path and the C locale,
// nothing inherited.
var hostEnv = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C"}

// stopGrace is how long a host tool gets, after the SIGTERM a cancelled context sends, before it is killed. A
// package transaction is not cut off by the first signal: dnf finishes or unwinds what it is doing.
const stopGrace = 10 * time.Minute

// hostCommand runs a host tool with its output on standard error (the journal's) and returns its exit status:
// -1 when it did not run at all.
func hostCommand(ctx context.Context, name string, args ...string) (int, error) {
	return hostRun(ctx, os.Stderr, os.Stderr, name, args...)
}

// hostRun is hostCommand with its two streams where the caller reads them.
func hostRun(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = hostEnv
	cmd.Dir = "/"
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = stopGrace
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exit):
		return exit.ExitCode(), err
	}
	return -1, err
}

func hostSnapshotRun(ctx context.Context, argv []string, _ int64) ([]byte, error) {
	_, err := hostCommand(ctx, argv[0], argv[1:]...)
	return nil, err
}

// dnfProbeChannel has dnf read the entitled channel's metadata alone, required, after the pin check of its file (the
// --assumeyes imports the pinned key, as the swap's makecache does). dnf's answer is the error, on one line; a channel
// that answers the credential with 401 or 403 is errChannelRefused: it lapsed, or the licensing service no longer stands
// behind it. A file that fails its pins, or a dnf that cannot run, is errChannelNotAsked.
func dnfProbeChannel(ctx context.Context) error {
	if err := verifyRepositoryPins(repoDirPath, repoKeyPath, entitled.RepoFile); err != nil {
		return fmt.Errorf("%w: %w", errChannelNotAsked, err)
	}
	var said bytes.Buffer
	code, err := hostRun(ctx, io.Discard, &said, dnfPath, append(append([]string{"--assumeyes"}, consoleLevels...),
		"--disablerepo=*", "--enablerepo="+entitledRepos, "--setopt=*.skip_if_unavailable=False", "makecache")...)
	if code == 0 {
		return nil
	}
	if ctx.Err() == nil && !errors.As(err, new(*exec.ExitError)) {
		return fmt.Errorf("%w: %w", errChannelNotAsked, err)
	}
	answer := strings.Join(strings.Fields(said.String()), " ")
	if answer == "" && err != nil {
		answer = err.Error()
	}
	if channelRefusal.MatchString(answer) {
		return fmt.Errorf("%s: %w", answer, errChannelRefused)
	}
	return errors.New(answer)
}

// channelRefusal is dnf 4's line for a repository that answered 401 or 403 (librepo: "Status code: 403 for <url>").
var channelRefusal = regexp.MustCompile(`Status code: (401|403)\b`)

// dnfUpgradeAvailable is dnf's own answer: check-upgrade exits 100 when a newer package is offered and 0 when none is.
// The pinned repository key is verified before --assumeyes allows DNF to import it into a new per-repository keyring.
func dnfUpgradeAvailable(ctx context.Context) (bool, error) {
	if err := verifyRepositoryPins(repoDirPath, repoKeyPath); err != nil {
		return false, err
	}
	code, err := hostCommand(ctx, dnfPath, "--assumeyes", entitledRequired, "--refresh", "check-upgrade", "olivares*")
	switch code {
	case 0:
		return false, nil
	case 100:
		return true, nil
	}
	return false, err
}

func dnfUpgrade(ctx context.Context) error {
	if err := verifyRepositoryPins(repoDirPath, repoKeyPath); err != nil {
		return err
	}
	_, err := hostCommand(ctx, dnfPath, "--assumeyes", entitledRequired, "--setopt=install_weak_deps=False", "upgrade", "olivares*")
	return err
}

// entitledRequired makes the entitled channel's repositories required for the update's own dnf calls. Their file
// lets dnf skip them when they cannot be read (a lapsed credential must not stop the host's other updates), but the
// licensed update reads the channel it has just refreshed, and an unreadable one is an error, not "nothing to update".
const entitledRequired = "--setopt=" + entitledRepos + ".skip_if_unavailable=False"

// retainPrevious downloads into dir the installed version of every Olivares package, the set the update's
// `dnf upgrade olivares*` may replace: dnf's reinstall --downloadonly fetches them from the channel the update reads
// and installs nothing. A set the channel no longer offers whole is not kept at all, so the rollback refuses rather
// than reinstall half of it. The rollback verifies the set before any use.
func retainPrevious(ctx context.Context, dir string) error {
	if err := verifyRepositoryPins(repoDirPath, repoKeyPath); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	if _, err := hostCommand(ctx, dnfPath, "--assumeyes", "--downloadonly", "--downloaddir="+dir, "reinstall", "olivares*"); err != nil {
		return errors.Join(err, os.RemoveAll(dir))
	}
	return nil
}

// verifyPrevious requires every kept file to pass rpm's signature check against the host's keyring, the level its
// reinstall enforces, and to be a version of a package installed now; then rpm's own test transaction proves that
// the kept versions replace the installed ones with every dependency met. Nothing has stopped yet.
func verifyPrevious(ctx context.Context, paths []string) error {
	for _, path := range paths {
		if _, err := hostCommand(ctx, rpmkeysPath, "--define", "_pkgverify_level signature", "--checksig", "--", path); err != nil {
			return fmt.Errorf("signature check of %s: %w", filepath.Base(path), err)
		}
	}
	changed, err := changedPackages(ctx, paths)
	if err != nil || len(changed) == 0 {
		return err
	}
	if _, err := hostCommand(ctx, rpmPath, append([]string{"-U", "--oldpackage", "--test", "--define", "_pkgverify_level signature", "--"}, changed...)...); err != nil {
		return fmt.Errorf("rpm's test transaction: %w", err)
	}
	return nil
}

// installPrevious reinstalls the kept packages in one rpm transaction, signature required, allowing older versions.
// A rollback run again after its reinstall finds those versions installed and installs nothing.
func installPrevious(ctx context.Context, paths []string) error {
	changed, err := changedPackages(ctx, paths)
	if err != nil || len(changed) == 0 {
		return err
	}
	_, err = hostCommand(ctx, rpmPath, append([]string{"-U", "--oldpackage", "--define", "_pkgverify_level signature", "--"}, changed...)...)
	return err
}

// changedPackages returns the kept files whose version is not the one installed now; a kept file of a package that
// is not installed is refused.
func changedPackages(ctx context.Context, paths []string) ([]string, error) {
	var changed []string
	for _, path := range paths {
		kept, err := hostOutput(ctx, rpmPath, "-qp", "--queryformat", "%{NAME} %{NEVRA}", "--", path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", filepath.Base(path), err)
		}
		name, nevra, _ := strings.Cut(kept, " ")
		current, err := hostOutput(ctx, rpmPath, "-q", "--queryformat", "%{NEVRA}", "--", name)
		if err != nil {
			return nil, fmt.Errorf("%s is kept, and %s is not installed", filepath.Base(path), name)
		}
		if current != nevra {
			changed = append(changed, path)
		}
	}
	return changed, nil
}

// hostOutput runs a host tool for its answer on standard output; its errors go to the journal.
func hostOutput(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = hostEnv
	cmd.Dir = "/"
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func stopProduct(ctx context.Context) error {
	_, err := hostCommand(ctx, systemctlPath, "stop", "olivares.service")
	return err
}

// installed asks rpm by package name, the tool's own answer: 0 installed, 1 not installed. A provider of the
// name does not count, so olivares-business, which provides olivares, does not read as Community. rpm's own
// message goes to the journal. A database that cannot be read answers like a missing package, which makes both
// questions false, and Wanted refuses a host that holds neither: it never makes a swap.
func installed(ctx context.Context, pkg string) (bool, error) {
	code, err := hostCommand(ctx, rpmPath, "-q", "--quiet", pkg)
	switch {
	case code == 0:
		return true, nil
	case code == 1:
		return false, nil
	}
	return false, err
}

// rpmVersionFormat is the installed package's [epoch:]version without its RPM release: Community and Business of the
// same product release carry independent RPM releases.
const rpmVersionFormat = "%|EPOCH?{%{EPOCH}:}:{}|%{VERSION}"

// installedVersion asks rpm for the installed [epoch:]version of pkg.
func installedVersion(ctx context.Context, pkg string) (string, error) {
	v, err := hostOutput(ctx, rpmPath, "-q", "--queryformat", rpmVersionFormat, "--", pkg)
	if err != nil {
		return "", fmt.Errorf("read installed version of %s: %w", pkg, err)
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("read installed version of %s: rpm answered empty", pkg)
	}
	return v, nil
}

// swapTarget returns the target package argument dnf receives for swap s, and the version of the edition it replaces, which
// is the floor the target must meet: neither way installs an older release, whose engine refuses a database that the
// running one has migrated. A channel can be behind the other edition's, and it also names the release before its newest.
func swapTarget(ctx context.Context, s entitled.Swap) (target, running string, err error) {
	running, err = installedVersion(ctx, s.From)
	if err != nil {
		return "", "", err
	}
	return s.To + " >= " + running, running, nil
}

// dnfSwap is dnf's own swap: remove one package and install the other in a single transaction, so a conflict between
// the two is resolved inside it and a failure before the transaction leaves the host as it was. Weak dependencies stay
// off and removal cleans nothing up: the swap changes the product package and no other. Each direction reads its own
// edition's repository alone. The way back to Community comes from the public repository, which a Business host has
// turned off, so it is enabled for that one command, and the entitled repositories are left out of it; the way to
// Business comes from the entitled repository, which enables itself, and the public repository, which a licensed host on
// Community keeps on until the swap has succeeded, is left out of it. The target carries a version floor
// (`olivares-business >= <running>`, `olivares >= <running>`), so dnf never installs a release older than the running one.
func dnfSwap(ctx context.Context, s entitled.Swap) error {
	if err := verifyRepositoryPins(repoDirPath, repoKeyPath, swapRepoFile(s)); err != nil {
		return err
	}
	airgap, err := airgapModeActive(env{EnvFile: envFilePath})
	if err != nil {
		return err
	}
	target, _, err := swapTarget(ctx, s)
	if err != nil {
		return err
	}
	_, err = hostCommand(ctx, dnfPath, append([]string{"--assumeyes"}, swapArgs(s, target, airgap)...)...)
	return err
}

// swapArgs is the swap dnfSwap runs, without its answer to dnf's question.
func swapArgs(s entitled.Swap, target string, airgap bool) []string {
	args := []string{"--setopt=install_weak_deps=False", "--setopt=clean_requirements_on_remove=False"}
	return append(append(args, swapRepos(s, airgap)...), "swap", s.From, target)
}

// firstNonEmptyLine returns the first non-blank line of s, trimmed.
func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// dnfSwapOffered refreshes the metadata of the target Olivares repository alone after checking its pinned OpenPGP key,
// so a metadata download or signature failure is reported as such rather than mistaken for an absent package, and then
// asks the verified cache whether the target package is offered (0 offered, 1 absent).
//
// A package listed is not yet a swap that installs: neither way installs a release older than the running one, and an
// olivares-appliance-base newer than the Business package offered requires an olivares that only a newer Business
// provides. So it verifies from the cached repository that an available package satisfies the swap's version floor
// (deferring with errSwapNotResolved if only an older release is published yet: dnf's own answer to that is "Unable to
// find a match", which is also its answer to a wrong name), and then dnf resolves the very swap dnfSwap runs, answering no
// (--assumeno): it stops after the transaction is resolved and before anything is downloaded, and says "Operation
// aborted." (exit 1) only when it resolved. Any other answer, a resolution problem, a repository it cannot read, or dnf not
// running at all, is an error that names what the channel offers and what dnf said, before anything is stopped.
//
// --assumeno answers every question no, also dnf's question to import the metadata key of a repository the administrator
// added with repo_gpgcheck=1, which the real swap (--assumeyes) answers yes; the dry run would then refuse at every run.
// So before it, dnf reads every repository the swap reads, with the swap's own answer (swapReadsRepositories), and the
// dry run finds what the swap would find. dnf's console levels are set on the dry run's command line (consoleLevels),
// so a dnf.conf that lowers them does not hide the one line that says yes.
func dnfSwapOffered(ctx context.Context, s entitled.Swap) (bool, error) {
	if err := verifyRepositoryPins(repoDirPath, repoKeyPath, swapRepoFile(s)); err != nil {
		return false, err
	}
	targetRepo := swapTargetRepo(s)
	if _, err := hostCommand(ctx, dnfPath, "--assumeyes", "--disablerepo=*", "--enablerepo="+targetRepo, "--setopt=*.skip_if_unavailable=False", "makecache"); err != nil {
		return false, fmt.Errorf("refresh the %s repository metadata: %w", targetRepo, err)
	}
	var listed bytes.Buffer
	code, err := hostRun(ctx, &listed, os.Stderr, dnfPath, "--cacheonly", "--disablerepo=*", "--enablerepo="+targetRepo, "list", "--available", s.To)
	switch code {
	case 0:
	case 1:
		return false, nil
	default:
		return false, fmt.Errorf("list %s in %s: %w", s.To, targetRepo, err)
	}
	target, running, err := swapTarget(ctx, s)
	if err != nil {
		return false, err
	}
	var matched, queryErr bytes.Buffer
	code, err = hostRun(ctx, &matched, &queryErr, dnfPath, "--cacheonly", "--disablerepo=*", "--enablerepo="+targetRepo,
		"repoquery", "--available", "--quiet", "--latest-limit=1", "--queryformat", `%{evr}\n`, "--whatprovides", target)
	if code != 0 {
		answer := strings.Join(strings.Fields(queryErr.String()), " ")
		if answer == "" && err != nil {
			answer = err.Error()
		}
		return false, fmt.Errorf("check %s version in %s: %s", s.To, targetRepo, answer)
	}
	if firstNonEmptyLine(matched.String()) == "" {
		offer := listedPackages(listed.String())
		return false, stopped{fmt.Errorf("the channel offers %s, which is older than the installed %s %s; refusing to install an older release; the product is left as it is: %w",
			offer, s.From, running, errSwapNotResolved), activation.SwitchErrPaidPackageOlder,
			"The channel offers " + offer + ", older than the installed " + s.From + " " + running + ". Nothing was changed."}
	}
	airgap, err := airgapModeActive(env{EnvFile: envFilePath})
	if err != nil {
		return false, err
	}
	if err := swapReadsRepositories(ctx, s, airgap); err != nil {
		return false, err
	}
	var said bytes.Buffer
	code, err = hostRun(ctx, io.Discard, &said, dnfPath, append(append([]string{"--assumeno"}, consoleLevels...), swapArgs(s, target, airgap)...)...)
	lines := strings.Split(said.String(), "\n")
	if code == 1 && slices.ContainsFunc(lines, func(l string) bool { return strings.TrimSpace(l) == "Operation aborted." }) {
		return true, nil
	}
	answer := strings.Join(strings.Fields(said.String()), " ")
	if answer == "" && err != nil {
		answer = err.Error()
	} else if answer == "" {
		answer = "exit status 0, no transaction to confirm"
	}
	err = fmt.Errorf("the channel offers %s, and dnf does not resolve the swap of %s for it: %s; the product is left as it is",
		listedPackages(listed.String()), s.From, answer)
	// Only dnf's own dependency problem (exit 1 and a Problem line) means the swap waits for the channel; a dnf that
	// did not run, could not read a repository or answered anything else is a failure with dnf's words.
	if code == 1 && slices.ContainsFunc(lines, isDependencyProblem) {
		return false, fmt.Errorf("%w: %w", err, errSwapNotResolved)
	}
	return false, err
}

// isDependencyProblem reports dnf 4's line that opens a resolution problem: "Problem: …", "Problem 2: …", or the same
// after "Error: " on one line.
func isDependencyProblem(line string) bool {
	return dependencyProblem.MatchString(line)
}

var dependencyProblem = regexp.MustCompile(`^\s*(Error:\s*)?Problem( [0-9]+)?: `)

// consoleLevels are dnf 4's default console levels (dnf.conf(5): debuglevel 2, errorlevel 3), given on the command line,
// which outranks dnf.conf, of every question whose answer is read from what dnf writes: the yes of the dry run, and why
// dnf cannot read a repository, which a dnf.conf with lower levels hides.
var consoleLevels = []string{"--setopt=debuglevel=2", "--setopt=errorlevel=3"}

// swapReadsRepositories has dnf read the metadata of every repository the swap reads, answering its questions as the
// swap does (--assumeyes): a metadata key that the repository file names and dnf has not imported yet is imported now,
// as the swap itself would import it, and the dry run that follows is asked only about the transaction. Each repository
// keeps the skip_if_unavailable its file and dnf.conf give it, as in the swap. The Olivares repository files were checked
// against their pins before this. A repository that fails here would fail the swap too: the error says dnf's words and
// leaves the product as it is.
func swapReadsRepositories(ctx context.Context, s entitled.Swap, airgap bool) error {
	var said bytes.Buffer
	code, err := hostRun(ctx, io.Discard, &said, dnfPath, append(append([]string{"--assumeyes"}, consoleLevels...), append(swapRepos(s, airgap), "makecache")...)...)
	if code == 0 {
		return nil
	}
	answer := strings.Join(strings.Fields(said.String()), " ")
	if answer == "" && err != nil {
		answer = err.Error()
	}
	return fmt.Errorf("dnf cannot read the repositories the swap of %s for %s reads: %s; the product is left as it is (dnf repolist names them; "+
		"a repository that cannot be read is fixed or disabled in its file under /etc/yum.repos.d)", s.From, s.To, answer)
}

// listedPackages reads `dnf list` as "name.arch version from repository", one per package; output in any other shape is
// given as it is, on one line.
func listedPackages(out string) string {
	var packages []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] != "Available" {
			packages = append(packages, f[0]+" "+f[1]+" from "+f[2])
		}
	}
	if len(packages) == 0 {
		return strings.Join(strings.Fields(out), " ")
	}
	return strings.Join(packages, ", ")
}

func swapRepoFile(s entitled.Swap) string {
	if s.To == entitled.CommunityPackage {
		return entitled.PublicRepoFile
	}
	return entitled.RepoFile
}

func swapTargetRepo(s entitled.Swap) string {
	if s.To == entitled.CommunityPackage {
		return publicRepo
	}
	return entitledRepos
}

func swapRepos(s entitled.Swap, airgap bool) []string {
	if s.To == entitled.CommunityPackage {
		return []string{"--disablerepo=" + entitledRepos, "--enablerepo=" + publicRepo}
	}
	if airgap {
		return []string{"--disablerepo=*", "--enablerepo=" + entitledRepos}
	}
	return []string{"--disablerepo=" + publicRepo}
}

// publicRepo is the id of the public product repository the image ships in olivares.repo, enabled until Business is
// installed, so each swap names it for its one command in any case: on for the way back, off for the way to Business.
// entitledRepos matches the ids of the entitled channel's repositories (olivares-<suite>, entitled.Render): without a
// licence their credential is a day old at most and then expires, and dnf refreshes every enabled repository, so one
// that answers 401 would fail the swap back to a package that does not come from them.
const (
	publicRepo    = "olivares"
	entitledRepos = "olivares-entitled-*"
)

// productUnitState asks systemd for olivares.service's current is-enabled and is-active states.
func productUnitState(ctx context.Context) (entitled.UnitState, error) {
	enabled, err := productEnabledState(ctx)
	if err != nil {
		return entitled.UnitState{}, err
	}
	active, err := productActiveState(ctx)
	if err != nil {
		return entitled.UnitState{}, err
	}
	return entitled.UnitState{Enabled: enabled, Active: active}, nil
}

// productActiveState asks `systemctl is-active olivares.service` for the unit's runtime state.
// systemctl is-active exits 0 for active/reloading and 3 (or 1) for inactive/failed/activating/deactivating;
// any other exit status or unrecognized state string is an error.
func productActiveState(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, systemctlPath, "is-active", "olivares.service")
	cmd.Env = hostEnv
	cmd.Dir = "/"
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	state := strings.TrimSpace(string(out))
	switch state {
	case "active", "reloading":
		if err != nil {
			return "", err
		}
		return state, nil
	case "activating", "inactive", "failed", "deactivating":
		if err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || (exit.ExitCode() != 3 && exit.ExitCode() != 1) {
				return "", err
			}
		}
		return state, nil
	default:
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("the product's unit reports is-active state %q", state)
	}
}

func startProduct(ctx context.Context) error {
	// A rollback often follows a crash: a unit that failed often enough in a row has hit
	// its start limit, and systemd refuses every start until its failed state is reset.
	// Resetting a unit that has not failed changes nothing; if the reset itself fails,
	// the start below still says why the product did not start.
	_, _ = hostCommand(ctx, systemctlPath, "reset-failed", "olivares.service")
	_, err := hostCommand(ctx, systemctlPath, "start", "olivares.service")
	return err
}

// productEnabledState asks `systemctl is-enabled olivares.service` for the unit file's enablement state.
// systemctl is-enabled exits 0 for enabled/static/indirect states and 1 for disabled/masked/linked states;
// any other exit status or unrecognized state string is an error.
func productEnabledState(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, systemctlPath, "is-enabled", "olivares.service")
	cmd.Env = hostEnv
	cmd.Dir = "/"
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			return "", err
		}
	}
	switch state := strings.TrimSpace(string(out)); state {
	case "enabled", "disabled", "enabled-runtime", "linked", "linked-runtime", "alias", "masked", "masked-runtime", "static", "indirect", "generated", "transient":
		return state, nil
	default:
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("the product's unit reports is-enabled state %q", state)
	}
}

func enableProduct(ctx context.Context) error {
	_, err := hostCommand(ctx, systemctlPath, "enable", "olivares.service")
	return err
}

func fileOwnerUID(info fs.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

func lookup(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	return entitledrepo.ServiceAccount(u)
}

// runProduct runs the installed product as uid and gid with no supplementary groups, in the given
// environment and nothing else, and returns what it prints on standard output (bounded).
func runProduct(ctx context.Context, uid, gid int, args, environ []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, productBinary, args...)
	cmd.Env = environ
	cmd.Dir = "/"
	// A grandchild that keeps standard output open must not hold Wait past the product's own end.
	cmd.WaitDelay = 5 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}
	var out limited
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	return out.buf.Bytes(), err
}

// limited keeps at most reportLimit bytes and fails the write after that, which ends the copy; the context ends the child.
type limited struct{ buf bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > reportLimit {
		return 0, errors.New("the product's report is larger than expected")
	}
	return l.buf.Write(p)
}
