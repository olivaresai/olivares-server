// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// olivares-entitled-repo gives the appliance its entitled package channel: it asks the product to
// refresh its DNF download credential and writes the repository file DNF reads.
//
// It is started by olivares-entitled-repo.service, as root, once per service invocation. It runs
// `olivares license connect dnf-refresh` as the product's own user, which holds the licence binding
// and proves it to the licensing service; takes the handoff the product publishes; and replaces
// /etc/yum.repos.d/olivares-entitled.repo with the suites the licence earns. It takes no option and
// no path. The cycle is the unit's invocation id, which the product records in the handoff, so a
// handoff made by hand or left by another run is refused.
//
// `update`, run by olivares-appliance-update.service, upgrades the Olivares packages and keeps, beside the data
// snapshot it takes first, the Olivares packages it replaces; `rollback`, run by olivares-appliance-rollback.service,
// returns the product to that snapshot and reinstalls those packages.
//
// The public repository (olivares.repo, which the image ships enabled for a Community Server) follows the installed
// edition, and only the edition step, which reads the package database, changes it: it turns it off once Business is
// installed, which reads the entitled channel alone, and on again when the licence is gone. A licensed host that still
// holds Community, because the channel does not offer Business yet or a swap failed, keeps its Community update route;
// the refresh writes the entitled channel and leaves the public repository as it is.
//
// `edition`, run by olivares-edition.service after a refresh, brings the installed edition to the one the
// licence earns: the image ships Community, a licence that earns the feature suite swaps it for the Business
// package the channel offers, and removing the licence swaps it back. The refresh runs under a hardened unit
// that can write only the repository directory; a package transaction cannot, so it is a separate unit.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license/dnfrefresh"
	"github.com/olivaresai/olivares/core/license/editionswitch"
	"github.com/olivaresai/olivares/core/license/entitledrepo"
)

// productTimeout bounds the product's exchange with the licensing service; the unit allows more.
const productTimeout = 120 * time.Second

var id128 = regexp.MustCompile(`^[0-9a-f]{32}$`)

// licenseFile is the installed licence under the data directory: the product's own file, whose presence is
// the whole meaning of "a licence is installed" (the units start on it).
const licenseFile = "license.key"

// env is the host this command acts on. live (per platform) fills it for an installed appliance;
// tests replace the product, the ownership calls and the package manager.
type env struct {
	HandoffDir string
	RepoDir    string
	DataDir    string
	EnvFile    string
	Product    string
	Invocation string
	Now        func() time.Time
	Log        io.Writer
	setLog     func(io.Writer)
	Lookup     func(name string) (uid, gid int, err error)
	Chown      func(path string, uid, gid int) error
	RunProduct func(ctx context.Context, uid, gid int, args, environ []string) ([]byte, error)

	// The edition step's host actions. Installed asks the package database, Swap runs one package transaction,
	// and CheckUnit verifies that systemd can report the product unit's enablement and activity before the channel
	// is queried or a restore point is taken.
	Installed func(ctx context.Context, pkg string) (bool, error)
	Swap      func(ctx context.Context, s entitled.Swap) error
	CheckUnit func(ctx context.Context) error

	// Each product transaction's host actions. Snapshot records the product unit's prior is-enabled and is-active
	// state, quiesces a running product, and takes the read-only data snapshot before a swap or an upgrade; its
	// Restart restores that recorded unit state, verifies is-enabled and is-active, logs the result, and releases
	// the transaction lock. SwapOffered asks whether the channel offers the package a swap installs and dnf resolves
	// that swap with what the channel offers, before anything is stopped; UpgradeAvailable whether a newer Olivares
	// package is offered, and Upgrade installs it. RetainPrevious keeps the installed Olivares packages in the point's
	// package directory, and Rollback returns the product to the last transaction's point and those packages while
	// preserving the unit's prior state.
	Snapshot         func(ctx context.Context) (point, error)
	SwapOffered      func(ctx context.Context, s entitled.Swap) (bool, error)
	UpgradeAvailable func(ctx context.Context) (bool, error)
	Upgrade          func(ctx context.Context) error
	RetainPrevious   func(ctx context.Context, dir string) error
	Rollback         func(ctx context.Context) error

	// ProbeChannel has dnf read the entitled channel's metadata, as the swap and the update read it: required, with the
	// credential the repository file holds. Its error carries dnf's answer, and errChannelRefused when the channel
	// answered the credential with 401 or 403.
	ProbeChannel func(ctx context.Context) error

	// V2Config, when non-nil (tests), overrides the strict v2 channel verification config.
	V2Config func(e env) editionswitch.Config

	// Getenv, when non-nil (tests), overrides os.Getenv for environment checks such as OLIVARES_AIRGAP.
	Getenv func(string) string

	// AirgapRepoDir is the root-owned staged air-gap RPM repository directory
	// (default /var/lib/olivares-airgap/repo). Never derived from olivares-owned DataDir.
	AirgapRepoDir string

	// RepoKeyPath is the root-owned pinned OpenPGP key file (default entitledrepo.DNFKey).
	RepoKeyPath string

	// AirgapRequireRoot, when non-nil (tests), overrides the default os.Geteuid() == 0
	// root-ownership enforcement on air-gap repository state and pinned key files.
	AirgapRequireRoot *bool
}

// point is a completed data snapshot that holds the product transaction lock until Restart or Close.
type point interface {
	io.Closer
	PackageDir() string
	Restart(ctx context.Context) error
}

type writerSlot struct{ w io.Writer }

func (s *writerSlot) Write(p []byte) (int, error) {
	if s == nil || s.w == nil {
		return len(p), nil
	}
	return s.w.Write(p)
}

// liveEnv is the environment of the host the command runs on; tests replace it.
var liveEnv = live

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, _, stderr io.Writer) int {
	var step func(context.Context, env) error
	switch {
	case len(args) == 1 && args[0] == "refresh":
		step = refresh
	case len(args) == 1 && args[0] == "edition":
		step = edition
	case len(args) == 1 && args[0] == "update":
		step = update
	case len(args) == 1 && args[0] == "rollback":
		step = func(ctx context.Context, e env) error { return e.Rollback(ctx) }
	default:
		fmt.Fprintln(stderr, "usage: olivares-entitled-repo refresh|edition|update|rollback")
		return 2
	}
	e := liveEnv()
	e.Log = stderr
	if e.setLog != nil {
		e.setLog(stderr)
	}
	if err := step(ctx, e); err != nil {
		fmt.Fprintf(stderr, "olivares-entitled-repo: %v\n", err)
		if errors.Is(err, errDeferred) {
			return exitDeferred
		}
		return 1
	}
	return 0
}

// exitDeferred is the exit status of an edition step that refused before it changed anything and leaves the next run to
// try again (EX_TEMPFAIL); olivares-edition.service lists it in SuccessExitStatus=, so a designed refusal leaves no
// failed unit, and its journal line says why.
const exitDeferred = 75

// errDeferred marks such a refusal.
var errDeferred = errors.New("nothing was changed, and the next run of the unit asks again")

// errSwapNotResolved marks the channel's answer that it offers the edition and dnf does not resolve the swap yet: a
// designed refusal, deferred like an edition not offered yet.
var errSwapNotResolved = errors.New("dnf does not resolve the swap yet")

// setPublic turns the public repository on or off and says so in the journal when that changed the file.
func setPublic(e env, on bool, why string) error {
	changed, err := entitled.SetPublic(e.RepoDir, on)
	if err != nil {
		return err
	}
	if changed {
		state := "off"
		if on {
			state = "on"
		}
		fmt.Fprintf(e.Log, "olivares-entitled-repo: edition: turned the public repository %s (%s, enabled line of %s)\n", state, why, entitled.PublicRepoFile)
	}
	return nil
}

// update owns the whole product transaction: quiesce and snapshot before DNF,
// then restore the product's prior running state after DNF succeeds or fails.
// With nothing to upgrade it changes nothing: a point taken then would push the
// pre-upgrade one out of the three kept.
func update(ctx context.Context, e env) error {
	licensed, err := hostLicensed(e)
	if err != nil {
		return err
	}
	if !licensed {
		fmt.Fprintln(e.Log, "olivares-entitled-repo: update: no licence is installed; Olivares AI Community updates come from the public repository with sudo dnf upgrade")
		return nil
	}
	available, err := e.UpgradeAvailable(ctx)
	if err != nil {
		return fmt.Errorf("ask the channel for Olivares updates: %w", err)
	}
	if !available {
		return nil
	}
	if e.CheckUnit != nil {
		if err := e.CheckUnit(ctx); err != nil {
			return fmt.Errorf("ask for the product unit state: %w", err)
		}
	}
	point, err := e.Snapshot(ctx)
	if err != nil {
		return fmt.Errorf("prepare the product update: %w", err)
	}
	// The point holds the product transaction lock through the upgrade and the unit restoration.
	defer point.Close()
	// The installed package is the way back. A channel that no longer offers it does not hold the update back.
	if err := e.RetainPrevious(ctx, point.PackageDir()); err != nil {
		fmt.Fprintf(e.Log, "olivares-entitled-repo: update: the installed Olivares packages were not kept (%v); a rollback to this point will refuse\n", err)
	}
	upgradeErr := e.Upgrade(ctx)
	if upgradeErr != nil {
		upgradeErr = fmt.Errorf("upgrade the Olivares packages: %w", upgradeErr)
	}
	return errors.Join(upgradeErr, point.Restart(ctx))
}

// editionPasses bounds the passes of one run: each pass re-reads the facts, so a licence removed while a swap ran is
// acted on in the same run, because a start request that arrives while this unit runs is merged into the running job
// and would be lost.
const editionPasses = 4

// edition brings the installed edition to the one the licence earns, in one package transaction per pass.
//
// The facts it reads are each the owner's own: the licence file the product keeps (or a licence the unit's
// environment file hands the product), the repository file the last refresh wrote (its feature suite is the
// licensing service's answer for this licence now), and the package database. Only a missing file means "none";
// any other failure to read them stops the step before anything is changed, so a transient error never takes an
// edition away.
//
// The product stops with the package it belongs to and the new package starts nothing, so a product that was
// running is started again, also after a failed transaction, which may have stopped it, and also when the unit
// was told to stop. Data, configuration and keys belong to the product's state and are kept by both packages.
func edition(ctx context.Context, e env) error {
	var previous *entitled.Swap
	for pass := 0; pass < editionPasses; pass++ {
		swapped, err := editionPass(ctx, e, previous)
		if err != nil || swapped == nil {
			return err
		}
		previous = swapped
	}
	return fmt.Errorf("the edition did not settle after %d passes; the next run starts again from the facts", editionPasses)
}

// editionPass reads the facts once and makes at most one swap; it returns the swap it made, or nil. After a swap back
// (previous) the pass does not go forward again: the way to Business rests on the repository file the last refresh
// wrote, which may describe a licence that has since been replaced. A licence installed while a swap back ran waits
// for the next refresh, which starts this step again.
func editionPass(ctx context.Context, e env, previous *entitled.Swap) (*entitled.Swap, error) {
	fileLicensed, err := licencePresent(filepath.Join(e.DataDir, licenseFile))
	if err != nil {
		return nil, err
	}
	// A licence the product takes from its environment is no file in the data directory; without this a host licensed
	// that way would read as unlicensed and lose Business.
	envLicensed, err := licenceFromEnvironment(e.EnvFile)
	if err != nil {
		return nil, err
	}
	licensed := fileLicensed || envLicensed
	if previous != nil && previous.To == entitled.CommunityPackage && licensed {
		fmt.Fprintln(e.Log, "olivares-entitled-repo: edition: a licence was installed while the swap back ran; the next refresh decides")
		return nil, nil
	}
	repo, err := os.ReadFile(filepath.Join(e.RepoDir, entitled.RepoFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read the entitled repository: %w", err)
	}
	repoWritten := err == nil
	// A licensed host reads its channel now, so that a channel dnf would only skip is said where an administrator looks.
	if licensed && repoWritten {
		if err := checkChannel(ctx, e); err != nil {
			return nil, err
		}
	} else if !licensed {
		if err := entitledrepo.ClearChannelState(e.DataDir); err != nil {
			fmt.Fprintf(e.Log, "olivares-entitled-repo: edition: the channel's recorded state was not cleared: %v\n", err)
		}
	}
	community, err := e.Installed(ctx, entitled.CommunityPackage)
	if err != nil {
		return nil, fmt.Errorf("ask for %s: %w", entitled.CommunityPackage, err)
	}
	business, err := e.Installed(ctx, entitled.BusinessPackage)
	if err != nil {
		return nil, fmt.Errorf("ask for %s: %w", entitled.BusinessPackage, err)
	}
	feature := entitled.HasFeatureSuite(repo)
	swap, needed, err := entitled.Wanted(licensed, feature, community, business)
	decision := "keep the installed edition"
	if needed {
		decision = "swap " + swap.From + " for " + swap.To
	}
	fmt.Fprintf(e.Log, "olivares-entitled-repo: edition: licence file %t, licence in the environment %t, feature suite %t, %s installed: %s\n",
		fileLicensed, envLicensed, feature, installedName(community, business), decision)
	if err != nil {
		return nil, err
	}
	if !needed {
		// Without a licence the channel's credential has no use, and the refresh does not run to replace it. It goes
		// only once nothing is left to swap, so a swap back that failed can be tried again from the same channel.
		if !licensed {
			err := os.Remove(filepath.Join(e.RepoDir, entitled.RepoFile))
			switch {
			case err == nil:
				fmt.Fprintf(e.Log, "olivares-entitled-repo: edition: removed %s (no licence is installed)\n", entitled.RepoFile)
			case !errors.Is(err, fs.ErrNotExist):
				return nil, fmt.Errorf("remove the entitled repository: %w", err)
			}
			// The Community Server's update route comes back with it: the public repository is the one enabled,
			// except in air-gap mode where the online public repository stays disabled.
			airgap, err := airgapModeActive(e)
			if err != nil {
				return nil, err
			}
			if airgap {
				if err := setPublic(e, false, "air-gap mode keeps the online public repository disabled"); err != nil {
					return nil, fmt.Errorf("keep the online public repository off in air-gap mode: %w", err)
				}
			} else if err := setPublic(e, true, "no licence is installed: Community updates come from it"); err != nil {
				return nil, fmt.Errorf("turn the public repository on: %w", err)
			}
		} else if business {
			// A licensed Business host reads the entitled channel alone. Community keeps the public repository on.
			if err := setPublic(e, false, "olivares-business is installed: it updates from the entitled channel"); err != nil {
				return nil, fmt.Errorf("turn the public repository off beside the entitled channel: %w", err)
			}
		} else if community {
			if err := keepCommunityRoute(e); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	if swap.From == entitled.BusinessPackage {
		kept, err := operatorActiveAddons(e.DataDir)
		if err != nil {
			return nil, fmt.Errorf("read the activation manifest before the swap back to %s: %w; nothing was swapped and %s stays installed", swap.To, err, swap.From)
		}
		if len(kept) > 0 {
			return nil, fmt.Errorf("cannot swap %s for %s while operator-enabled add-ons are active (%s): "+
				"Olivares AI Community refuses to serve over them; turn them off first with "+
				"`sudo olivares enterprise disable %s --data-dir %s --yes` "+
				"(needs no license, keeps staged configuration and deletes no data), then run `sudo systemctl start olivares-edition.service`",
				swap.From, swap.To, strings.Join(kept, ", "), strings.Join(kept, " "), e.DataDir)
		}
	}
	if e.CheckUnit != nil {
		if err := e.CheckUnit(ctx); err != nil {
			return nil, fmt.Errorf("ask for the product unit state: %w", err)
		}
	}
	// A channel that does not offer the edition yet, or offers one the swap cannot install yet, leaves the product running
	// and the kept points as they are; the timer's next run asks again.
	// Only the two designed answers wait for the next run (exit 75): the edition is not offered yet, or dnf does not
	// resolve the swap yet. A repository file that fails its pins, a dnf that cannot run or read the channel, or any
	// other error is a failure with its cause, and the unit fails.
	offered, err := e.SwapOffered(ctx, swap)
	if err != nil || !offered {
		deferred := err == nil || errors.Is(err, errSwapNotResolved)
		if err == nil {
			err = fmt.Errorf("the channel does not offer %s yet; the product is left as it is", swap.To)
		} else {
			err = fmt.Errorf("ask the channel for %s: %w", swap.To, err)
		}
		// Refused before anything was stopped: a Community host that waits for Business keeps its update route.
		if swap.From == entitled.CommunityPackage {
			if routeErr := keepCommunityRoute(e); routeErr != nil {
				return nil, errors.Join(err, routeErr)
			}
		}
		if !deferred {
			return nil, err
		}
		return nil, fmt.Errorf("%w; %w", err, errDeferred)
	}
	point, err := e.Snapshot(ctx)
	if err != nil {
		return nil, fmt.Errorf("prepare the edition swap: %w", err)
	}
	// The point holds the product transaction lock through the swap and the unit restoration; the next pass takes its own.
	defer point.Close()
	swapErr := e.Swap(ctx, swap)
	// Only an installed Business takes the public repository away: until the swap has succeeded, the Community package
	// still on the host keeps its update route. The way back turns it on in the next pass, once the credential is gone.
	var publicErr error
	if swapErr == nil && swap.To == entitled.BusinessPackage {
		if err := setPublic(e, false, "olivares-business is installed: it updates from the entitled channel"); err != nil {
			publicErr = fmt.Errorf("turn the public repository off beside the entitled channel: %w", err)
		}
	}
	restoreErr := point.Restart(ctx)
	if swapErr != nil {
		return nil, errors.Join(fmt.Errorf("swap %s for %s: %w", swap.From, swap.To, swapErr), restoreErr)
	}
	return &swap, errors.Join(publicErr, restoreErr)
}

// checkChannel asks dnf to read the entitled channel and records what it found. A channel read clears the recorded state;
// one that cannot be read is recorded (since when, dnf's answer, the one command) and refuses this run before anything is
// changed: exit 75, a designed outcome the unit counts as success, with the same words in its journal line.
func checkChannel(ctx context.Context, e env) error {
	if e.ProbeChannel == nil {
		return nil
	}
	err := e.ProbeChannel(ctx)
	if err == nil {
		if cerr := entitledrepo.ClearChannelState(e.DataDir); cerr != nil {
			fmt.Fprintf(e.Log, "olivares-entitled-repo: edition: the channel's recorded state was not cleared: %v\n", cerr)
		}
		return nil
	}
	action := entitledrepo.ChannelActionRetry
	if errors.Is(err, errChannelRefused) {
		action = entitledrepo.ChannelActionWayBack
	}
	st := entitledrepo.ChannelState{State: entitledrepo.ChannelUnreadable, Action: action, Reason: err.Error()}
	rec, werr := entitledrepo.RecordChannelState(e.DataDir, st, e.Now())
	if werr != nil {
		err = errors.Join(err, fmt.Errorf("the channel's state was not recorded: %w", werr))
	}
	return fmt.Errorf("edition: the entitled channel cannot be read since %s (%v): dnf skips it, so no Olivares update arrives from it; %s (%s); %w",
		rec.Since.Format(time.RFC3339), err, rec.Then, rec.Command, errDeferred)
}

// errChannelRefused marks a channel that answered the credential with 401 or 403.
var errChannelRefused = errors.New("the channel refused the credential")

// keepCommunityRoute turns the public repository on for a licensed host that still holds Community: the entitled
// channel carries no Community package, so without it the host would have no update route. Server 1.0.0's refresh turned
// it off as soon as a licence was bound.
func keepCommunityRoute(e env) error {
	airgap, err := airgapModeActive(e)
	if err != nil {
		return err
	}
	if airgap {
		return setPublic(e, false, "air-gap mode keeps the online public repository disabled")
	}
	if err := setPublic(e, true, "olivares is installed: Community updates come from it until Business replaces it"); err != nil {
		return fmt.Errorf("turn the public repository on for the installed Community package: %w", err)
	}
	return nil
}

func installedName(community, business bool) string {
	switch {
	case community && !business:
		return entitled.CommunityPackage
	case business && !community:
		return entitled.BusinessPackage
	case community && business:
		return "both packages"
	}
	return "neither package"
}

// licenceFromEnvironment reports whether the product's environment file names a licence (OLIVARES_LICENSE or
// OLIVARES_LICENSE_PATH with a value), which outranks the data directory's file. A missing file names none.
func licenceFromEnvironment(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the product's environment file: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		key = strings.TrimSpace(stripExportPrefix(strings.TrimSpace(key)))
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if ok && (key == "OLIVARES_LICENSE" || key == "OLIVARES_LICENSE_PATH") && strings.TrimSpace(value) != "" {
			return true, nil
		}
	}
	return false, nil
}

func stripExportPrefix(s string) string {
	if strings.HasPrefix(s, "export") && len(s) > len("export") && (s[len("export")] == ' ' || s[len("export")] == '\t') {
		return strings.TrimLeft(s[len("export"):], " \t")
	}
	return s
}

// licencePresent reports whether the product's licence file is there: missing is no licence, a file that is
// not a regular file or cannot be inspected is an error.
func licencePresent(path string) (bool, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("look for the licence: %w", err)
	case !info.Mode().IsRegular():
		return false, fmt.Errorf("look for the licence: %s is not a regular file", path)
	}
	return true, nil
}

// hostLicensed is the edition step's reading of «a licence is installed»: the product's licence file, or a licence its
// environment file names. The refresh and the update read it the same way, so a host licensed through the environment
// file renews its channel too.
func hostLicensed(e env) (bool, error) {
	fileLicensed, err := licencePresent(filepath.Join(e.DataDir, licenseFile))
	if err != nil || fileLicensed {
		return fileLicensed, err
	}
	return licenceFromEnvironment(e.EnvFile)
}

// nextStep is what the operator does after an outcome that issued no credential, said in the journal line the unit
// leaves (appliance/INSTALL.md, «Edition»). The swap needs the licensing service: an offline or air-gapped edition change
// is an Olivares AI Enterprise matter by contract.
func nextStep(o dnfrefresh.Outcome, dataDir string) string {
	const offline = "; an offline or air-gapped edition change is an Olivares AI Enterprise matter by contract"
	switch o {
	case dnfrefresh.OutcomeNotBound:
		return "; the server is not bound to the purchase: run olivares license connect start --data-dir " + dataDir +
			" with the identifiers the customer portal shows, approve it in the customer portal, and run it again" + offline
	case dnfrefresh.OutcomeUnavailable:
		return "; the licensing service was not reached or answered with a server error, and the next run tries again" + offline
	}
	return ""
}

// refresh obtains this invocation's credential and rewrites the repository file. Every refusal leaves the
// repository file as it was: an old credential keeps working until it expires, a half-written one never does.
//
// When v2 activation state (`activation-refresh.json` + `channel-credential.tok`) is present in DataDir,
// refresh verifies `license.key` and `channel-credential.tok` strictly against the compiled-in release key
// and writes `/etc/yum.repos.d/olivares-entitled.repo` pointing at `/connect/v2/dnf/`, leaving
// `olivares-edition.service` (Btrfs snapshot + 95% disk-space guard) intact.
// When v2 activation state is absent, the 1.0.0 `connect dnf-refresh` flow runs unchanged.
func refresh(ctx context.Context, e env) error {
	licensed, err := hostLicensed(e)
	if err != nil {
		return err
	}
	if !licensed {
		// Without a licence the credential has no use: nothing is asked of the licensing service, and the edition step
		// that follows returns the host to Community.
		fmt.Fprintln(e.Log, "olivares-entitled-repo: no licence is installed (neither "+filepath.Join(e.DataDir, licenseFile)+" nor one named in "+e.EnvFile+"): nothing to refresh")
		return nil
	}
	airgap, err := airgapModeActive(e)
	if err != nil {
		return recordRefresh(e, "", err)
	}
	if airgap {
		return recordRefresh(e, "", refreshAirgap(e))
	}
	if editionswitch.HasV2ActivationState(e.DataDir) {
		return recordRefresh(e, "", refreshV2(e))
	}
	outcome, err := refreshV1(ctx, e)
	return recordRefresh(e, outcome, err)
}

// errNotInUnit is a refresh started outside a service unit: a usage error, not a state of the channel.
var errNotInUnit = errors.New("INVOCATION_ID is not a service invocation id: run it through olivares-entitled-repo.service")

// recordRefresh records a refresh that obtained no credential as the channel's state and returns err with the state's
// one command: the journal line of the unit and the status the console reads say the same. A refresh that obtained one
// leaves the state to the edition step, which reads the channel next.
func recordRefresh(e env, outcome dnfrefresh.Outcome, err error) error {
	if err == nil || errors.Is(err, errNotInUnit) {
		return err
	}
	action := entitledrepo.ChannelActionRetry
	switch outcome {
	case dnfrefresh.OutcomeNotBound:
		action = entitledrepo.ChannelActionBind
	case dnfrefresh.OutcomeRefused:
		action = entitledrepo.ChannelActionWayBack
	}
	st := entitledrepo.ChannelState{State: entitledrepo.ChannelNotRenewed, Action: action, Reason: err.Error()}
	rec, werr := entitledrepo.RecordChannelState(e.DataDir, st, e.Now())
	if werr != nil {
		return errors.Join(err, fmt.Errorf("the channel's state was not recorded: %w", werr))
	}
	return fmt.Errorf("%w; the entitled channel's credential has not been renewed since %s: %s (%s)", err,
		rec.Since.Format(time.RFC3339), rec.Then, rec.Command)
}

// operatorActiveAddons returns the sorted add-on keys that an operator turned on in dataDir's activation manifest.
// Add-ons the license turned on by itself (source "licensed-defaults", or an untouched 1.0.0/1.0.1 manifest whose
// preset is "licensed-defaults" and updated_by is "system:licensed-defaults") are omitted: the Community binary turns
// those off on its own start (one mechanism in the product), whereas operator-enabled add-ons are never turned off
// without the operator's word and must be disabled while olivares-business is still installed.
func operatorActiveAddons(dataDir string) ([]string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join(dataDir, "enterprise-activation.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m struct {
		Preset    string `json:"preset"`
		UpdatedBy string `json:"updated_by"`
		Entries   []struct {
			Addon  string `json:"addon"`
			Env    string `json:"env"`
			Value  string `json:"value"`
			State  string `json:"state"`
			Source string `json:"source"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	legacyLicense := m.Preset == "licensed-defaults" && m.UpdatedBy == "system:licensed-defaults"
	var kept []string
	for _, entry := range m.Entries {
		if entry.State != "active" || entry.Env == "" || entry.Value == "" {
			continue
		}
		if entry.Source == "licensed-defaults" || (entry.Source == "" && legacyLicense) {
			continue
		}
		if entry.Addon != "" && !slices.Contains(kept, entry.Addon) {
			kept = append(kept, entry.Addon)
		}
	}
	sort.Strings(kept)
	return kept, nil
}

// refreshV1 is the 1.0.0 `connect dnf-refresh` flow; it returns the outcome the product handed over, if any.
func refreshV1(ctx context.Context, e env) (dnfrefresh.Outcome, error) {
	cycle := e.Invocation
	if !id128.MatchString(cycle) {
		return "", errNotInUnit
	}
	uid, gid, err := e.Lookup(e.Product)
	if err != nil {
		return "", fmt.Errorf("look up the product user %s: %w", e.Product, err)
	}
	// The product publishes only into a directory of its own user with mode 0700; the unit's
	// RuntimeDirectory is created for root, so it is handed over before the product runs.
	if err := e.Chown(e.HandoffDir, uid, gid); err != nil {
		return "", fmt.Errorf("hand the handoff directory to %s: %w", e.Product, err)
	}
	defer func() { _ = os.Remove(filepath.Join(e.HandoffDir, cycle+".json")) }()

	ctx, cancel := context.WithTimeout(ctx, productTimeout)
	defer cancel()
	report, runErr := e.RunProduct(ctx, uid, gid,
		[]string{"license", "connect", "dnf-refresh", "--data-dir", e.DataDir, "--cycle", cycle},
		entitledrepo.ProductEnv(e.DataDir, cycle))
	doc, err := entitled.ReadHandoff(e.HandoffDir, cycle, cycle, uid)
	if err != nil {
		if runErr != nil {
			return "", fmt.Errorf("the product handed over nothing usable (%v): %w", runErr, err)
		}
		return "", err
	}
	if doc.Outcome != dnfrefresh.OutcomeIssued {
		code := ""
		if doc.Code != nil {
			code = " (" + *doc.Code + ")"
		}
		return doc.Outcome, fmt.Errorf("the product obtained no credential: outcome %s%s%s", doc.Outcome, code, nextStep(doc.Outcome, e.DataDir))
	}
	var rep struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.Unmarshal(report, &rep); err != nil {
		if runErr != nil {
			return "", fmt.Errorf("the product's report is not the JSON document it prints (the product: %v)", runErr)
		}
		return "", errors.New("the product's report is not the JSON document it prints")
	}
	content, err := entitled.Render(rep.Endpoint, doc, e.Now())
	if err != nil {
		return "", err
	}
	// The public repository is the edition step's: a licensed host keeps it while it still holds Community.
	if err := entitled.Install(e.RepoDir, content); err != nil {
		return "", err
	}
	fmt.Fprintf(e.Log, "olivares-entitled-repo: class %s, suites %s, credential expires %s\n",
		*doc.Class, strings.Join(doc.Suites, " "), time.Unix(*doc.Exp, 0).UTC().Format(time.RFC3339))
	return dnfrefresh.OutcomeIssued, nil
}

// refreshV2 writes the `/connect/v2/dnf/` repository file from locally verified v2 activation state
// (`license.key` + `channel-credential.tok`, using O_NOFOLLOW, the compiled-in release key, and
// root-owned `/etc/olivares/` overrides only).
func refreshV2(e env) error {
	cfg := editionswitch.Config{
		DataDir:          e.DataDir,
		EnforceRootOwner: true,
		Now:              e.Now,
	}
	if e.V2Config != nil {
		cfg = e.V2Config(e)
	}
	ch, err := editionswitch.VerifyV2Channel(cfg)
	if err != nil {
		return fmt.Errorf("entitled channel verification failed: %w", err)
	}
	files, err := entitledrepo.ChannelFiles(entitledrepo.ManagerDNF, ch.Origin, "license", ch.ChannelToken)
	if err != nil {
		return fmt.Errorf("render entitled dnf channel: %w", err)
	}
	var repoContent []byte
	for _, f := range files {
		if f.Path == entitledrepo.DNFRepo {
			repoContent = f.Content
			break
		}
	}
	if len(repoContent) == 0 {
		return errors.New("entitled dnf channel produced no repository file")
	}
	// As in refresh, the public repository is left to the edition step.
	if err := entitled.Install(e.RepoDir, repoContent); err != nil {
		return err
	}
	fmt.Fprintf(e.Log, "olivares-entitled-repo: entitled channel edition %s, suites %s, credential expires %s\n",
		ch.Edition, strings.Join(entitledrepo.Suites, " "), ch.ExpiresAt.UTC().Format(time.RFC3339))
	return nil
}
