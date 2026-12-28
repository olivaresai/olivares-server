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
// edition, which the edition step reads from the package database: it turns it off once Business is
// installed, which reads the entitled channel alone, and on again when the licence is gone. A licensed host that still
// holds Community, because the channel does not offer Business yet or a swap failed, keeps its Community update route,
// also when the channel cannot be read. A refresh that writes the entitled channel leaves the public repository as it
// is; one that obtains no credential, after which the edition step does not run, returns it to such a host itself.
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
	"github.com/olivaresai/olivares/core/hostcmd"
	"github.com/olivaresai/olivares/core/license/activation"
	"github.com/olivaresai/olivares/core/license/connectv1"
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
	err := step(ctx, e)
	// The edition step does not run after a refresh that failed, so that refresh is where the switch ends.
	if args[0] == "edition" || (args[0] == "refresh" && err != nil && !errors.Is(err, errDeferred)) {
		endSwitch(ctx, e, err)
	}
	if err != nil {
		fmt.Fprintf(stderr, "olivares-entitled-repo: %v\n", err)
		if errors.Is(err, errDeferred) {
			return exitDeferred
		}
		return 1
	}
	return 0
}

// exitDeferred is the exit status of an edition step that refused before it changed a package, or of a refresh that did
// not reach the licensing service, and leaves the next run to try again (EX_TEMPFAIL); both units list it in
// SuccessExitStatus=, so a designed refusal leaves no failed unit, and its journal line says why.
const exitDeferred = 75

// errDeferred marks such a refusal.
var errDeferred = errors.New("no package was changed, and the next run of the unit asks again")

// notReached is a refresh the licensing service did not answer: deferred like errDeferred, with its own words, because
// the edition step still runs after it with the credential the host has.
type notReached struct{ error }

func (e notReached) Is(target error) bool { return target == errDeferred }
func (e notReached) Unwrap() error        { return e.error }

// errSwapNotResolved marks the channel's answer that it offers the edition and dnf does not resolve the swap yet: a
// designed refusal, deferred like an edition not offered yet.
var errSwapNotResolved = errors.New("dnf does not resolve the swap yet")

// stopped is an error whose journal line says more than why the run stopped (since when, what to run next). The console
// has that beside it already, so it is told reason alone, under one of the package switcher's codes ("" for the one
// that reason itself names).
type stopped struct {
	error
	code, reason string
}

func (s stopped) Unwrap() error { return s.error }

// endSwitch writes how the edition switch that the console started ended: Settings › Edition writes that it is checking,
// rings license.changed, and reads the status until it finds an end. err is what stopped the run, if anything did. A
// server whose console started no switch has no status and gets none.
//
// It does not ask whether the switch started before this run did: a ring that comes while the unit runs is merged into
// the run and lost (editionPasses), so a license installed meanwhile has no other run to end its switch for hours.
func endSwitch(ctx context.Context, e env, err error) {
	st := activation.ReadEditionSwitchStatus(e.DataDir)
	if st == nil {
		return
	}
	licensed, licenseErr := hostLicensed(e)
	business, _ := e.Installed(ctx, entitled.BusinessPackage)
	var end activation.EditionSwitchStatus
	switch {
	case licenseErr == nil && !licensed:
		// The license was taken away again, so no switch is left to make and none failed.
		end = activation.EditionSwitchStatus{Phase: activation.SwitchPhaseIdle, Message: "No license is installed on this server."}
	case business:
		// The switch is over, whatever else stopped this run: a channel that cannot be read has its own recorded state.
		end = activation.EditionSwitchStatus{Phase: activation.SwitchPhaseDone, Edition: st.Edition, Message: "Licensed package installed on this server."}
	default:
		s := stopped{reason: "olivares-edition.service ended and changed no package"}
		if err != nil && !errors.As(err, &s) {
			s.reason = err.Error()
		}
		end = editionswitch.Failed(st.Edition, s.code, entitledrepo.OneLine(s.reason))
	}
	if err := activation.WriteEditionSwitchStatus(e.DataDir, end); err != nil {
		fmt.Fprintf(e.Log, "olivares-entitled-repo: the console was not told how the edition switch ended: %v\n", err)
	}
}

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
		fmt.Fprintf(e.Log, "olivares-entitled-repo: turned the public repository %s (%s, enabled line of %s)\n", state, why, entitled.PublicRepoFile)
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
			// Refused before a package was changed. A Community host still gets its update route back; one whose public
			// repository could not be turned on is a failure, not a run that waits.
			if routeErr := returnCommunityRoute(ctx, e); routeErr != nil {
				return nil, errors.Join(err, routeErr)
			}
			if errors.Is(err, errChannelNotAsked) {
				return nil, err
			}
			return nil, fmt.Errorf("%w; %w", err, errDeferred)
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
				swap.From, swap.To, strings.Join(kept, ", "), strings.Join(kept, " "), hostcmd.Word(e.DataDir))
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
			err = stopped{fmt.Errorf("the channel does not offer %s yet; the product is left as it is", swap.To),
				activation.SwitchErrPaidPackageOlder, "The channel does not offer " + swap.To + " yet. Nothing was changed."}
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
// changed: editionPass defers it (exit 75), a designed outcome the unit counts as success, with the same words in its
// journal line. A channel that was never asked (errChannelNotAsked) is recorded with the journals as the place to look,
// and fails the unit; its line names the fault and what to run once it is put right.
func checkChannel(ctx context.Context, e env) error {
	if e.ProbeChannel == nil {
		return nil
	}
	err := e.ProbeChannel(ctx)
	if err == nil {
		// The channel reads; a credential the last refresh could not renew is still said until a refresh renews it.
		clearRecorded(e, entitledrepo.ChannelUnreadable)
		return nil
	}
	action, code := entitledrepo.ChannelActionRetry, ""
	switch {
	case errors.Is(err, errChannelNotAsked):
		action, code = entitledrepo.ChannelActionInspect, activation.SwitchErrPackageSwapFailed
	case errors.Is(err, errChannelRefused):
		action, code = entitledrepo.ChannelActionWayBack, activation.SwitchErrChannelCredentialInvalid
		// A credential that the last refresh could not renew works for a day, and then the channel refuses it too. That says
		// nothing about the purchase: the action stays the one that refresh recorded.
		if st, rerr := entitledrepo.ReadChannelState(e.DataDir); rerr == nil && st != nil && st.State == entitledrepo.ChannelNotRenewed {
			action = st.Action
		}
	}
	st := entitledrepo.ChannelState{State: entitledrepo.ChannelUnreadable, Action: action, Reason: err.Error()}
	rec, werr := entitledrepo.RecordChannelState(e.DataDir, st, e.Now())
	if werr != nil {
		err = errors.Join(err, fmt.Errorf("the channel's state was not recorded: %w", werr))
	}
	if errors.Is(err, errChannelNotAsked) {
		err = fmt.Errorf("edition: the entitled channel cannot be read since %s (%w): the edition step and the update install nothing from it until that is put right; then run %s",
			rec.Since.Format(time.RFC3339), err, entitledrepo.RetryCommand)
	} else {
		err = fmt.Errorf("edition: the entitled channel cannot be read since %s (%w): dnf skips it, so no Olivares update arrives from it; %s (%s)",
			rec.Since.Format(time.RFC3339), err, rec.Then, rec.Command)
	}
	return stopped{err, code, rec.Reason}
}

// clearRecorded removes the channel's recorded state when it is state, or when it cannot be read.
func clearRecorded(e env, state string) {
	st, err := entitledrepo.ReadChannelState(e.DataDir)
	if err == nil && (st == nil || st.State != state) {
		return
	}
	if err := entitledrepo.ClearChannelState(e.DataDir); err != nil {
		fmt.Fprintf(e.Log, "olivares-entitled-repo: the channel's recorded state was not cleared: %v\n", err)
	}
}

// errChannelRefused marks a channel that answered the credential with 401 or 403.
var errChannelRefused = errors.New("the channel refused the credential")

// errChannelNotAsked marks a probe that ended before dnf asked the channel: its repository file or key fails the pins, or
// dnf cannot run. That is a fault of this host: a refresh that writes the repository file again may put it right, and
// waiting alone does not.
var errChannelNotAsked = errors.New("the channel was not asked")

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

// returnCommunityRoute is keepCommunityRoute for a run that ends before the edition is decided, because the channel
// gave no credential or cannot be read: a licensed host that holds Community alone must not wait for the channel to get
// its own updates. A host that holds Business, or neither package, is left as it is.
func returnCommunityRoute(ctx context.Context, e env) error {
	community, err := e.Installed(ctx, entitled.CommunityPackage)
	if err != nil {
		return fmt.Errorf("ask for %s: %w", entitled.CommunityPackage, err)
	}
	business, err := e.Installed(ctx, entitled.BusinessPackage)
	if err != nil {
		return fmt.Errorf("ask for %s: %w", entitled.BusinessPackage, err)
	}
	if !community || business {
		return nil
	}
	return keepCommunityRoute(e)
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
		return "; the server is not bound to the purchase: run olivares license connect start --data-dir " + hostcmd.Word(dataDir) +
			" with the identifiers the customer portal shows, approve it in the customer portal, and run it again" + offline
	case dnfrefresh.OutcomeUnavailable:
		return "; the licensing service was not reached or answered with a server error, and the next run tries again" + offline
	}
	return ""
}

// refresh obtains this invocation's credential and rewrites the repository file. A refresh that obtains none leaves the
// credential in the file as it was, so an old one keeps working until it expires and a half-written one never does; it
// changes only whether dnf needs the channel (releaseUpdates).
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
		return recordRefresh(ctx, e, "", err)
	}
	if airgap {
		return recordRefresh(ctx, e, "", refreshAirgap(e))
	}
	if editionswitch.HasV2ActivationState(e.DataDir) {
		return recordRefresh(ctx, e, "", refreshV2(e))
	}
	outcome, err := refreshV1(ctx, e)
	return recordRefresh(ctx, e, outcome, err)
}

// errNotInUnit is a refresh started outside a service unit: a usage error, not a state of the channel.
var errNotInUnit = errors.New("INVOCATION_ID is not a service invocation id: run it through olivares-entitled-repo.service")

// recordRefresh records a refresh that obtained no credential as the channel's state and returns err with the state's
// one command: the journal line of the unit and the status the console reads say the same. A refresh that obtained one
// ends that state and leaves an unreadable channel to the edition step, which reads the channel next. The channel file the host already has stops being
// a reason for the operating system's updates to fail (releaseUpdates), and a host that still holds Community reads its
// own updates again.
func recordRefresh(ctx context.Context, e env, outcome dnfrefresh.Outcome, err error) error {
	if err == nil {
		clearRecorded(e, entitledrepo.ChannelNotRenewed)
		return nil
	}
	if errors.Is(err, errNotInUnit) {
		return err
	}
	action := entitledrepo.ChannelActionRetry
	switch outcome {
	case dnfrefresh.OutcomeNotBound:
		action = entitledrepo.ChannelActionBind
	case dnfrefresh.OutcomeRefused:
		if errors.As(err, new(purchaseOver)) {
			action = entitledrepo.ChannelActionWayBack
		}
	}
	st := entitledrepo.ChannelState{State: entitledrepo.ChannelNotRenewed, Action: action, Reason: err.Error()}
	// The edition step does not run after a refresh that failed, so the Community host's own route is returned here.
	hostErr := errors.Join(releaseUpdates(e, err), returnCommunityRoute(ctx, e))
	if hostErr != nil {
		err = errors.Join(err, hostErr)
	}
	rec, werr := entitledrepo.RecordChannelState(e.DataDir, st, e.Now())
	if werr != nil {
		return errors.Join(err, fmt.Errorf("the channel's state was not recorded: %w", werr))
	}
	err = stopped{fmt.Errorf("%w; the entitled channel's credential has not been renewed since %s: %s (%s)", err,
		rec.Since.Format(time.RFC3339), rec.Then, rec.Command), activation.SwitchErrChannelCredentialInvalid, rec.Reason}
	if outcome == dnfrefresh.OutcomeUnavailable && hostErr == nil {
		return notReached{err}
	}
	return err
}

// finalRefusals are the refusals that end this server's channel: the license is revoked, refunded or not its owner's, or
// the server is not, or no longer, the one it is bound to. Every other refusal (a commercial authority that changed
// while the operation ran, a credential to ask for again, a request this version words differently) says nothing about
// the purchase, and the next run asks again.
var finalRefusals = map[connectv1.ErrorCode]bool{
	connectv1.ErrAuthorityDenied:        true,
	connectv1.ErrLicenseDenied:          true,
	connectv1.ErrBindingDenied:          true,
	connectv1.ErrLicenseActiveElsewhere: true,
}

// purchaseOver marks a refresh the licensing service refused with one of finalRefusals.
type purchaseOver struct{ error }

func (e purchaseOver) Unwrap() error { return e.error }

// releaseUpdates keeps the operating system's updates going after a refresh that obtained no credential. A purchase that
// is over (purchaseOver) will not open the channel again, so its file is turned off and says why; after any other
// answer the credential it holds may still work, so the channel stays on and dnf may skip it, which the file Server 1.0.0
// wrote does not allow. A later refresh that obtains a credential writes the file whole and turns it on again.
func releaseUpdates(e env, cause error) error {
	path := filepath.Join(e.RepoDir, entitled.RepoFile)
	if errors.As(cause, new(purchaseOver)) {
		changed, err := entitledrepo.TurnChannelOff(entitledrepo.ManagerDNF, path, cause.Error()+". The next successful renewal turns it on again.")
		if err != nil {
			return fmt.Errorf("turn the entitled channel off: %w", err)
		}
		if changed {
			fmt.Fprintf(e.Log, "olivares-entitled-repo: turned the entitled channel off in %s: the licensing service refused the purchase, and dnf goes on without it\n", entitled.RepoFile)
		}
		return nil
	}
	changed, err := entitledrepo.LetDNFSkipChannel(path)
	if err != nil {
		return fmt.Errorf("let dnf skip the entitled channel: %w", err)
	}
	if changed {
		fmt.Fprintf(e.Log, "olivares-entitled-repo: %s now lets dnf skip the entitled channel while it cannot be read\n", entitled.RepoFile)
	}
	return nil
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
		err := fmt.Errorf("the product obtained no credential: outcome %s%s%s", doc.Outcome, code, nextStep(doc.Outcome, e.DataDir))
		if doc.Outcome == dnfrefresh.OutcomeRefused && doc.Code != nil && finalRefusals[connectv1.ErrorCode(*doc.Code)] {
			err = purchaseOver{err}
		}
		return doc.Outcome, err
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
