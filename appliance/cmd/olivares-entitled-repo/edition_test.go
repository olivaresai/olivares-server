// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license/activation"
	"github.com/olivaresai/olivares/core/license/entitledrepo"
)

const (
	currentRepo      = "[olivares-entitled-security]\nname=Olivares entitled security\n\n[olivares-entitled-stable]\nname=Olivares entitled stable\n"
	securityOnlyRepo = "[olivares-entitled-security]\nname=Olivares entitled security\n"
)

// host is the machine the edition, update and rollback steps act on: which packages it holds, the product unit's
// enablement and activity, and what was asked of it, in order. Its snapshot and rollback hooks run through a real
// entitled.DataVolume backed by temporary directories so unit-state recording, restoration, verification and logging
// execute the production code paths.
type host struct {
	e                     env
	volume                entitled.DataVolume
	held                  map[string]bool
	active                bool
	enabled               bool
	masked                string
	calls                 []string
	lastPackageDir        string
	swapErr               error
	swapDisablesOnErr     bool
	upgradeErr            error
	snapshotErr           error
	btrfsSnapshotErr      error
	unitStateErr          error
	txPreservesEnablement bool
	txDisablesOnUpgrade   bool
	txDisablesOnRollback  bool
	noUpgrade             bool  // the channel offers no newer Olivares package
	notOffered            bool  // the channel does not offer the edition a swap would install
	offerErr              error // what asking the channel for the edition answered, besides yes and no
	enableErr             error
	startErr              error
	retainErr             error         // the channel no longer offers the installed package
	onSwap                func(h *host) // the world changing while the transaction runs
	enableCtxErr          error         // the error of the context the product was enabled with
	startCtxErr           error         // the error of the context the product was started with
	log                   bytes.Buffer
}

func (h *host) unitState() entitled.UnitState {
	enabled := "disabled"
	if h.masked != "" {
		enabled = h.masked
	} else if h.enabled {
		enabled = "enabled"
	}
	active := "inactive"
	if h.active {
		active = "active"
	}
	return entitled.UnitState{Enabled: enabled, Active: active}
}

func newHost(t *testing.T, held string, licensed bool, repo string) *host {
	t.Helper()
	h := &host{held: map[string]bool{held: true}}
	data, repoDir, volRoot := t.TempDir(), t.TempDir(), t.TempDir()
	snapshotsDir := filepath.Join(volRoot, "snapshots")
	requestDir := filepath.Join(volRoot, "package")
	if err := os.MkdirAll(requestDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logSlot := &writerSlot{w: &h.log}
	h.volume = entitled.DataVolume{
		DataDir:      data,
		SnapshotsDir: snapshotsDir,
		RequestPath:  filepath.Join(requestDir, "upgrade-snapshot"),
		Log:          logSlot,
		// Half full: the 95% refusal is staged by the tests that want it, never read from the build host's disk.
		Statfs: func(string) (uint64, uint64, error) { return 100, 50, nil },
		Run: func(_ context.Context, argv []string, _ int64) ([]byte, error) {
			switch {
			case len(argv) >= 3 && argv[1] == "subvolume" && argv[2] == "snapshot":
				if h.btrfsSnapshotErr != nil {
					return nil, h.btrfsSnapshotErr
				}
				dst, src := argv[len(argv)-1], argv[len(argv)-2]
				if err := os.MkdirAll(dst, 0o700); err != nil {
					return nil, err
				}
				return nil, os.CopyFS(dst, os.DirFS(src))
			case len(argv) >= 3 && argv[1] == "subvolume" && argv[2] == "delete":
				return nil, os.RemoveAll(argv[len(argv)-1])
			case argv[0] == "/usr/bin/cp":
				dst := argv[len(argv)-1]
				start := 1
				for i, a := range argv {
					if a == "--" {
						start = i + 1
						break
					}
				}
				for _, src := range argv[start : len(argv)-1] {
					if trimmed, ok := strings.CutSuffix(src, "/."); ok {
						if err := os.CopyFS(dst, os.DirFS(trimmed)); err != nil {
							return nil, err
						}
						continue
					}
					info, err := os.Stat(src)
					if err != nil {
						return nil, err
					}
					target := filepath.Join(dst, filepath.Base(src))
					if info.IsDir() {
						if err := os.MkdirAll(target, info.Mode().Perm()); err != nil {
							return nil, err
						}
						if err := os.CopyFS(target, os.DirFS(src)); err != nil {
							return nil, err
						}
					} else {
						raw, err := os.ReadFile(src)
						if err != nil {
							return nil, err
						}
						if err := os.WriteFile(target, raw, info.Mode().Perm()); err != nil {
							return nil, err
						}
					}
				}
				return nil, nil
			}
			return nil, nil
		},
		UnitState: func(context.Context) (entitled.UnitState, error) {
			if h.unitStateErr != nil {
				return entitled.UnitState{}, h.unitStateErr
			}
			return h.unitState(), nil
		},
		StopProduct: func(context.Context) error {
			h.active = false
			return nil
		},
		EnableProduct: func(ctx context.Context) error {
			h.calls = append(h.calls, "enable")
			h.enableCtxErr = ctx.Err()
			if h.enableErr == nil && h.masked == "" {
				h.enabled = true
			}
			return h.enableErr
		},
		StartProduct: func(ctx context.Context) error {
			h.calls = append(h.calls, "start")
			h.startCtxErr = ctx.Err()
			if h.startErr == nil && h.masked == "" {
				h.active = true
			}
			return h.startErr
		},
		VerifyPackages: func(context.Context, []string) error { return nil },
		InstallPackages: func(context.Context, []string) error {
			h.active = false
			if h.txDisablesOnRollback && !h.txPreservesEnablement && h.masked == "" {
				h.enabled = false
			}
			return nil
		},
	}
	h.e = env{
		DataDir: data,
		RepoDir: repoDir,
		Log:     &h.log,
		setLog:  func(w io.Writer) { logSlot.w = w },
		Installed: func(_ context.Context, pkg string) (bool, error) {
			return h.held[pkg], nil
		},
		CheckUnit: func(ctx context.Context) error {
			_, err := h.volume.ReadUnitState(ctx)
			return err
		},
		Swap: func(_ context.Context, s entitled.Swap) error {
			h.calls = append(h.calls, "swap "+s.From+" "+s.To)
			if h.onSwap != nil {
				h.onSwap(h)
			}
			if h.swapErr != nil {
				if h.swapDisablesOnErr && h.masked == "" {
					h.active = false
					h.enabled = false
				}
				return h.swapErr
			}
			delete(h.held, s.From)
			h.held[s.To] = true
			h.active = false
			if !h.txPreservesEnablement && h.masked == "" {
				h.enabled = false
			}
			return nil
		},
		Snapshot: func(ctx context.Context) (point, error) {
			h.calls = append(h.calls, "snapshot")
			if h.snapshotErr != nil {
				return nil, h.snapshotErr
			}
			p, err := h.volume.Before(ctx)
			if err != nil {
				return nil, err
			}
			return &p, nil
		},
		SwapOffered: func(_ context.Context, s entitled.Swap) (bool, error) {
			h.calls = append(h.calls, "offer "+s.To)
			if h.offerErr != nil {
				return false, h.offerErr
			}
			return !h.notOffered, nil
		},
		UpgradeAvailable: func(context.Context) (bool, error) {
			h.calls = append(h.calls, "check")
			return !h.noUpgrade, nil
		},
		RetainPrevious: func(_ context.Context, dir string) error {
			h.lastPackageDir = dir
			h.calls = append(h.calls, "retain "+dir)
			if h.retainErr != nil {
				return h.retainErr
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, "olivares-1.0.0-1.x86_64.rpm"), []byte("rpm"), 0o600)
		},
		Rollback: func(ctx context.Context) error {
			h.calls = append(h.calls, "rollback")
			return h.volume.Rollback(ctx)
		},
		Upgrade: func(context.Context) error {
			h.calls = append(h.calls, "upgrade")
			h.active = false
			if h.txDisablesOnUpgrade && !h.txPreservesEnablement && h.masked == "" {
				h.enabled = false
			}
			return h.upgradeErr
		},
	}
	h.setLicence(t, licensed)
	if repo != "" {
		if err := os.WriteFile(filepath.Join(repoDir, entitled.RepoFile), []byte(repo), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *host) setLicence(t *testing.T, on bool) {
	t.Helper()
	path := filepath.Join(h.e.DataDir, "license.key")
	if !on {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(path, []byte("synthetic licence"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *host) repoExists() bool {
	_, err := os.Stat(filepath.Join(h.e.RepoDir, entitled.RepoFile))
	return err == nil
}

func TestUpdateSnapshotsBeforeThePackageTransactionAndRestartsTheProduct(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active = true
	if err := update(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(h.lastPackageDir, ".package") {
		t.Fatalf("package dir %q lacks .package suffix", h.lastPackageDir)
	}
	if got, want := h.calls, []string{"check", "snapshot", "retain " + h.lastPackageDir, "upgrade", "start"}; !slices.Equal(got, want) {
		t.Fatalf("calls %q, want check, snapshot, the installed package retained beside the point, upgrade, restart", got)
	}
	// A channel that no longer offers the installed package does not hold a security update back; the journal says
	// that a rollback to this point will refuse.
	h = newHost(t, "olivares", true, currentRepo)
	h.active, h.retainErr = true, errors.New("no package olivares-0.7.0-1.x86_64 available")
	if err := update(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(h.calls, "upgrade") || !strings.Contains(h.log.String(), "a rollback to this point will refuse") {
		t.Fatalf("calls %q, log %q: want the upgrade and the lost rollback named", h.calls, h.log.String())
	}
}

// An update with nothing to install must not stop the product or take a point: each point would push the
// pre-upgrade one out of the three kept.
func TestUpdateWithNothingToUpgradeTakesNoSnapshotAndLeavesTheProductRunning(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active, h.noUpgrade = true, true
	if err := update(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if got, want := h.calls, []string{"check"}; !slices.Equal(got, want) {
		t.Fatalf("calls %q, want only the check", got)
	}
	if !h.active {
		t.Fatal("the product was stopped for an update that installs nothing")
	}
}

func TestEditionActivationSwapsCommunityForBusinessAndRestartsARunningProduct(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active = true
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	// The product stops with the old package and the new one starts nothing, so a product that ran must be started again.
	if got, want := h.calls, []string{"offer olivares-business", "snapshot", "swap olivares olivares-business", "start"}; !slices.Equal(got, want) {
		t.Errorf("calls %q, want %q", got, want)
	}
	if !h.held["olivares-business"] || h.held["olivares"] {
		t.Errorf("host holds %v after the swap", h.held)
	}
	if !h.active {
		t.Error("the product that ran before the swap is not running after it")
	}
	if !h.repoExists() {
		t.Error("activation removed the entitled repository the Business package still updates from")
	}
}

func TestEditionActivationLeavesAStoppedProductStopped(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if got, want := h.calls, []string{"offer olivares-business", "snapshot", "swap olivares olivares-business"}; !slices.Equal(got, want) {
		t.Errorf("calls %q, want %q (first boot owns the first start)", got, want)
	}
	if h.active {
		t.Error("a product that was stopped was started")
	}
}

func TestEditionDeactivationReturnsToCommunityAndDropsTheCredential(t *testing.T) {
	h := newHost(t, "olivares-business", false, currentRepo)
	h.active = true
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if got, want := h.calls, []string{"offer olivares", "snapshot", "swap olivares-business olivares", "start"}; !slices.Equal(got, want) {
		t.Errorf("calls %q, want %q", got, want)
	}
	if h.repoExists() {
		t.Error("the entitled repository, which carries a download credential, is still there without a licence")
	}
	if !h.active {
		t.Error("the product that ran before the swap is not running after it")
	}
}

// One product-side mechanism: a manifest holding only licensed defaults (both Business 1.0.2 marked entries and
// stock Business 1.0.0 legacy entries without per-entry source) lets the swap back proceed without modifying the
// manifest; Community's own start turns them off.
func TestEditionSwapBackAllowsLicensedDefaultsForProductRelease(t *testing.T) {
	cases := []struct {
		name     string
		manifest string
	}{
		{"stock Business 1.0.0 legacy licensed defaults", `{"version":"olivares.enterprise.activation.v1","preset":"licensed-defaults","updated_by":"system:licensed-defaults","entries":[{"addon":"server-tool-egress","env":"OLIVARES_SERVERTOOL_EGRESS_CONFIG","value":"/var/lib/olivares/enterprise-activation.d/server-tool-egress.json","state":"active"}]}`},
		{"Business 1.0.2 marked licensed defaults", `{"version":"olivares.enterprise.activation.v1","preset":"licensed-defaults","updated_by":"system:licensed-defaults","entries":[{"addon":"server-tool-egress","env":"OLIVARES_SERVERTOOL_EGRESS_CONFIG","value":"/var/lib/olivares/enterprise-activation.d/server-tool-egress.json","state":"active","source":"licensed-defaults"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "olivares-business", false, currentRepo)
			h.active = true
			if err := os.WriteFile(filepath.Join(h.e.DataDir, "enterprise-activation.json"), []byte(tc.manifest), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := edition(context.Background(), h.e); err != nil {
				t.Fatalf("edition = %v, want swap to Community to proceed", err)
			}
			if got, want := h.calls, []string{"offer olivares", "snapshot", "swap olivares-business olivares", "start"}; !slices.Equal(got, want) {
				t.Errorf("calls %q, want %q", got, want)
			}
			if !h.held["olivares"] || h.held["olivares-business"] || !h.active {
				t.Errorf("held %v, active %t: want Community installed and running", h.held, h.active)
			}
		})
	}
}

// The public repository is on for Community and off for a licensed host: the step that drops the credential turns it on.
func TestEditionWithoutALicenceTurnsThePublicRepositoryOn(t *testing.T) {
	for name, held := range map[string]string{"community": "olivares", "business": "olivares-business"} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, held, false, currentRepo)
			public := filepath.Join(h.e.RepoDir, "olivares.repo")
			off := "[olivares]\nenabled=0\ngpgcheck=1\nrepo_gpgcheck=1\n"
			if err := os.WriteFile(public, []byte(off), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := edition(context.Background(), h.e); err != nil {
				t.Fatal(err)
			}
			if data, _ := os.ReadFile(public); string(data) != strings.Replace(off, "enabled=0", "enabled=1", 1) {
				t.Fatalf("the public repository is not enabled after the licence went:\n%s", data)
			}
		})
	}
}

func TestEditionKeepsThePublicRepositoryOffWhileTheLicenceHoldsTheChannel(t *testing.T) {
	h := newHost(t, "olivares-business", true, currentRepo)
	public := filepath.Join(h.e.RepoDir, "olivares.repo")
	off := "[olivares]\nenabled=0\ngpgcheck=1\nrepo_gpgcheck=1\n"
	if err := os.WriteFile(public, []byte(off), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(public); string(data) != off {
		t.Fatalf("the public repository was turned on beside the licence's channel:\n%s", data)
	}
}

const (
	publicOn  = "[olivares]\nname=Olivares AI Server stable\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\n"
	publicOff = "[olivares]\nname=Olivares AI Server stable\nenabled=0\ngpgcheck=1\nrepo_gpgcheck=1\n"
)

func (h *host) writePublic(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(h.e.RepoDir, entitled.PublicRepoFile), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (h *host) public(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.e.RepoDir, entitled.PublicRepoFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A licensed host that still holds Community keeps its Community update route, the public repository, whatever keeps
// it on Community: the swap is not possible yet, or it failed. Its next update then reads Community's packages from
// there; with the public repository off, appliance-base would require an olivares that only Business provides.
func TestEditionKeepsThePublicRepositoryOnWhileCommunityIsInstalled(t *testing.T) {
	cases := []struct {
		name  string
		repo  string
		setup func(h *host)
		fails string
	}{
		{"the channel does not offer Business yet", currentRepo, func(h *host) { h.notOffered = true }, "does not offer olivares-business"},
		{"the swap fails midway", currentRepo, func(h *host) { h.swapErr = errors.New("transaction check error: file conflicts") }, "transaction check error"},
		{"the restore point cannot be taken", currentRepo, func(h *host) { h.snapshotErr = errors.New("data volume is 95% full or more") }, "95%"},
		{"the licence is expired (security suite only)", securityOnlyRepo, func(*host) {}, ""},
		{"the channel has not been refreshed yet", "", func(*host) {}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "olivares", true, tc.repo)
			h.active = true
			h.writePublic(t, publicOn)
			tc.setup(h)
			err := edition(context.Background(), h.e)
			if tc.fails == "" && err != nil {
				t.Fatal(err)
			}
			if tc.fails != "" && (err == nil || !strings.Contains(err.Error(), tc.fails)) {
				t.Fatalf("err = %v, want %q", err, tc.fails)
			}
			if !h.held["olivares"] || h.held["olivares-business"] {
				t.Fatalf("host holds %v", h.held)
			}
			if got := h.public(t); got != publicOn {
				t.Fatalf("the public repository of a host still on Community was changed:\n%s", got)
			}
			if tc.repo != "" && !h.repoExists() {
				t.Error("the entitled repository of an installed licence was removed")
			}
		})
	}
}

// The unit runs the refresh, then the edition step. On a licensed Community host whose channel does not offer Business
// yet, the two together leave both repositories on: the entitled channel written, the public one as it was.
func TestRefreshThenEditionOnCommunityKeepsBothRepositoriesUntilBusinessIsOffered(t *testing.T) {
	h := newHost(t, "olivares", true, "")
	h.active, h.notOffered = true, true
	h.writePublic(t, publicOn)
	f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
		publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
		return []byte(origin), nil
	})
	f.e.RepoDir = h.e.RepoDir
	if err := refresh(context.Background(), f.e); err != nil {
		t.Fatal(err)
	}
	if err := edition(context.Background(), h.e); err == nil || !strings.Contains(err.Error(), "does not offer olivares-business") {
		t.Fatalf("err = %v, want the channel's refusal named", err)
	}
	if !h.repoExists() {
		t.Fatal("the entitled channel is not there after the refresh")
	}
	if got := h.public(t); got != publicOn {
		t.Fatalf("the public repository was turned off on a host that still holds Community:\n%s", got)
	}
}

// Business arrives from the entitled channel with the public repository still on, and the public repository goes off
// only once the swap has succeeded: from then on the host reads the entitled channel alone.
func TestEditionTurnsThePublicRepositoryOffOnceTheSwapToBusinessSucceeds(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active = true
	h.writePublic(t, publicOn)
	var duringSwap string
	h.onSwap = func(h *host) { duringSwap = h.public(t) }
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if !h.held["olivares-business"] || h.held["olivares"] {
		t.Fatalf("host holds %v after the swap", h.held)
	}
	if duringSwap != publicOn {
		t.Errorf("the public repository was off before the swap had succeeded:\n%s", duringSwap)
	}
	if got := h.public(t); got != publicOff {
		t.Errorf("the public repository is still on beside Business:\n%s", got)
	}
	if !h.repoExists() || !h.active {
		t.Errorf("entitled repository %t, product active %t after the swap", h.repoExists(), h.active)
	}
}

// A host that holds Business reads the entitled channel alone, whoever turned the public repository on (a host swapped
// by hand, an administrator): the edition step turns it off, with a current licence and with an expired one.
func TestEditionTurnsThePublicRepositoryOffOnAHostThatHoldsBusiness(t *testing.T) {
	for name, repo := range map[string]string{"current licence": currentRepo, "expired licence": securityOnlyRepo, "no refresh yet": ""} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, "olivares-business", true, repo)
			h.active = true
			h.writePublic(t, publicOn)
			if err := edition(context.Background(), h.e); err != nil {
				t.Fatal(err)
			}
			if len(h.calls) != 0 {
				t.Errorf("calls %q, want none", h.calls)
			}
			if got := h.public(t); got != publicOff {
				t.Fatalf("the public repository is on beside Business:\n%s", got)
			}
		})
	}
}

// A public repository file whose state cannot be read is refused unchanged. After a swap to Business that succeeded,
// the refusal is the run's error, the product is started again, and the next run tries again.
func TestEditionReportsAPublicRepositoryItCannotTurnOffAfterTheSwap(t *testing.T) {
	unreadable := publicOn + "enabled=1\n"
	h := newHost(t, "olivares", true, currentRepo)
	h.active = true
	h.writePublic(t, unreadable)
	err := edition(context.Background(), h.e)
	if err == nil || !strings.Contains(err.Error(), "turn the public repository off") {
		t.Fatalf("err = %v, want the public repository's refusal", err)
	}
	if !h.held["olivares-business"] || !h.active {
		t.Fatalf("host holds %v, active %t: the swap that succeeded must stand and the product run", h.held, h.active)
	}
	if got := h.public(t); got != unreadable {
		t.Fatalf("a file whose state could not be read was changed:\n%s", got)
	}
	// The next run, on the Business host, refuses the same file again rather than guess.
	h.calls = nil
	if err := edition(context.Background(), h.e); err == nil || len(h.calls) != 0 {
		t.Fatalf("err = %v, calls %q: want the refusal again and nothing else", err, h.calls)
	}
}

// The credential goes once nothing is left to swap: a swap back that failed is tried again from the same channel.
func TestEditionKeepsTheCredentialWhileTheWayBackFails(t *testing.T) {
	h := newHost(t, "olivares-business", false, currentRepo)
	h.swapErr = errors.New("no match for argument: olivares")
	if err := edition(context.Background(), h.e); err == nil {
		t.Fatal("a failed swap back was reported as success")
	}
	if !h.repoExists() {
		t.Error("the entitled repository was removed before the swap back succeeded")
	}
	if !h.held["olivares-business"] {
		t.Errorf("host holds %v after a failed swap", h.held)
	}
}

func TestEditionWithoutALicenceOnCommunityOnlyDropsTheStaleCredential(t *testing.T) {
	h := newHost(t, "olivares", false, currentRepo)
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if len(h.calls) != 0 {
		t.Errorf("calls %q, want none", h.calls)
	}
	if h.repoExists() {
		t.Error("the stale entitled repository is still there")
	}
}

func TestEditionChangesNothingWhenTheLicenceAndTheHostAlreadyAgree(t *testing.T) {
	cases := []struct {
		name     string
		held     string
		licensed bool
		repo     string
	}{
		{"Business on a current licence", "olivares-business", true, currentRepo},
		{"Community without a licence", "olivares", false, ""},
		// An expired licence keeps its edition and gets security updates only.
		{"expired licence on Business", "olivares-business", true, securityOnlyRepo},
		{"expired licence on Community", "olivares", true, securityOnlyRepo},
		// The channel has not been refreshed (or the refresh failed): there is nothing to act on yet.
		{"licence but no repository on Community", "olivares", true, ""},
		{"licence but no repository on Business", "olivares-business", true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, tc.held, tc.licensed, tc.repo)
			h.active = true
			if err := edition(context.Background(), h.e); err != nil {
				t.Fatal(err)
			}
			if len(h.calls) != 0 {
				t.Errorf("calls %q, want none", h.calls)
			}
			if tc.licensed && tc.repo != "" && !h.repoExists() {
				t.Error("the repository of an installed licence was removed")
			}
		})
	}
}

// A failed transaction leaves the old edition installed; the product it may have stopped is started again, and the
// failure is the unit's, not a success.
func TestEditionFailedSwapReportsItAndStartsAProductItMayHaveStopped(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active = true
	h.swapErr = errors.New("transaction check error: file conflicts")
	err := edition(context.Background(), h.e)
	if err == nil || !strings.Contains(err.Error(), "transaction check error") {
		t.Fatalf("err = %v, want the package manager's failure", err)
	}
	if got, want := h.calls, []string{"offer olivares-business", "snapshot", "swap olivares olivares-business", "start"}; !slices.Equal(got, want) {
		t.Errorf("calls %q, want %q", got, want)
	}
	if !h.held["olivares"] {
		t.Errorf("host holds %v after a failed swap", h.held)
	}
}

// An edition the channel does not offer yet (a channel not ready, a package not published) is no reason to stop the
// product or take a point: each run of the timer would cut the sessions and push the pre-update point out of the three kept.
func TestEditionLeavesTheProductAloneWhenTheChannelDoesNotOfferTheEdition(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active, h.notOffered = true, true
	err := edition(context.Background(), h.e)
	if err == nil || !strings.Contains(err.Error(), "does not offer olivares-business") {
		t.Fatalf("err = %v, want the channel's refusal named", err)
	}
	if got, want := h.calls, []string{"offer olivares-business"}; !slices.Equal(got, want) {
		t.Fatalf("calls %q, want only the offer check", got)
	}
	if !h.active || !h.held["olivares"] {
		t.Fatalf("active %t, host holds %v: the product was touched for an edition the channel does not offer", h.active, h.held)
	}
}

func TestEditionSnapshotFailureStopsBeforeTheSwap(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.snapshotErr = errors.New("data volume is 95% full or more")
	err := edition(context.Background(), h.e)
	if err == nil || !strings.Contains(err.Error(), "95%") {
		t.Fatalf("err = %v, want the capacity refusal", err)
	}
	if got, want := h.calls, []string{"offer olivares-business", "snapshot"}; !slices.Equal(got, want) {
		t.Fatalf("calls %q, want no package transaction", got)
	}
	if !h.held["olivares"] {
		t.Fatalf("host holds %v after the refusal", h.held)
	}
}

func TestEditionReportsASwapAndAStartThatBothFail(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active = true
	h.swapErr = errors.New("transaction failed")
	h.startErr = errors.New("unit failed")
	err := edition(context.Background(), h.e)
	if err == nil || !strings.Contains(err.Error(), "transaction failed") || !strings.Contains(err.Error(), "unit failed") {
		t.Fatalf("err = %v, want both failures", err)
	}
}

func TestEditionReportsAProductThatDoesNotStartAfterTheSwap(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active = true
	h.startErr = errors.New("unit failed")
	if err := edition(context.Background(), h.e); err == nil || !strings.Contains(err.Error(), "unit failed") {
		t.Fatalf("err = %v, want the start failure", err)
	}
}

// The unit is told to stop while a swap runs: the product still has to come back, with a context of its own.
func TestEditionStartsTheProductAfterTheUnitWasToldToStop(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active = true
	ctx, cancel := context.WithCancel(context.Background())
	h.onSwap = func(*host) { cancel() }
	_ = edition(ctx, h.e)
	if !slices.Contains(h.calls, "start") {
		t.Fatalf("calls %q: the product was not started", h.calls)
	}
	if h.startCtxErr != nil {
		t.Errorf("the product was started with a cancelled context: %v", h.startCtxErr)
	}
}

// Only a missing file means "no licence" or "no repository". Any other failure to read them must not be read as
// one, or a transient error would take Business away.
func TestEditionTakesNothingAwayOnAnUnreadableLicenceOrRepository(t *testing.T) {
	t.Run("data directory is not a directory", func(t *testing.T) {
		h := newHost(t, "olivares-business", false, currentRepo)
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		h.e.DataDir = file
		if err := edition(context.Background(), h.e); err == nil {
			t.Fatal("an unreadable licence location was read as no licence")
		}
		if len(h.calls) != 0 || !h.repoExists() {
			t.Errorf("calls %q, repository kept %v: nothing may change", h.calls, h.repoExists())
		}
	})
	t.Run("licence is a directory", func(t *testing.T) {
		h := newHost(t, "olivares-business", false, currentRepo)
		if err := os.Mkdir(filepath.Join(h.e.DataDir, "license.key"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := edition(context.Background(), h.e); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("err = %v, want a refusal of a licence that is not a regular file", err)
		}
		if len(h.calls) != 0 {
			t.Errorf("calls %q, want none", h.calls)
		}
	})
	t.Run("repository file is not a regular file", func(t *testing.T) {
		h := newHost(t, "olivares", true, "")
		if err := os.Mkdir(filepath.Join(h.e.RepoDir, entitled.RepoFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := edition(context.Background(), h.e); err == nil {
			t.Fatal("an unreadable repository was read as absent")
		}
		if len(h.calls) != 0 {
			t.Errorf("calls %q, want none", h.calls)
		}
	})
	t.Run("environment file is unreadable", func(t *testing.T) {
		h := newHost(t, "olivares-business", false, currentRepo)
		h.e.EnvFile = t.TempDir() // a directory: reading it fails with something other than "missing"
		if err := edition(context.Background(), h.e); err == nil {
			t.Fatal("an unreadable environment file was read as naming no licence")
		}
		if len(h.calls) != 0 || !h.repoExists() {
			t.Errorf("calls %q, repository kept %v: nothing may change", h.calls, h.repoExists())
		}
	})
}

// A host whose package database or service manager cannot be asked is not one to act on.
func TestEditionActsOnNothingItCouldNotAskAbout(t *testing.T) {
	boom := errors.New("cannot ask")
	for name, arm := range map[string]func(h *host){
		"community":          func(h *host) { h.e.Installed = func(_ context.Context, p string) (bool, error) { return false, boom } },
		"product unit state": func(h *host) { h.unitStateErr = boom },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, "olivares", true, currentRepo)
			arm(h)
			if err := edition(context.Background(), h.e); err == nil || !strings.Contains(err.Error(), "cannot ask") {
				t.Fatalf("err = %v, want the failure", err)
			}
			if len(h.calls) != 0 {
				t.Errorf("calls %q, want none", h.calls)
			}
		})
	}
	h := newHost(t, "olivares", true, currentRepo)
	h.unitStateErr = boom
	if err := update(context.Background(), h.e); err == nil || !strings.Contains(err.Error(), "cannot ask") {
		t.Fatalf("update err = %v, want the unit-state failure", err)
	}
	if got, want := h.calls, []string{"check"}; !slices.Equal(got, want) {
		t.Fatalf("update calls = %q, want only check before unit-state refusal", got)
	}
}

func TestEditionRefusesAHostThatHoldsBothEditionsOrNeither(t *testing.T) {
	for _, held := range []map[string]bool{{"olivares": true, "olivares-business": true}, {}} {
		h := newHost(t, "olivares", true, currentRepo)
		h.held = held
		if err := edition(context.Background(), h.e); err == nil {
			t.Errorf("held %v: no refusal", held)
		}
		if len(h.calls) != 0 {
			t.Errorf("held %v: calls %q, want none", held, h.calls)
		}
	}
}

// OLIVARES_LICENSE and OLIVARES_LICENSE_PATH outrank the data directory's file, so a host licensed that way has no
// license.key and still has a licence.
func TestEditionDoesNotReturnToCommunityWhileTheEnvironmentFileNamesALicence(t *testing.T) {
	for name, line := range map[string]string{
		"path":   "OLIVARES_LICENSE_PATH=/etc/olivares/licence.blob",
		"inline": "OLIVARES_LICENSE=\"blob\"",
	} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, "olivares-business", false, currentRepo)
			h.e.EnvFile = filepath.Join(t.TempDir(), "olivares.env")
			if err := os.WriteFile(h.e.EnvFile, []byte("OLIVARES_LOG=info\n"+line+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := edition(context.Background(), h.e); err != nil {
				t.Fatal(err)
			}
			if len(h.calls) != 0 || !h.repoExists() {
				t.Errorf("calls %q, repository kept %v: a licensed Business host was changed", h.calls, h.repoExists())
			}
		})
	}
	for name, text := range map[string]string{
		"empty value": "OLIVARES_LICENSE_PATH=\n",
		"empty quote": "OLIVARES_LICENSE=''\n",
		"commented":   "# OLIVARES_LICENSE=blob\n",
		"other key":   "OLIVARES_LICENSE_NOTE=blob\n",
	} {
		t.Run("names none: "+name, func(t *testing.T) {
			h := newHost(t, "olivares-business", false, currentRepo)
			h.e.EnvFile = filepath.Join(t.TempDir(), "olivares.env")
			if err := os.WriteFile(h.e.EnvFile, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := edition(context.Background(), h.e); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(h.calls, "swap olivares-business olivares") {
				t.Errorf("calls %q: a host with no licence stayed on Business", h.calls)
			}
		})
	}
}

// A start request that arrives while the unit runs is merged into the running job; the next pass reads the facts again.
func TestEditionActsOnALicenceThatChangedWhileASwapRan(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	removed := false
	h.onSwap = func(h *host) {
		if !removed {
			removed = true
			h.setLicence(t, false)
		}
	}
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if got, want := h.calls, []string{"offer olivares-business", "snapshot", "swap olivares olivares-business", "offer olivares", "snapshot", "swap olivares-business olivares"}; !slices.Equal(got, want) {
		t.Errorf("calls %q, want %q", got, want)
	}
	if !h.held["olivares"] || h.held["olivares-business"] || h.repoExists() {
		t.Errorf("host holds %v, repository kept %v: the run did not converge to the removed licence", h.held, h.repoExists())
	}
}

// The way to Business rests on the repository file the last refresh wrote; a licence installed while a swap back ran
// may be a different one, so it waits for the next refresh instead of reusing the old credential.
func TestEditionDoesNotSwapToBusinessOnAStaleRepositoryAfterALicenceWasInstalledDuringTheWayBack(t *testing.T) {
	h := newHost(t, "olivares-business", false, currentRepo)
	h.onSwap = func(h *host) { h.setLicence(t, true) }
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if got, want := h.calls, []string{"offer olivares", "snapshot", "swap olivares-business olivares"}; !slices.Equal(got, want) {
		t.Errorf("calls %q, want %q (the next refresh decides)", got, want)
	}
	if !h.repoExists() {
		t.Error("the repository file was removed although a licence is installed again")
	}
	if !strings.Contains(h.log.String(), "the next refresh decides") {
		t.Errorf("the log does not say why the step stopped: %q", h.log.String())
	}
}

func TestEditionStopsAfterAFewPassesOfASwapThatChangesNothing(t *testing.T) {
	// A package manager that reports success and leaves the host as it was makes every pass want the same swap.
	h := newHost(t, "olivares-business", false, currentRepo)
	h.e.Swap = func(_ context.Context, s entitled.Swap) error {
		h.calls = append(h.calls, "swap "+s.From+" "+s.To)
		return nil
	}
	err := edition(context.Background(), h.e)
	if err == nil || !strings.Contains(err.Error(), "did not settle") {
		t.Fatalf("err = %v, want the did-not-settle failure", err)
	}
	// Each pass offers, snapshots and swaps.
	if n := len(h.calls); n != 3*editionPasses {
		t.Errorf("%d offer/snapshot/swap actions, want %d (the bound)", n, 3*editionPasses)
	}
}

func TestEditionSaysWhatItDecidedAndNeverLogsTheCredential(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo+"password="+credential+"\n")
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"licence file true", "feature suite true", "olivares installed", "swap olivares for olivares-business"} {
		if !strings.Contains(h.log.String(), want) {
			t.Errorf("the log lacks %q: %q", want, h.log.String())
		}
	}
	if strings.Contains(h.log.String(), credential) {
		t.Error("the log carries the credential")
	}
	// A decision to change nothing is logged too: a licensed host that stays on Community has to say why.
	h = newHost(t, "olivares", true, securityOnlyRepo)
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.log.String(), "feature suite false") || !strings.Contains(h.log.String(), "keep the installed edition") {
		t.Errorf("the log does not say why nothing changed: %q", h.log.String())
	}
}

// run reaches the verb it was given, and no other.
func TestRunDispatchesEachVerbToItsStep(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	previous := liveEnv
	liveEnv = func() env { return h.e }
	t.Cleanup(func() { liveEnv = previous })
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"edition"}, nil, &stderr); code != 0 {
		t.Fatalf("run(edition) = %d: %s", code, stderr.String())
	}
	if !slices.Contains(h.calls, "swap olivares olivares-business") {
		t.Errorf("calls %q: the edition verb did not reach the edition step", h.calls)
	}
	if code := run(context.Background(), []string{"update"}, nil, &stderr); code != 0 || !slices.Contains(h.calls, "upgrade") {
		t.Errorf("run(update) = %d, calls %q: the update verb did not reach the update step (%s)", code, h.calls, stderr.String())
	}
	if code := run(context.Background(), []string{"rollback"}, nil, &stderr); code != 0 || !slices.Contains(h.calls, "rollback") {
		t.Errorf("run(rollback) = %d, calls %q: the rollback verb did not reach the rollback step (%s)", code, h.calls, stderr.String())
	}
	// refresh reaches refresh, which refuses outside a service invocation (no INVOCATION_ID in this environment).
	stderr.Reset()
	if code := run(context.Background(), []string{"refresh"}, nil, &stderr); code != 1 || !strings.Contains(stderr.String(), "INVOCATION_ID") {
		t.Errorf("run(refresh) = %d, %q: the refresh verb did not reach the refresh step", code, stderr.String())
	}
}

func TestUnitStateRecordedInSnapshotIsRestoredAcrossEditionUpdateRollbackAndErrorUnwind(t *testing.T) {
	type priorCase struct {
		name        string
		enabled     bool
		active      bool
		masked      string
		wantEnabled string
		wantActive  string
		wantEnable  bool
		wantStart   bool
		wantLog     string
	}
	priors := []priorCase{
		{
			name:        "enabled-active",
			enabled:     true,
			active:      true,
			wantEnabled: "enabled",
			wantActive:  "active",
			wantEnable:  true,
			wantStart:   true,
			wantLog:     "olivares.service: is-enabled=enabled, is-active=active (before: enabled/active)",
		},
		{
			name:        "enabled-inactive",
			enabled:     true,
			active:      false,
			wantEnabled: "enabled",
			wantActive:  "inactive",
			wantEnable:  true,
			wantStart:   false,
			wantLog:     "olivares.service: is-enabled=enabled, is-active=inactive (before: enabled/inactive)",
		},
		{
			name:        "disabled-active",
			enabled:     false,
			active:      true,
			wantEnabled: "disabled",
			wantActive:  "active",
			wantEnable:  false,
			wantStart:   true,
			wantLog:     "olivares.service: is-enabled=disabled, is-active=active (before: disabled/active)",
		},
		{
			name:        "masked",
			enabled:     false,
			active:      false,
			masked:      "masked",
			wantEnabled: "masked",
			wantActive:  "inactive",
			wantEnable:  false,
			wantStart:   false,
			wantLog:     "olivares.service: is-enabled=masked, is-active=inactive (before: masked/inactive)",
		},
	}

	armPrior := func(h *host, p priorCase) {
		h.enabled = p.enabled
		h.active = p.active
		h.masked = p.masked
		h.calls = nil
		h.log.Reset()
	}

	assertRestored := func(t *testing.T, h *host, p priorCase, expectEnableCall bool) {
		t.Helper()
		got := h.unitState()
		if got.Enabled != p.wantEnabled || got.Active != p.wantActive {
			t.Fatalf("final unit state = %+v, want %s/%s (calls=%q)", got, p.wantEnabled, p.wantActive, h.calls)
		}
		if slices.Contains(h.calls, "enable") != expectEnableCall {
			t.Fatalf("calls = %q: enable called = %t, want %t", h.calls, slices.Contains(h.calls, "enable"), expectEnableCall)
		}
		if slices.Contains(h.calls, "start") != p.wantStart {
			t.Fatalf("calls = %q: start called = %t, want %t", h.calls, slices.Contains(h.calls, "start"), p.wantStart)
		}
		if !strings.Contains(h.log.String(), p.wantLog) {
			t.Fatalf("log %q lacks %q", h.log.String(), p.wantLog)
		}
	}

	for _, p := range priors {
		// 1. Edition switch: incoming 1.0.0 package without end-of-transaction restoration (tx disables unit)
		// and incoming package with end-of-transaction restoration (tx preserves enablement).
		for _, preserves := range []bool{false, true} {
			mode := "tx-disables"
			if preserves {
				mode = "tx-preserves"
			}
			t.Run("edition/"+mode+"/"+p.name, func(t *testing.T) {
				h := newHost(t, "olivares", true, currentRepo)
				h.txPreservesEnablement = preserves
				armPrior(h, p)
				if err := edition(context.Background(), h.e); err != nil {
					t.Fatalf("edition = %v", err)
				}
				assertRestored(t, h, p, p.wantEnable && !preserves)
			})
		}

		// 2. Appliance update: both when upgrade disables and when upgrade preserves enablement.
		for _, txDisables := range []bool{true, false} {
			mode := "tx-preserves"
			if txDisables {
				mode = "tx-disables"
			}
			t.Run("update/"+mode+"/"+p.name, func(t *testing.T) {
				h := newHost(t, "olivares", true, currentRepo)
				h.txDisablesOnUpgrade = txDisables
				armPrior(h, p)
				if err := update(context.Background(), h.e); err != nil {
					t.Fatalf("update = %v", err)
				}
				assertRestored(t, h, p, p.wantEnable && txDisables)
			})
		}

		// 3. Rollback: take a real update point first, then arm the prior state and run Rollback.
		for _, txDisables := range []bool{true, false} {
			mode := "tx-preserves"
			if txDisables {
				mode = "tx-disables"
			}
			t.Run("rollback/"+mode+"/"+p.name, func(t *testing.T) {
				h := newHost(t, "olivares", true, currentRepo)
				if err := os.WriteFile(filepath.Join(h.e.DataDir, "marker"), []byte("before-update"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := update(context.Background(), h.e); err != nil {
					t.Fatalf("seed update for rollback = %v", err)
				}
				if err := os.WriteFile(filepath.Join(h.e.DataDir, "marker"), []byte("after-update"), 0o600); err != nil {
					t.Fatal(err)
				}
				h.txDisablesOnRollback = txDisables
				armPrior(h, p)
				if err := h.e.Rollback(context.Background()); err != nil {
					t.Fatalf("rollback = %v", err)
				}
				rollbackWant := p
				if p.masked == "" {
					rollbackWant.wantActive = "active"
					rollbackWant.wantStart = true
					if !p.active {
						beforeEnabled := "disabled"
						if p.enabled {
							beforeEnabled = "enabled"
						}
						rollbackWant.wantLog = "olivares.service: is-enabled=" + p.wantEnabled + ", is-active=active (before: " + beforeEnabled + "/inactive)"
					}
				}
				assertRestored(t, h, rollbackWant, p.wantEnable && txDisables)
				if got, err := os.ReadFile(filepath.Join(h.e.DataDir, "marker")); err != nil || string(got) != "before-update" {
					t.Fatalf("restored marker = %q, %v; want before-update", got, err)
				}
			})
		}

		// 4a. Error unwind inside Snapshot (btrfs snapshot failure after quiescing an active product).
		t.Run("error-unwind/snapshot/"+p.name, func(t *testing.T) {
			h := newHost(t, "olivares", true, currentRepo)
			h.btrfsSnapshotErr = errors.New("btrfs subvolume snapshot failed")
			armPrior(h, p)
			err := edition(context.Background(), h.e)
			if err == nil || !strings.Contains(err.Error(), "btrfs subvolume snapshot failed") {
				t.Fatalf("edition = %v, want snapshot failure", err)
			}
			assertRestored(t, h, p, false)
		})

		// 4b. Error unwind after a failed package swap (whose partial removal already disabled the unit).
		t.Run("error-unwind/failed-swap/"+p.name, func(t *testing.T) {
			h := newHost(t, "olivares", true, currentRepo)
			h.swapErr = errors.New("package transaction aborted")
			h.swapDisablesOnErr = true
			armPrior(h, p)
			err := edition(context.Background(), h.e)
			if err == nil || !strings.Contains(err.Error(), "package transaction aborted") {
				t.Fatalf("edition = %v, want swap failure", err)
			}
			assertRestored(t, h, p, p.wantEnable)
		})

		// 4c. Error unwind after a failed package upgrade.
		t.Run("error-unwind/failed-upgrade/"+p.name, func(t *testing.T) {
			h := newHost(t, "olivares", true, currentRepo)
			h.upgradeErr = errors.New("upgrade aborted")
			h.txDisablesOnUpgrade = true
			armPrior(h, p)
			err := update(context.Background(), h.e)
			if err == nil || !strings.Contains(err.Error(), "upgrade aborted") {
				t.Fatalf("update = %v, want upgrade failure", err)
			}
			assertRestored(t, h, p, p.wantEnable)
		})
	}

	// A canceled context during a swap still restores both enablement and activity with an uncanceled context.
	h := newHost(t, "olivares", true, currentRepo)
	h.enabled, h.active = true, true
	ctx, cancel := context.WithCancel(context.Background())
	h.onSwap = func(*host) { cancel() }
	if err := edition(ctx, h.e); err != nil {
		t.Fatal(err)
	}
	if h.enableCtxErr != nil || h.startCtxErr != nil {
		t.Fatalf("restore ran with canceled context: enable=%v start=%v", h.enableCtxErr, h.startCtxErr)
	}

	// An enable failure is reported and never swallowed.
	h = newHost(t, "olivares", true, currentRepo)
	h.enabled, h.active = true, true
	h.enableErr = errors.New("enable refused")
	if err := edition(context.Background(), h.e); err == nil || !strings.Contains(err.Error(), "enable refused") {
		t.Fatalf("err = %v, want enable failure reported", err)
	}
}

func TestRunTakesEditionAsAVerbAndNothingElse(t *testing.T) {
	var stderr bytes.Buffer
	for _, args := range [][]string{{}, {"status"}, {"edition", "x"}, {"refresh", "edition"}} {
		if code := run(context.Background(), args, nil, &stderr); code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
	}
	if !strings.Contains(stderr.String(), "edition") {
		t.Errorf("the usage does not name the edition verb: %q", stderr.String())
	}
}

// A refusal before anything was stopped is a designed outcome: run exits 75, which the edition unit lists in
// SuccessExitStatus=, so no failed unit is left, and the journal line says why and that no package changed.
func TestRunExitsDeferredWhenTheChannelDoesNotOfferTheEditionYet(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	h.active, h.notOffered = true, true
	previous := liveEnv
	liveEnv = func() env { return h.e }
	t.Cleanup(func() { liveEnv = previous })
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"edition"}, nil, &stderr); code != exitDeferred {
		t.Fatalf("run(edition) = %d, want %d: %s", code, exitDeferred, stderr.String())
	}
	if !strings.Contains(stderr.String(), "does not offer olivares-business") || !strings.Contains(stderr.String(), "no package was changed") {
		t.Fatalf("stderr %q: want the refusal and that no package changed", stderr.String())
	}
	h.notOffered = false
	h.swapErr = errors.New("transaction check error")
	stderr.Reset()
	if code := run(context.Background(), []string{"edition"}, nil, &stderr); code != 1 {
		t.Fatalf("run(edition) with a failed swap = %d, want 1: %s", code, stderr.String())
	}
}

// Only the outcomes that mean «ask again later» exit 75: the channel does not offer the edition yet, or offers it and dnf
// does not resolve the swap yet. Anything else that stops the question (the repository file fails its pins, dnf cannot
// run or read the channel's metadata, dnf exits with a status it never gives for an answer) is a failure: exit 1, a
// failed unit, and its cause in the journal line.
func TestRunExitsDeferredOnlyForTheDesignedRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		offerErr error
		want     int
		says     string
	}{
		{"dnf does not resolve the swap yet", fmt.Errorf("the channel offers olivares-business, and dnf does not resolve the swap: conflicts; %w", errSwapNotResolved), exitDeferred, "does not resolve the swap"},
		{"the repository file fails its pins", errors.New("olivares-entitled.repo: gpgcheck is off"), 1, "gpgcheck is off"},
		{"dnf cannot read the channel's metadata", errors.New("refresh the olivares-entitled-stable repository metadata: exit status 1"), 1, "repository metadata"},
		{"dnf cannot run", errors.New("fork/exec /usr/bin/dnf: permission denied"), 1, "permission denied"},
		{"dnf list exits with an unknown status", errors.New("list olivares-business in olivares-entitled-stable: exit status 3"), 1, "exit status 3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "olivares", true, currentRepo)
			h.active, h.offerErr = true, tc.offerErr
			previous := liveEnv
			liveEnv = func() env { return h.e }
			t.Cleanup(func() { liveEnv = previous })
			var stderr bytes.Buffer
			if code := run(context.Background(), []string{"edition"}, nil, &stderr); code != tc.want {
				t.Fatalf("run(edition) = %d, want %d: %s", code, tc.want, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.says) {
				t.Fatalf("stderr %q does not say the cause %q", stderr.String(), tc.says)
			}
			if tc.want == 1 && strings.Contains(stderr.String(), errDeferred.Error()) {
				t.Fatalf("a failure says it is deferred: %s", stderr.String())
			}
			for _, c := range h.calls {
				if c == "snapshot" || strings.HasPrefix(c, "swap") {
					t.Fatalf("the step went on after the question failed: %q", h.calls)
				}
			}
		})
	}
}

func TestUnitsTreatTheDeferredExitAsSuccess(t *testing.T) {
	for _, name := range []string{"olivares-edition.service", "olivares-entitled-repo.service"} {
		unit, err := os.ReadFile("../../layer/entitled/units/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(unit), fmt.Sprintf("\nSuccessExitStatus=%d\n", exitDeferred)) {
			t.Fatalf("%s does not list %d in SuccessExitStatus=", name, exitDeferred)
		}
	}
}

// Server 1.0.0's refresh turned the public repository off as soon as a licence was bound. A licensed host that still
// holds Community gets it back, and the journal says so; the entitled channel carries no Community package.
func TestEditionTurnsThePublicRepositoryOnForALicensedCommunityHostAndSaysSo(t *testing.T) {
	for _, tc := range []struct {
		name  string
		repo  string
		setup func(h *host)
	}{
		{"the channel does not offer Business yet", currentRepo, func(h *host) { h.notOffered = true }},
		{"the licence earns no feature suite", securityOnlyRepo, func(*host) {}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, "olivares", true, tc.repo)
			h.active = true
			h.writePublic(t, publicOff)
			tc.setup(h)
			_ = edition(context.Background(), h.e)
			if got := h.public(t); got != publicOn {
				t.Fatalf("public repository of a licensed Community host:\n%s", got)
			}
			if !strings.Contains(h.log.String(), "turned the public repository on") {
				t.Fatalf("the journal does not say the public repository was turned on: %q", h.log.String())
			}
			if !h.active || !h.held["olivares"] {
				t.Fatalf("active %t, holds %v", h.active, h.held)
			}
		})
	}
}

// Every change the edition step makes to a repository file is one journal line; a file it leaves alone says nothing.
func TestEditionSaysWhenItChangesARepositoryFile(t *testing.T) {
	h := newHost(t, "olivares", false, currentRepo)
	h.writePublic(t, publicOff)
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	log := h.log.String()
	for _, want := range []string{"removed olivares-entitled.repo (no licence is installed)", "turned the public repository on (no licence is installed"} {
		if !strings.Contains(log, want) {
			t.Errorf("log %q lacks %q", log, want)
		}
	}
	h.log.Reset()
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(h.log.String(), "turned") || strings.Contains(h.log.String(), "removed") {
		t.Fatalf("a run that changed nothing says it did: %q", h.log.String())
	}
}

// withChannel gives the host a public directory for the channel's state and a probe that answers err.
func (h *host) withChannel(t *testing.T, at time.Time, err *error) {
	t.Helper()
	if mkErr := os.MkdirAll(filepath.Join(h.e.DataDir, "public"), 0o755); mkErr != nil {
		t.Fatal(mkErr)
	}
	h.e.Now = func() time.Time { return at }
	h.e.ProbeChannel = func(context.Context) error {
		h.calls = append(h.calls, "probe")
		return *err
	}
}

// dnf skips an entitled channel it cannot read (skip_if_unavailable=1), so the host's other updates go on and dnf says
// only «Ignoring repositories». The edition step reads the channel itself: one it cannot read is recorded where the
// console and `olivares license status` read it, with since when and the one command, and the run refuses before it
// changes anything (exit 75, a designed outcome, not a failed unit). A channel read again clears the record.
func TestEditionSaysWhenTheEntitledChannelCannotBeRead(t *testing.T) {
	at := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	cases := []struct {
		name    string
		probe   error
		command string
	}{
		{"unreachable", errors.New("Curl error (28): Timeout was reached"), entitledrepo.RetryCommand},
		{"refused", fmt.Errorf("Status code: 403 for https://licenses.example.test/dnf/v1/ctx/…/entitled-stable/repodata/repomd.xml: %w", errChannelRefused), entitledrepo.WayBackCommand},
	}
	for _, tc := range cases {
		for _, held := range []string{"olivares", "olivares-business"} {
			t.Run(tc.name+"/"+held, func(t *testing.T) {
				h := newHost(t, held, true, currentRepo)
				h.active = true
				probe := tc.probe
				h.withChannel(t, at, &probe)
				if held == "olivares-business" {
					h.writePublic(t, publicOff)
				} else {
					h.writePublic(t, publicOn)
				}
				before := h.public(t)
				previous := liveEnv
				liveEnv = func() env { return h.e }
				t.Cleanup(func() { liveEnv = previous })
				var stderr bytes.Buffer
				if code := run(context.Background(), []string{"edition"}, nil, &stderr); code != exitDeferred {
					t.Fatalf("run(edition) = %d, want %d: %s", code, exitDeferred, stderr.String())
				}
				if got, want := h.calls, []string{"probe"}; !slices.Equal(got, want) {
					t.Fatalf("calls %q: want the probe alone, nothing changed", got)
				}
				if h.public(t) != before || !h.active || !h.held[held] {
					t.Fatal("an unreadable channel changed the host")
				}
				st, err := entitledrepo.ReadChannelState(h.e.DataDir)
				if err != nil || st == nil {
					t.Fatalf("no state recorded: %v", err)
				}
				if st.State != entitledrepo.ChannelUnreadable || !st.Since.Equal(at) || st.Command != tc.command {
					t.Fatalf("recorded %+v: want unreadable since %v with %q", st, at, tc.command)
				}
				for _, want := range []string{"cannot be read since " + at.Format(time.RFC3339), tc.command, "no package was changed"} {
					if !strings.Contains(stderr.String(), want) {
						t.Errorf("journal line %q does not say %q", stderr.String(), want)
					}
				}
				// Read again: the record goes and the step goes on.
				probe = nil
				h.calls = nil
				if err := edition(context.Background(), h.e); err != nil {
					t.Fatal(err)
				}
				if st, err := entitledrepo.ReadChannelState(h.e.DataDir); err != nil || st != nil {
					t.Fatalf("a channel read again left %+v, %v", st, err)
				}
				if len(h.calls) == 0 || h.calls[0] != "probe" {
					t.Fatalf("calls %q: want the probe first", h.calls)
				}
			})
		}
	}
}

// A channel this host could not ask is no outage: the unit fails, its journal line names the fault and what to run once
// it is put right, and the recorded state sends an administrator to the journals. Nobody is told that nothing needs doing.
func TestEditionSaysWhenThisHostCouldNotAskTheChannel(t *testing.T) {
	at := time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC)
	h := newHost(t, "olivares-business", true, currentRepo)
	probe := fmt.Errorf("%w: olivares-entitled.repo: gpgcheck is off", errChannelNotAsked)
	h.withChannel(t, at, &probe)
	h.writePublic(t, publicOff)
	previous := liveEnv
	liveEnv = func() env { return h.e }
	t.Cleanup(func() { liveEnv = previous })
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"edition"}, nil, &stderr); code != 1 {
		t.Fatalf("run(edition) = %d, want 1: %s", code, stderr.String())
	}
	st, err := entitledrepo.ReadChannelState(h.e.DataDir)
	if err != nil || st == nil {
		t.Fatalf("no state recorded: %v", err)
	}
	if st.State != entitledrepo.ChannelUnreadable || st.Action != entitledrepo.ChannelActionInspect || !st.Since.Equal(at) || !strings.Contains(st.Reason, "gpgcheck is off") {
		t.Fatalf("recorded %+v: want unreadable since %v, to inspect, with the fault", st, at)
	}
	for _, want := range []string{"cannot be read since " + at.Format(time.RFC3339), "gpgcheck is off", entitledrepo.RetryCommand} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("journal line %q does not say %q", stderr.String(), want)
		}
	}
	for _, line := range []string{stderr.String(), st.Then} {
		if strings.Contains(line, entitledrepo.RetryThen) || strings.Contains(line, errDeferred.Error()) {
			t.Errorf("a fault of this host reads as an outage: %q", line)
		}
	}
}

// A licensed host that still holds Community gets the public repository back also while the channel cannot be read: its
// own updates come from there. The run still waits (exit 75) and swaps nothing; a public repository that cannot be turned
// on fails the unit, and so does a channel this host could not ask, such as one whose repository file fails its pins.
func TestEditionReturnsACommunityHostItsUpdateRouteWhileTheChannelCannotBeRead(t *testing.T) {
	const twoEnabled = "[olivares]\nenabled=0\nenabled=1\n"
	down := errors.New("Curl error (6): Could not resolve hostname")
	pins := fmt.Errorf("%w: olivares-entitled.repo names another key", errChannelNotAsked)
	for _, tc := range []struct {
		name, held, public, want string
		probe                    error
		code                     int
	}{
		{"Community", "olivares", publicOff, publicOn, down, exitDeferred},
		{"Business", "olivares-business", publicOff, publicOff, down, exitDeferred},
		{"a public repository it cannot turn on", "olivares", twoEnabled, twoEnabled, down, 1},
		{"Community, a repository file that fails its pins", "olivares", publicOff, publicOn, pins, 1},
		{"Business, a repository file that fails its pins", "olivares-business", publicOff, publicOff, pins, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, tc.held, true, currentRepo)
			h.active = true
			probe := tc.probe
			h.withChannel(t, time.Date(2026, 12, 11, 6, 0, 0, 0, time.UTC), &probe)
			h.writePublic(t, tc.public)
			previous := liveEnv
			liveEnv = func() env { return h.e }
			t.Cleanup(func() { liveEnv = previous })
			var stderr bytes.Buffer
			if code := run(context.Background(), []string{"edition"}, nil, &stderr); code != tc.code {
				t.Fatalf("run(edition) = %d, want %d: %s", code, tc.code, stderr.String())
			}
			if got := h.public(t); got != tc.want {
				t.Fatalf("public repository:\n%s\nwant:\n%s", got, tc.want)
			}
			if !slices.Equal(h.calls, []string{"probe"}) || !h.held[tc.held] || !h.active {
				t.Fatalf("calls %q, holds %v: an unreadable channel changed the host", h.calls, h.held)
			}
		})
	}
}

// The edition step runs after a refresh that did not reach the licensing service. A channel it reads with the credential
// the host has ends an unreadable state, not the one that says the credential was not renewed: only a refresh that
// renews it does.
func TestEditionKeepsSayingTheCredentialWasNotRenewedWhileTheChannelStillReads(t *testing.T) {
	for state, kept := range map[string]bool{entitledrepo.ChannelNotRenewed: true, entitledrepo.ChannelUnreadable: false} {
		t.Run(state, func(t *testing.T) {
			h := newHost(t, "olivares-business", true, currentRepo)
			probe := error(nil)
			h.withChannel(t, time.Now(), &probe)
			if _, err := entitledrepo.RecordChannelState(h.e.DataDir, entitledrepo.ChannelState{State: state}, time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := edition(context.Background(), h.e); err != nil {
				t.Fatal(err)
			}
			st, err := entitledrepo.ReadChannelState(h.e.DataDir)
			if err != nil || (st != nil) != kept {
				t.Fatalf("recorded %+v, %v: want kept %t", st, err, kept)
			}
		})
	}
}

// Without a licence there is no channel to read: the step does not probe it and clears a state left from when there
// was one, so the console does not report a channel the host no longer has.
func TestEditionWithoutALicenceNeitherProbesNorKeepsAChannelState(t *testing.T) {
	h := newHost(t, "olivares", false, "")
	probe := error(nil)
	h.withChannel(t, time.Now(), &probe)
	if _, err := entitledrepo.RecordChannelState(h.e.DataDir, entitledrepo.ChannelState{State: entitledrepo.ChannelNotRenewed}, time.Now()); err != nil {
		t.Fatal(err)
	}
	h.writePublic(t, publicOn)
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(h.calls, "probe") {
		t.Fatalf("calls %q: the channel was probed without a licence", h.calls)
	}
	if st, err := entitledrepo.ReadChannelState(h.e.DataDir); err != nil || st != nil {
		t.Fatalf("the state stayed without a licence: %+v, %v", st, err)
	}
}

// startSwitch leaves the status that Settings › Edition writes before it rings license.changed.
func startSwitch(t *testing.T, dataDir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dataDir, activation.PublicSubdir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := activation.WriteEditionSwitchStatus(dataDir, activation.EditionSwitchStatus{
		Phase: activation.SwitchPhaseChecking, Edition: "engineer", UpdatedAt: time.Now().Add(-time.Hour).UTC(),
		Message: "Switching Olivares AI Server to Olivares AI Engineer...",
	}); err != nil {
		t.Fatal(err)
	}
}

// runOn runs one verb of the command on the host e, as its unit does, and returns the exit status and the journal line.
func runOn(t *testing.T, e env, verb string) (int, string) {
	t.Helper()
	previous := liveEnv
	liveEnv = func() env { return e }
	defer func() { liveEnv = previous }()
	var stderr bytes.Buffer
	return run(context.Background(), []string{verb}, nil, &stderr), stderr.String()
}

// The console writes that a switch started and reads its status until it finds an end; on a package install the package
// switcher writes that end, on a server the edition step does. Without it the console said "Switching this server..." for
// as long as the server stayed on Community, kept the key field closed and offered no command. A switch that stopped
// says why and nothing else: the journal line's advice names another command than the one the console offers.
func TestEditionEndsTheSwitchTheConsoleStarted(t *testing.T) {
	const channel = "https://licenses.example.test/dnf/v1/ctx/" + ctxID + "/entitled-stable/repodata/repomd.xml"
	down := errors.New("Curl error (7): Could not connect to server for " + channel)
	for _, tc := range []struct {
		name        string
		held        string
		unlicensed  bool
		probe       error
		set         func(h *host)
		exit        int
		phase, code string
		says        string
	}{
		{name: "the swap was made", held: "olivares", phase: activation.SwitchPhaseDone},
		{name: "Business was there already", held: "olivares-business", phase: activation.SwitchPhaseDone},
		{name: "Business runs and its channel is down", held: "olivares-business", probe: down, exit: exitDeferred, phase: activation.SwitchPhaseDone},
		{name: "the channel is down", held: "olivares", probe: down, exit: exitDeferred,
			phase: activation.SwitchPhaseFailed, code: activation.SwitchErrNetworkUnreachable,
			says: "Curl error (7): Could not connect to server for https://licenses.example.test/dnf/v1/ctx/…/entitled-stable/repodata/repomd.xml"},
		{name: "the channel refuses the credential", held: "olivares", exit: exitDeferred,
			probe: fmt.Errorf("Failed to download metadata: Status code: 403 for %s: %w", channel, errChannelRefused),
			phase: activation.SwitchPhaseFailed, code: activation.SwitchErrChannelCredentialInvalid,
			says: "Failed to download metadata: Status code: 403 for https://licenses.example.test/dnf/v1/ctx/…/entitled-stable/repodata/repomd.xml: the channel refused the credential"},
		{name: "the channel could not be asked", held: "olivares", exit: 1,
			probe: fmt.Errorf("%w: olivares-entitled.repo: gpgcheck is off", errChannelNotAsked),
			phase: activation.SwitchPhaseFailed, code: activation.SwitchErrPackageSwapFailed,
			says: "the channel was not asked: olivares-entitled.repo: gpgcheck is off"},
		{name: "Business is not offered yet", held: "olivares", exit: exitDeferred,
			set:   func(h *host) { h.notOffered = true },
			phase: activation.SwitchPhaseFailed, code: activation.SwitchErrPaidPackageOlder,
			says: "The channel does not offer olivares-business yet. Nothing was changed."},
		{name: "dnf does not resolve the swap", held: "olivares", exit: exitDeferred,
			set: func(h *host) {
				h.offerErr = fmt.Errorf("dnf does not resolve the swap: Problem: conflicting requests: %w", errSwapNotResolved)
			},
			phase: activation.SwitchPhaseFailed, code: activation.SwitchErrPackageSwapFailed,
			says: "ask the channel for olivares-business: dnf does not resolve the swap: Problem: conflicting requests: " +
				errSwapNotResolved.Error() + "; " + errDeferred.Error()},
		{name: "dnf cannot read what the swap reads", held: "olivares", exit: 1,
			set:   func(h *host) { h.offerErr = down },
			phase: activation.SwitchPhaseFailed, code: activation.SwitchErrNetworkUnreachable,
			says: "ask the channel for olivares-business: Curl error (7): Could not connect to server for https://licenses.example.test/dnf/v1/ctx/…/entitled-stable/repodata/repomd.xml"},
		{name: "the swap failed", held: "olivares", exit: 1,
			set:   func(h *host) { h.swapErr = errors.New("exit status 1") },
			phase: activation.SwitchPhaseFailed, code: activation.SwitchErrPackageSwapFailed,
			says: "swap olivares for olivares-business: exit status 1"},
		// The ring of a license that arrives while the step runs is merged into this run, which read no license.
		{name: "the license arrived during the run", held: "olivares", unlicensed: true,
			set: func(h *host) {
				installed := h.e.Installed
				h.e.Installed = func(ctx context.Context, pkg string) (bool, error) {
					h.setLicence(t, true)
					return installed(ctx, pkg)
				}
			},
			phase: activation.SwitchPhaseFailed, code: activation.SwitchErrPackageSwapFailed,
			says: "olivares-edition.service ended and changed no package"},
		{name: "the license is gone", held: "olivares-business", unlicensed: true, phase: activation.SwitchPhaseIdle},
		{name: "the license is gone and the way back failed", held: "olivares-business", unlicensed: true, exit: 1,
			set: func(h *host) { h.offerErr = down }, phase: activation.SwitchPhaseIdle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, tc.held, !tc.unlicensed, currentRepo)
			h.active = true
			h.writePublic(t, publicOn)
			h.withChannel(t, time.Now(), &tc.probe)
			if tc.set != nil {
				tc.set(h)
			}
			startSwitch(t, h.e.DataDir)
			started := time.Now()
			code, line := runOn(t, h.e, "edition")
			if code != tc.exit {
				t.Fatalf("run(edition) = %d, want %d: %s", code, tc.exit, line)
			}
			to := "engineer" // the edition the console named
			if tc.phase == activation.SwitchPhaseIdle {
				to = ""
			}
			st := activation.ReadEditionSwitchStatus(h.e.DataDir)
			if st == nil || st.Phase != tc.phase || st.ErrorCode != tc.code || st.Edition != to || st.UpdatedAt.Before(started) {
				t.Fatalf("status %+v: want %s %q of edition %q, written by this run", st, tc.phase, tc.code, to)
			}
			if tc.phase == activation.SwitchPhaseFailed && st.Message != tc.says {
				t.Errorf("message %q\nwant    %q", st.Message, tc.says)
			}
		})
	}
}

// A server whose console started no switch has no status, and gets none: the page would show it for a switch.
func TestEditionLeavesNoSwitchStatusOnAServerWhoseConsoleStartedNone(t *testing.T) {
	h := newHost(t, "olivares", true, currentRepo)
	probe := error(nil)
	h.withChannel(t, time.Now(), &probe)
	h.writePublic(t, publicOn)
	if code, line := runOn(t, h.e, "edition"); code != 0 {
		t.Fatalf("run(edition) = %d: %s", code, line)
	}
	if _, err := os.Lstat(filepath.Join(h.e.DataDir, activation.PublicSubdir, activation.EditionSwitchStatusFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the edition step left a switch status: %v", err)
	}
}

// One mechanism in the product: the edition step never runs a blanket `enterprise disable` over operator-enabled
// add-ons. If the manifest carries an add-on an operator turned on, it refuses BEFORE swapping olivares-business away
// and names the exact disable command; if it holds only licensed defaults (including Business 1.0.0's legacy manifest),
// it swaps to Community and lets Community's own start turn them off.
func TestEditionSwapBackRefusesOperatorsAddonWithoutDisablingIt(t *testing.T) {
	h := newHost(t, "olivares-business", false, currentRepo)
	h.active = true
	manifest := `{"version":"olivares.enterprise.activation.v1","preset":"reporting","updated_by":"root","entries":[{"addon":"reporting","env":"OLIVARES_REPORTING_CONFIG","value":"/var/lib/olivares/enterprise-activation.d/reporting.json","state":"active"}]}`
	if err := os.WriteFile(filepath.Join(h.e.DataDir, "enterprise-activation.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	err := edition(context.Background(), h.e)
	if err == nil {
		t.Fatalf("edition swapped Business away despite an operator-enabled add-on (calls: %q)", h.calls)
	}
	if !strings.Contains(err.Error(), "reporting") || !strings.Contains(err.Error(), "enterprise disable reporting") {
		t.Fatalf("refusal %q must name reporting and its disable command", err)
	}
	if slices.Contains(h.calls, "snapshot") || slices.Contains(h.calls, "swap olivares-business olivares") {
		t.Fatalf("edition stopped or swapped despite operator add-on: calls=%q", h.calls)
	}
	if !h.held["olivares-business"] || !h.active {
		t.Fatalf("Business must remain installed and running: held=%v active=%t", h.held, h.active)
	}
}
