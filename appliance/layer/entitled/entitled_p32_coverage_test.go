// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package entitled

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEditionSwapAndFeatureSuiteP32(t *testing.T) {
	t.Parallel()

	repoWithFeature := []byte("[olivares-entitled-security]\nname=Security\n[olivares-entitled-stable]\nname=Feature\n")
	if !HasFeatureSuite(repoWithFeature) {
		t.Fatal("HasFeatureSuite returned false for repo containing exact feature section header")
	}

	nonMatching := [][]byte{
		nil,
		[]byte("# [olivares-entitled-stable]\n"),
		[]byte("[olivares-entitled-stable-extra]\n"),
		[]byte(" [olivares-entitled-stable]\n"),
		[]byte("[olivares-entitled-security]\n"),
	}
	for i, sample := range nonMatching {
		if HasFeatureSuite(sample) {
			t.Fatalf("case %d: HasFeatureSuite unexpectedly matched %q", i, string(sample))
		}
	}

	swap, ok, err := Wanted(true, true, true, false)
	if err != nil || !ok || swap != (Swap{From: CommunityPackage, To: BusinessPackage}) {
		t.Fatalf("Wanted(licensed, feature, community) = (%+v, %v, %v)", swap, ok, err)
	}

	swap, ok, err = Wanted(false, false, false, true)
	if err != nil || !ok || swap != (Swap{From: BusinessPackage, To: CommunityPackage}) {
		t.Fatalf("Wanted(unlicensed, business) = (%+v, %v, %v)", swap, ok, err)
	}

	if swap, ok, err := Wanted(true, false, true, false); err != nil || ok || swap != (Swap{}) {
		t.Fatalf("Wanted(licensed, no-feature, community) = (%+v, %v, %v), want no-op", swap, ok, err)
	}
	if swap, ok, err := Wanted(true, true, false, true); err != nil || ok || swap != (Swap{}) {
		t.Fatalf("Wanted(licensed, feature, business) = (%+v, %v, %v), want no-op", swap, ok, err)
	}

	if _, _, err := Wanted(true, true, true, true); err == nil {
		t.Fatal("Wanted(both installed) returned nil error")
	}
	if _, _, err := Wanted(false, false, false, false); err == nil {
		t.Fatal("Wanted(neither installed) returned nil error")
	}
}

func TestSetPublicRepoToggleAndErrorsP32(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw  string
		on   bool
		want bool
	}{
		{"1", true, true},
		{"YES", true, true},
		{"True", true, true},
		{"on", true, true},
		{"0", false, true},
		{"No", false, true},
		{"FALSE", false, true},
		{"off", false, true},
		{"maybe", false, false},
		{"", false, false},
	} {
		on, ok := enabledValue(tc.raw)
		if on != tc.on || ok != tc.want {
			t.Fatalf("enabledValue(%q) = (%v, %v), want (%v, %v)", tc.raw, on, ok, tc.on, tc.want)
		}
	}

	dir := t.TempDir()
	changed, err := SetPublic(dir, false)
	if err != nil || changed {
		t.Fatalf("SetPublic(missing file) = (%v, %v), want (false, nil)", changed, err)
	}

	repoPath := filepath.Join(dir, PublicRepoFile)
	initial := "[olivares]\nname=Olivares\nenabled = \"yes\" \ngpgcheck=1\n"
	if err := os.WriteFile(repoPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("write public repo: %v", err)
	}

	changed, err = SetPublic(dir, true)
	if err != nil || changed {
		t.Fatalf("SetPublic(already enabled) = (%v, %v), want (false, nil)", changed, err)
	}

	changed, err = SetPublic(dir, false)
	if err != nil || !changed {
		t.Fatalf("SetPublic(disable) = (%v, %v), want (true, nil)", changed, err)
	}
	after, err := os.ReadFile(repoPath)
	if err != nil {
		t.Fatalf("read updated public repo: %v", err)
	}
	if !strings.Contains(string(after), "\nenabled=0\n") {
		t.Fatalf("expected enabled=0 in %q", string(after))
	}

	changed, err = SetPublic(dir, true)
	if err != nil || !changed {
		t.Fatalf("SetPublic(re-enable) = (%v, %v), want (true, nil)", changed, err)
	}
	afterEnable, err := os.ReadFile(repoPath)
	if err != nil {
		t.Fatalf("read re-enabled public repo: %v", err)
	}
	if !strings.Contains(string(afterEnable), "\nenabled=1\n") {
		t.Fatalf("expected enabled=1 in %q", string(afterEnable))
	}

	// Duplicate enabled lines and invalid values must be refused unchanged.
	if err := os.WriteFile(repoPath, []byte("[olivares]\nenabled=1\n  enabled=0\n"), 0o644); err != nil {
		t.Fatalf("write duplicate enabled: %v", err)
	}
	if _, err := SetPublic(dir, false); err == nil {
		t.Fatal("SetPublic accepted duplicate enabled lines")
	}

	if err := os.WriteFile(repoPath, []byte("[olivares]\nenabled=invalid\n"), 0o644); err != nil {
		t.Fatalf("write invalid enabled: %v", err)
	}
	if _, err := SetPublic(dir, false); err == nil {
		t.Fatal("SetPublic accepted invalid enabled value")
	}

	if _, err := Origin("http://license.example.com"); err == nil {
		t.Fatal("Origin accepted plain http URL")
	}
	if _, err := Origin("https://license.example.com/path"); err == nil {
		t.Fatal("Origin accepted URL carrying a path")
	}
	if got, err := Origin("https://license.example.com/"); err != nil || got != "https://license.example.com" {
		t.Fatalf("Origin(https) = (%q, %v)", got, err)
	}
}

func TestUnitStatePredicatesAndLogP32(t *testing.T) {
	t.Parallel()

	if !(UnitState{Enabled: "enabled"}).WasEnabled() {
		t.Fatal("WasEnabled should be true for enabled")
	}
	if (UnitState{Enabled: "disabled"}).WasEnabled() {
		t.Fatal("WasEnabled should be false for disabled")
	}
	if !(UnitState{Enabled: "masked"}).IsMasked() || !(UnitState{Enabled: "masked-runtime"}).IsMasked() {
		t.Fatal("IsMasked should be true for masked and masked-runtime")
	}
	for _, st := range []string{"active", "activating", "reloading"} {
		if !(UnitState{Active: st}).WasActive() {
			t.Fatalf("WasActive should be true for %q", st)
		}
	}
	if (UnitState{Active: "inactive"}).WasActive() {
		t.Fatal("WasActive should be false for inactive")
	}
	if !isRunningActiveState("active") || !isRunningActiveState("reloading") || isRunningActiveState("activating") {
		t.Fatal("isRunningActiveState returned unexpected result")
	}

	var buf bytes.Buffer
	v := DataVolume{Log: &buf}
	v.logRestoredUnitState(UnitState{Enabled: "enabled", Active: "active"}, UnitState{Enabled: "masked", Active: "inactive"}, true)
	if !strings.Contains(buf.String(), "masked unit was not enabled or started") {
		t.Fatalf("expected masked log note, got %q", buf.String())
	}
	buf.Reset()
	v.logRestoredUnitState(UnitState{Enabled: "enabled", Active: "active"}, UnitState{Enabled: "enabled", Active: "active"}, true)
	if !strings.Contains(buf.String(), "is-enabled=enabled, is-active=active") {
		t.Fatalf("unexpected normal log line: %q", buf.String())
	}

	var nilSnap *DataSnapshot
	if err := nilSnap.Close(); err != nil {
		t.Fatalf("nil DataSnapshot.Close() = %v", err)
	}
	if err := nilSnap.Restart(context.Background()); err != nil {
		t.Fatalf("nil DataSnapshot.Restart() = %v", err)
	}
	snap := &DataSnapshot{Path: "/var/lib/olivares-snapshots/abc"}
	if got := snap.PackageDir(); got != "/var/lib/olivares-snapshots/abc.package" {
		t.Fatalf("PackageDir() = %q", got)
	}

	live := LiveDataVolume(nil)
	if live.DataDir != "/var/lib/olivares" || live.SnapshotsDir != "/var/lib/olivares-snapshots" || !live.Relabel {
		t.Fatalf("unexpected LiveDataVolume: %+v", live)
	}
}

func TestDataVolumeBeforeValidationAndGuardsP32(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if _, err := (DataVolume{}).Before(ctx); err == nil {
		t.Fatal("Before on zero DataVolume should fail")
	}
	if _, err := (DataVolume{}).ReadUnitState(ctx); err == nil {
		t.Fatal("ReadUnitState without callback should fail")
	}

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	snapsDir := filepath.Join(root, "snapshots")
	reqPath := filepath.Join(root, "upgrade-snapshot")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.Mkdir(snapsDir, 0o700); err != nil {
		t.Fatalf("mkdir snapshots: %v", err)
	}

	stopped := false
	v := DataVolume{
		DataDir:       dataDir,
		SnapshotsDir:  snapsDir,
		RequestPath:   reqPath,
		Run:           func(context.Context, []string, int64) ([]byte, error) { return nil, nil },
		UnitState:     func(context.Context) (UnitState, error) { return UnitState{Enabled: "enabled", Active: "active"}, nil },
		StopProduct:   func(context.Context) error { stopped = true; return nil },
		EnableProduct: func(context.Context) error { return nil },
		StartProduct:  func(context.Context) error { return nil },
		Statfs:        func(string) (uint64, uint64, error) { return 100, 5, nil }, // 95% full
	}

	if _, err := v.Before(ctx); err == nil || !strings.Contains(err.Error(), "95% full") {
		t.Fatalf("Before at 95%% capacity = %v, want 95%% full error", err)
	}
	if stopped {
		t.Fatal("capacity refusal must happen before stopping the product")
	}

	// Zero-sized filesystem refusal.
	v.Statfs = func(string) (uint64, uint64, error) { return 0, 0, nil }
	if _, err := v.Before(ctx); err == nil || !strings.Contains(err.Error(), "zero-sized") {
		t.Fatalf("Before with zero blocks = %v, want zero-sized error", err)
	}

	// Rollback-in-progress marker refuses Before.
	v.Statfs = func(string) (uint64, uint64, error) { return 1000, 500, nil }
	if err := v.markRollback(filepath.Join(snapsDir, "00000000000000000000000000000001")); err != nil {
		t.Fatalf("markRollback: %v", err)
	}
	if _, err := v.Before(ctx); err == nil || !strings.Contains(err.Error(), "rollback is in progress") {
		t.Fatalf("Before during rollback = %v, want rollback-in-progress error", err)
	}
	if err := v.unmarkRollback(); err != nil {
		t.Fatalf("unmarkRollback: %v", err)
	}
}

func TestDataVolumeRollbackAndRestoreUnitStateP32(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if err := (DataVolume{}).Rollback(ctx); err == nil {
		t.Fatal("Rollback on zero DataVolume should fail")
	}

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	snapsDir := filepath.Join(root, "snapshots")
	reqPath := filepath.Join(root, "upgrade-snapshot")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	if err := os.Mkdir(snapsDir, 0o700); err != nil {
		t.Fatalf("mkdir snapshots: %v", err)
	}

	var calls []string
	stateSeq := []UnitState{
		{Enabled: "disabled", Active: "inactive"}, // before restore
		{Enabled: "enabled", Active: "active"},    // after restore
	}
	stateIdx := 0
	v := DataVolume{
		DataDir:      dataDir,
		SnapshotsDir: snapsDir,
		RequestPath:  reqPath,
		Run:          func(context.Context, []string, int64) ([]byte, error) { return nil, nil },
		UnitState: func(context.Context) (UnitState, error) {
			st := stateSeq[min(stateIdx, len(stateSeq)-1)]
			stateIdx++
			return st, nil
		},
		StopProduct:     func(context.Context) error { calls = append(calls, "stop"); return nil },
		EnableProduct:   func(context.Context) error { calls = append(calls, "enable"); return nil },
		StartProduct:    func(context.Context) error { calls = append(calls, "start"); return nil },
		VerifyPackages:  func(context.Context, []string) error { return nil },
		InstallPackages: func(context.Context, []string) error { return nil },
	}

	// No snapshot request yet -> Rollback refuses before stopping.
	if err := v.Rollback(ctx); err == nil || !strings.Contains(err.Error(), "nothing was stopped") {
		t.Fatalf("Rollback without request = %v", err)
	}

	// RestoreUnitState enables and starts when prior was enabled/active and current is disabled/inactive.
	if err := v.restoreUnitState(ctx, UnitState{Enabled: "enabled", Active: "active"}, false); err != nil {
		t.Fatalf("restoreUnitState = %v", err)
	}
	if strings.Join(calls, ",") != "enable,start" {
		t.Fatalf("restoreUnitState calls = %v, want [enable start]", calls)
	}

	// Mismatch when unit stays inactive after start must return an error.
	v.UnitState = func(context.Context) (UnitState, error) {
		return UnitState{Enabled: "enabled", Active: "failed"}, nil
	}
	if err := v.restoreUnitState(ctx, UnitState{Enabled: "enabled", Active: "active"}, false); err == nil || !strings.Contains(err.Error(), "is-active=failed") {
		t.Fatalf("restoreUnitState mismatch = %v", err)
	}

	// VerifyPackages error propagates from rollbackInputs.
	digest := "000000000000000000000000000000ab"
	if err := publishSnapshotRequest(reqPath, digest); err != nil {
		t.Fatalf("publishSnapshotRequest: %v", err)
	}
	pointDir := filepath.Join(snapsDir, digest)
	if err := os.Mkdir(pointDir, 0o700); err != nil {
		t.Fatalf("mkdir point: %v", err)
	}
	pkgDir := pointDir + packageSuffix
	if err := os.Mkdir(pkgDir, 0o700); err != nil {
		t.Fatalf("mkdir pkgDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "olivares-1.0.rpm"), []byte("rpm"), 0o600); err != nil {
		t.Fatalf("write rpm: %v", err)
	}
	verifyErr := errors.New("signature check failed")
	v.VerifyPackages = func(context.Context, []string) error { return verifyErr }
	if _, _, err := v.rollbackInputs(ctx); !errors.Is(err, verifyErr) {
		t.Fatalf("rollbackInputs with failing VerifyPackages = %v, want %v", err, verifyErr)
	}
}
