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
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUnitStateHelpers_CoverageTable(t *testing.T) {
	for _, tc := range []struct {
		name        string
		state       UnitState
		wantEnabled bool
		wantMasked  bool
		wantActive  bool
	}{
		{"enabled and active", UnitState{Enabled: "enabled", Active: "active"}, true, false, true},
		{"enabled and activating", UnitState{Enabled: "enabled", Active: "activating"}, true, false, true},
		{"enabled and reloading", UnitState{Enabled: "enabled", Active: "reloading"}, true, false, true},
		{"disabled and inactive", UnitState{Enabled: "disabled", Active: "inactive"}, false, false, false},
		{"static and failed", UnitState{Enabled: "static", Active: "failed"}, false, false, false},
		{"masked persistently", UnitState{Enabled: "masked", Active: "inactive"}, false, true, false},
		{"masked runtime", UnitState{Enabled: "masked-runtime", Active: "inactive"}, false, true, false},
		{"enabled-runtime is not persistent", UnitState{Enabled: "enabled-runtime", Active: "deactivating"}, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.state.WasEnabled(); got != tc.wantEnabled {
				t.Errorf("WasEnabled() = %v, want %v", got, tc.wantEnabled)
			}
			if got := tc.state.IsMasked(); got != tc.wantMasked {
				t.Errorf("IsMasked() = %v, want %v", got, tc.wantMasked)
			}
			if got := tc.state.WasActive(); got != tc.wantActive {
				t.Errorf("WasActive() = %v, want %v", got, tc.wantActive)
			}
		})
	}

	for _, tc := range []struct {
		active string
		want   bool
	}{
		{"active", true},
		{"reloading", true},
		{"activating", false},
		{"inactive", false},
		{"failed", false},
		{"", false},
	} {
		if got := isRunningActiveState(tc.active); got != tc.want {
			t.Errorf("isRunningActiveState(%q) = %v, want %v", tc.active, got, tc.want)
		}
	}
}

func TestDataSnapshotAndLiveVolume_CoverageDefaultsAndGuards(t *testing.T) {
	var nilSnap *DataSnapshot
	if err := nilSnap.Close(); err != nil {
		t.Fatalf("nil DataSnapshot.Close() = %v", err)
	}
	if err := nilSnap.Restart(context.Background()); err != nil {
		t.Fatalf("nil DataSnapshot.Restart() = %v", err)
	}

	calls := 0
	snap := &DataSnapshot{
		Digest: "0123456789abcdef0123456789abcdef",
		Path:   "/var/lib/olivares-snapshots/0123456789abcdef0123456789abcdef",
		restore: func(context.Context) error {
			calls++
			return nil
		},
	}
	if got, want := snap.PackageDir(), snap.Path+packageSuffix; got != want {
		t.Fatalf("PackageDir() = %q, want %q", got, want)
	}
	if err := snap.Restart(context.Background()); err != nil {
		t.Fatalf("first Restart failed: %v", err)
	}
	if err := snap.Restart(context.Background()); err != nil {
		t.Fatalf("second Restart failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("restore invoked %d times across repeated Restart calls, want 1", calls)
	}

	dummyRun := func(context.Context, []string, int64) ([]byte, error) { return nil, nil }
	live := LiveDataVolume(dummyRun)
	if live.DataDir != "/var/lib/olivares" || live.SnapshotsDir != "/var/lib/olivares-snapshots" ||
		live.RequestPath != "/var/lib/olivares-package/upgrade-snapshot" || !live.Relabel || live.LockWait != 30*time.Minute {
		t.Fatalf("LiveDataVolume defaults unexpected: %+v", live)
	}

	// Missing required fields refuse cleanly before touching the filesystem.
	if _, err := (DataVolume{}).Before(context.Background()); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("empty Before = %v, want unavailable error", err)
	}
	if err := (DataVolume{}).Rollback(context.Background()); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("empty Rollback = %v, want unavailable error", err)
	}
	if _, err := (DataVolume{}).ReadUnitState(context.Background()); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("nil ReadUnitState = %v, want unavailable error", err)
	}
}

func TestDataVolume_PrepareSnapshotsDirPruneAndPublishRequest(t *testing.T) {
	t.Run("prepareSnapshotsDir rejects symlinks, non-directories, and writable modes", func(t *testing.T) {
		base := t.TempDir()

		realDir := filepath.Join(base, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		symDir := filepath.Join(base, "symlink")
		if err := os.Symlink(realDir, symDir); err != nil {
			t.Fatal(err)
		}
		regularFile := filepath.Join(base, "file")
		if err := os.WriteFile(regularFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		looseDir := filepath.Join(base, "loose")
		if err := os.Mkdir(looseDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(looseDir, 0o775); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name string
			path string
		}{
			{"symlink", symDir},
			{"regular file", regularFile},
			{"group writable directory", looseDir},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := (DataVolume{SnapshotsDir: tc.path}).prepareSnapshotsDir()
				if err == nil || !strings.Contains(err.Error(), "not a private real directory") {
					t.Fatalf("prepareSnapshotsDir(%s) = %v, want private directory refusal", tc.path, err)
				}
			})
		}

		fresh := filepath.Join(base, "fresh")
		if err := (DataVolume{SnapshotsDir: fresh}).prepareSnapshotsDir(); err != nil {
			t.Fatalf("fresh prepareSnapshotsDir failed: %v", err)
		}
		info, err := os.Lstat(fresh)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
			t.Fatalf("fresh snapshots dir mode = %o (%v), want 0700", info.Mode().Perm(), err)
		}
	})

	t.Run("prune removes partials and snapshots beyond keep plus newest two while leaving unrelated entries", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		keep := "000000000001aaaaaaaaaaaaaaaaaaaa"
		d1 := "000000000002aaaaaaaaaaaaaaaaaaaa"
		d2 := "000000000003aaaaaaaaaaaaaaaaaaaa"
		d3 := "000000000004aaaaaaaaaaaaaaaaaaaa"
		partial := ".000000000005aaaaaaaaaaaaaaaaaaaa.partial"

		for _, name := range []string{keep, d1, d2, d3, partial, d1 + packageSuffix, "unrelated-dir"} {
			if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("note"), 0o600); err != nil {
			t.Fatal(err)
		}

		var deleted []string
		vol := DataVolume{
			SnapshotsDir: dir,
			Run: func(_ context.Context, argv []string, _ int64) ([]byte, error) {
				if len(argv) == 4 && argv[0] == "/usr/sbin/btrfs" && argv[1] == "subvolume" && argv[2] == "delete" {
					deleted = append(deleted, filepath.Base(argv[3]))
					return nil, os.RemoveAll(argv[3])
				}
				return nil, errors.New("unexpected command")
			},
		}
		if err := vol.prune(context.Background(), keep); err != nil {
			t.Fatalf("prune failed: %v", err)
		}
		wantDeleted := []string{partial, d1}
		if !slices.Equal(deleted, wantDeleted) {
			t.Fatalf("deleted = %v, want %v", deleted, wantDeleted)
		}
		if _, err := os.Lstat(filepath.Join(dir, d1+packageSuffix)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("package dir beside pruned snapshot still exists: %v", err)
		}
		for _, kept := range []string{keep, d2, d3, "unrelated-dir", "README.txt"} {
			if _, err := os.Lstat(filepath.Join(dir, kept)); err != nil {
				t.Errorf("expected %s to remain after prune: %v", kept, err)
			}
		}
	})

	t.Run("publishSnapshotRequest writes mode 0644 with prefix and newline", func(t *testing.T) {
		dir := t.TempDir()
		reqPath := filepath.Join(dir, "upgrade-snapshot")
		digest := "000000000001bbbbbbbbbbbbbbbbbbbb"
		if err := publishSnapshotRequest(reqPath, digest); err != nil {
			t.Fatalf("publishSnapshotRequest failed: %v", err)
		}
		data, err := os.ReadFile(reqPath)
		if err != nil || string(data) != snapshotRequestPrefix+digest+"\n" {
			t.Fatalf("request file = (%q, %v)", data, err)
		}
		info, err := os.Lstat(reqPath)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("request file mode = %o (%v), want 0644", info.Mode().Perm(), err)
		}
	})
}

func TestRestoreUnitState_CoverageEdgeCases(t *testing.T) {
	t.Run("masked unit is neither enabled nor started and logs reason", func(t *testing.T) {
		var log bytes.Buffer
		enableCalls, startCalls := 0, 0
		vol := DataVolume{
			Log: &log,
			UnitState: func(context.Context) (UnitState, error) {
				return UnitState{Enabled: "masked", Active: "inactive"}, nil
			},
			EnableProduct: func(context.Context) error { enableCalls++; return nil },
			StartProduct:  func(context.Context) error { startCalls++; return nil },
		}
		err := vol.restoreUnitState(context.Background(), UnitState{Enabled: "enabled", Active: "active"}, true)
		if err != nil {
			t.Fatalf("restoreUnitState on masked unit failed: %v", err)
		}
		if enableCalls != 0 || startCalls != 0 {
			t.Fatalf("masked unit had enable=%d start=%d, want 0/0", enableCalls, startCalls)
		}
		if !strings.Contains(log.String(), "masked unit was not enabled or started") {
			t.Fatalf("expected masked log line, got %q", log.String())
		}
	})

	t.Run("reports verification mismatch when unit stays disabled or inactive after restore", func(t *testing.T) {
		var log bytes.Buffer
		reads := 0
		vol := DataVolume{
			Log: &log,
			UnitState: func(context.Context) (UnitState, error) {
				reads++
				return UnitState{Enabled: "disabled", Active: "failed"}, nil
			},
			EnableProduct: func(context.Context) error { return nil },
			StartProduct:  func(context.Context) error { return nil },
		}
		err := vol.restoreUnitState(context.Background(), UnitState{Enabled: "enabled", Active: "active"}, false)
		if err == nil || !strings.Contains(err.Error(), "is-enabled=disabled") || !strings.Contains(err.Error(), "is-active=failed") {
			t.Fatalf("expected both enable and active mismatch errors, got %v", err)
		}
		if reads != 2 {
			t.Fatalf("UnitState called %d times, want 2", reads)
		}
	})

	t.Run("joins pre-restore and verification UnitState failures", func(t *testing.T) {
		volPreErr := DataVolume{
			UnitState: func(context.Context) (UnitState, error) {
				return UnitState{}, errors.New("dbus unavailable")
			},
		}
		if err := volPreErr.restoreUnitState(context.Background(), UnitState{Enabled: "enabled", Active: "active"}, false); err == nil || !strings.Contains(err.Error(), "before restore") {
			t.Fatalf("expected before-restore error, got %v", err)
		}

		reads := 0
		volVerifyErr := DataVolume{
			UnitState: func(context.Context) (UnitState, error) {
				reads++
				if reads == 1 {
					return UnitState{Enabled: "disabled", Active: "inactive"}, nil
				}
				return UnitState{}, errors.New("verify failed")
			},
			EnableProduct: func(context.Context) error { return nil },
			StartProduct:  func(context.Context) error { return nil },
		}
		if err := volVerifyErr.restoreUnitState(context.Background(), UnitState{Enabled: "enabled", Active: "active"}, false); err == nil || !strings.Contains(err.Error(), "verify the product unit state after restore") {
			t.Fatalf("expected verify-after-restore error, got %v", err)
		}
	})
}
