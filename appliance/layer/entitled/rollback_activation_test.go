// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package entitled

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/core/license/activation"
)

func realCPRun(ctx context.Context, argv []string, _ int64) ([]byte, error) {
	return exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
}

func writeActivationFixture(t *testing.T, dir, token, lic, cred string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	st := activation.RefreshState{
		Schema:       activation.RefreshStateSchema,
		InstanceID:   "inst_rollback_test_012345",
		RefreshToken: token,
		RefreshAfter: time.Now().UTC().Add(12 * time.Hour),
		Edition:      "business",
		State:        activation.StateActive,
		ActivatedAt:  time.Now().UTC(),
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, activation.RefreshStateFile), append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, activation.LicenseFile), []byte(lic+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, activation.ChannelCredentialFile), []byte(cred+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupRollbackPoint(t *testing.T, digest string) (*snapshotHost, DataVolume, string, *bytes.Buffer) {
	t.Helper()
	h := newSnapshotHost(t)
	if err := os.MkdirAll(h.snapshotsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	point := filepath.Join(h.snapshotsDir, digest)
	if err := os.MkdirAll(filepath.Join(point, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(point, "store", "olivares.db"), []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	pkgDir := point + packageSuffix
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "olivares-1.0.1-1.x86_64.rpm"), []byte("rpm"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.requestPath, []byte(snapshotRequestPrefix+digest+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.dataDir, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.dataDir, "store", "olivares.db"), []byte("after"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	vol := h.volume()
	vol.Run = realCPRun
	vol.VerifyPackages = func(context.Context, []string) error { return nil }
	vol.InstallPackages = func(context.Context, []string) error { return nil }
	vol.Log = &logBuf
	return h, vol, point, &logBuf
}

// TestRollbackKeepsCurrentActivationAndRestoresWhenAbsent verifies B2:
//  1. When the server holds a newer activation (T2) than the restore point (T1), rollback restores
//     product data ("before") and keeps T2, its license, its channel credential, and the lock files.
//  2. When the server holds no activation and the point holds T1, rollback restores T1.
//  3. A concurrent activation holding activation.Serialize blocks rollback until it finishes, and
//     the token written during that activation survives the rollback.
func TestRollbackKeepsCurrentActivationAndRestoresWhenAbsent(t *testing.T) {
	const digest = "019a5b1c2d3e4f5061728394a5b6c7d9"

	t.Run("keeps newer activation on server", func(t *testing.T) {
		h, vol, point, logBuf := setupRollbackPoint(t, digest)
		writeActivationFixture(t, point, "ort_point_T1", "lic_T1", "cred_T1")
		writeActivationFixture(t, h.dataDir, "ort_now_T2", "lic_T2", "cred_T2")
		// Ensure lock files exist before rollback and are not unlinked.
		rel, err := activation.Serialize(context.Background(), h.dataDir, nil)
		if err != nil {
			t.Fatal(err)
		}
		rel()
		lockBefore, err := os.Stat(filepath.Join(h.dataDir, activation.RequestLockFile))
		if err != nil {
			t.Fatal(err)
		}

		if err := vol.Rollback(t.Context()); err != nil {
			t.Fatalf("Rollback: %v", err)
		}
		if db, _ := os.ReadFile(filepath.Join(h.dataDir, "store", "olivares.db")); string(db) != "before" {
			t.Fatalf("store = %q, want before", db)
		}
		st, ok, err := activation.ReadRefreshState(h.dataDir)
		if err != nil || !ok {
			t.Fatalf("ReadRefreshState: ok=%v err=%v", ok, err)
		}
		if st.RefreshToken != "ort_now_T2" {
			t.Fatalf("refresh token after rollback = %q, want ort_now_T2 (point overwrote live activation!)", st.RefreshToken)
		}
		if lic, _ := os.ReadFile(filepath.Join(h.dataDir, activation.LicenseFile)); strings.TrimSpace(string(lic)) != "lic_T2" {
			t.Fatalf("license.key = %q, want lic_T2", lic)
		}
		if cred, _, _ := activation.ReadChannelCredential(h.dataDir); cred != "cred_T2" {
			t.Fatalf("channel-credential.tok = %q, want cred_T2", cred)
		}
		lockAfter, err := os.Stat(filepath.Join(h.dataDir, activation.RequestLockFile))
		if err != nil {
			t.Fatalf("request lock missing after rollback: %v", err)
		}
		if !os.SameFile(lockBefore, lockAfter) {
			t.Fatalf("request lock inode was replaced/unlinked during rollback")
		}
		if !strings.Contains(logBuf.String(), "kept") {
			t.Fatalf("rollback log did not say it kept the activation: %q", logBuf.String())
		}
	})

	t.Run("restores from point when server holds none", func(t *testing.T) {
		h, vol, point, logBuf := setupRollbackPoint(t, digest)
		writeActivationFixture(t, point, "ort_point_T1", "lic_T1", "cred_T1")
		const wantFP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		if err := os.WriteFile(filepath.Join(point, activation.InstanceFingerprintFile), []byte(wantFP+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := vol.Rollback(t.Context()); err != nil {
			t.Fatalf("Rollback: %v", err)
		}
		st, ok, err := activation.ReadRefreshState(h.dataDir)
		if err != nil || !ok || st.RefreshToken != "ort_point_T1" {
			t.Fatalf("expected point token ort_point_T1 restored when server held none; got ok=%v st=%+v err=%v", ok, st, err)
		}
		if lic, _ := os.ReadFile(filepath.Join(h.dataDir, activation.LicenseFile)); strings.TrimSpace(string(lic)) != "lic_T1" {
			t.Fatalf("license.key = %q, want lic_T1", lic)
		}
		if cred, _, _ := activation.ReadChannelCredential(h.dataDir); cred != "cred_T1" {
			t.Fatalf("channel-credential.tok = %q, want cred_T1", cred)
		}
		fpPath := filepath.Join(h.dataDir, activation.InstanceFingerprintFile)
		fpInfo, err := os.Lstat(fpPath)
		if err != nil {
			t.Fatalf("instance-fingerprint missing after rollback: %v", err)
		}
		if fpInfo.Mode().Perm() != 0o600 {
			t.Fatalf("instance-fingerprint mode = %04o, want 0600", fpInfo.Mode().Perm())
		}
		if fpRaw, _ := os.ReadFile(fpPath); strings.TrimSpace(string(fpRaw)) != wantFP {
			t.Fatalf("instance-fingerprint = %q, want %q", fpRaw, wantFP)
		}
		if entries, err := os.ReadDir(h.dataDir); err == nil {
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".instance-fingerprint.tmp-") {
					t.Fatalf("leftover temp file %s after atomic instance-fingerprint restore", e.Name())
				}
			}
		}
		if !strings.Contains(logBuf.String(), "restored") {
			t.Fatalf("rollback log did not say it restored the activation: %q", logBuf.String())
		}
	})

	t.Run("serializes with concurrent activation", func(t *testing.T) {
		h, vol, point, _ := setupRollbackPoint(t, digest)
		writeActivationFixture(t, point, "ort_point_T1", "lic_T1", "cred_T1")
		writeActivationFixture(t, h.dataDir, "ort_before_T2", "lic_T2", "cred_T2")

		// Hold the request lock as a concurrent activation would.
		release, err := activation.Serialize(context.Background(), h.dataDir, nil)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- vol.Rollback(t.Context())
		}()

		// While the activation holds the request lock, rollback must NOT finish.
		select {
		case err := <-done:
			release()
			t.Fatalf("Rollback finished without waiting for activation.Serialize (err=%v)", err)
		case <-time.After(150 * time.Millisecond):
		}

		// The concurrent activation stores T3 and releases the lock.
		if err := activation.Update(h.dataDir, func(tx *activation.Tx) error {
			next := *tx.State
			next.RefreshToken = "ort_concurrent_T3"
			if err := tx.WriteState(&next); err != nil {
				return err
			}
			return tx.WriteLicense("lic_T3")
		}); err != nil {
			release()
			t.Fatal(err)
		}
		release()

		if err := <-done; err != nil {
			t.Fatalf("Rollback after activation released lock: %v", err)
		}
		st, ok, err := activation.ReadRefreshState(h.dataDir)
		if err != nil || !ok || st.RefreshToken != "ort_concurrent_T3" {
			t.Fatalf("refresh token = %+v (ok=%v err=%v), want ort_concurrent_T3", st, ok, err)
		}
	})
}
