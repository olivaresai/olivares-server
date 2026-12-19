// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
)

func loadPinnedReleaseKey(t *testing.T) ([]byte, string) {
	t.Helper()
	releaseAsc, err := os.ReadFile(filepath.Join("..", "..", "images", "kiwi", "channel-keys", "release.asc"))
	if err != nil {
		t.Fatalf("read release.asc: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "RPM-GPG-KEY-olivares-package-repository")
	if err := os.WriteFile(keyPath, releaseAsc, 0o644); err != nil {
		t.Fatalf("write pinned key file: %v", err)
	}
	return releaseAsc, keyPath
}

func boolPtr(v bool) *bool { return &v }

func stageAirgapRepo(t *testing.T, mutate func(*airgapRepoState, string)) (repoRoot, repoMDPath, gpgPath, pinnedKeyPath string) {
	t.Helper()
	pubKey, pinnedKeyPath := loadPinnedReleaseKey(t)
	repoRoot = filepath.Join(t.TempDir(), "olivares-airgap-repo")
	repodataDir := filepath.Join(repoRoot, "rpm", "current", "repodata")
	if err := os.MkdirAll(repodataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	repoMDContent := []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?><repomd><revision>1</revision></repomd>\n")
	repoMDPath = filepath.Join(repodataDir, "repomd.xml")
	if err := os.WriteFile(repoMDPath, repoMDContent, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(repoMDPath+".asc", []byte("-----BEGIN PGP SIGNATURE-----\nSYNTHETIC\n-----END PGP SIGNATURE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	gpgPath = filepath.Join(repoRoot, airgapDefaultGPGKey)
	if err := os.WriteFile(gpgPath, pubKey, 0o644); err != nil {
		t.Fatal(err)
	}

	repoMDSum := sha256.Sum256(repoMDContent)
	gpgSum := sha256.Sum256(pubKey)
	st := airgapRepoState{
		Schema:        airgapRepoStateSchema,
		SchemaVersion: airgapRepoStateSchemaVersion,
		KitID:         "kit-test-110",
		Version:       "1.1.0",
		Edition:       "enterprise",
		SetSlug:       "ent",
		RPMRepoPath:   airgapCurrentRelDir,
		RepomdPath:    airgapDefaultRepoMD,
		RepomdSHA256:  hex.EncodeToString(repoMDSum[:]),
		RPMGPGPath:    airgapDefaultGPGKey,
		RPMGPGSHA256:  hex.EncodeToString(gpgSum[:]),
		Suites:        []string{entitled.FeatureSuite, "entitled-security"},
		ImportedAtUTC: time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC),
	}
	if mutate != nil {
		mutate(&st, repoRoot)
	}
	stateBytes, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, airgapStateFilename), stateBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	return repoRoot, repoMDPath, gpgPath, pinnedKeyPath
}

func TestRefreshAirgapWritesLocalFileRepoAndSkipsOnlineRefresh(t *testing.T) {
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		t.Fatal("online dnf-refresh must never be invoked in air-gap mode")
		return nil, nil
	})
	f.e.Getenv = func(key string) string {
		if key == airgapEnvVar {
			return "1"
		}
		return ""
	}
	if err := os.WriteFile(filepath.Join(f.e.RepoDir, entitled.PublicRepoFile), []byte(publicRepoFile), 0o644); err != nil {
		t.Fatal(err)
	}
	repoRoot, _, gpgPath, pinnedKeyPath := stageAirgapRepo(t, nil)
	f.e.AirgapRepoDir = repoRoot
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)

	if err := refresh(context.Background(), f.e); err != nil {
		t.Fatalf("refresh() error = %v", err)
	}
	if len(f.ran) != 0 {
		t.Fatalf("RunProduct called %d times, want 0", len(f.ran))
	}
	text := repoText(t, f)
	wantBase := "baseurl=file://" + filepath.ToSlash(filepath.Join(repoRoot, "rpm", "current")) + "\n"
	wantKey := "gpgkey=file://" + filepath.ToSlash(gpgPath) + "\n"
	for _, want := range []string{
		"[olivares-entitled-stable]\n",
		"[olivares-entitled-security]\n",
		wantBase,
		"enabled=1\n",
		"gpgcheck=1\n",
		"repo_gpgcheck=1\n",
		wantKey,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered repo missing %q:\n%s", want, text)
		}
	}
	if !entitled.HasFeatureSuite([]byte(text)) {
		t.Errorf("rendered air-gap repo must advertise the feature suite:\n%s", text)
	}
	pub, err := os.ReadFile(filepath.Join(f.e.RepoDir, entitled.PublicRepoFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pub), "enabled=0\n") {
		t.Errorf("online public repo was not disabled in air-gap mode:\n%s", string(pub))
	}
}

func TestRefreshAirgapWorksFromEnvFile(t *testing.T) {
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		t.Fatal("online dnf-refresh must not run when OLIVARES_AIRGAP=1 is in env file")
		return nil, nil
	})
	f.e.Getenv = func(string) string { return "" }
	if err := os.WriteFile(f.e.EnvFile, []byte("OLIVARES_AIRGAP=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	repoRoot, _, _, pinnedKeyPath := stageAirgapRepo(t, nil)
	f.e.AirgapRepoDir = repoRoot
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)

	if err := refresh(context.Background(), f.e); err != nil {
		t.Fatalf("refresh() error = %v", err)
	}
	if len(f.ran) != 0 {
		t.Fatalf("RunProduct called %d times, want 0", len(f.ran))
	}
}

func TestRefreshIgnoresLocalAirgapStateWhenEnvUnset(t *testing.T) {
	calledOnline := false
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		calledOnline = true
		return nil, errors.New("synthetic online refresh invoked")
	})
	f.e.Getenv = func(string) string { return "" }
	repoRoot, _, _, pinnedKeyPath := stageAirgapRepo(t, nil)
	f.e.AirgapRepoDir = repoRoot
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)

	_ = refresh(context.Background(), f.e)
	if !calledOnline {
		t.Fatal("refresh() must ignore staged air-gap repo state when OLIVARES_AIRGAP is unset")
	}
}

func TestRefreshAirgapRefusesNonRootOwnedRepoOrState(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		t.Skip("non-uid-0 ownership check requires non-root Linux test process")
	}
	repoRoot, _, _, pinnedKeyPath := stageAirgapRepo(t, nil)
	// Enforce requireRoot=true: test-created files belong to non-zero uid and must fail closed.
	_, err := verifyAirgapRepoWithOwner(repoRoot, pinnedKeyPath, true)
	if err == nil {
		t.Fatal("verifyAirgapRepoWithOwner(requireRoot=true) accepted non-root-owned directory/key, want error")
	}
	if !strings.Contains(err.Error(), "owned by root") {
		t.Fatalf("error = %v, want root-ownership refusal", err)
	}
}

func TestRefreshAirgapRefusesGroupOrWorldWritableState(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}
	repoRoot, _, _, pinnedKeyPath := stageAirgapRepo(t, nil)
	statePath := filepath.Join(repoRoot, airgapStateFilename)
	if err := os.Chmod(statePath, 0o664); err != nil {
		t.Fatal(err)
	}
	_, err := verifyAirgapRepoWithOwner(repoRoot, pinnedKeyPath, false)
	if !errors.Is(err, errAirgapUntrustedOwner) {
		t.Fatalf("verifyAirgapRepoWithOwner() on 0664 state.json = %v, want %v", err, errAirgapUntrustedOwner)
	}
}

func TestRefreshAirgapRefusesUnpinnedGPGKey(t *testing.T) {
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		t.Fatal("online dnf-refresh must not run when air-gap GPG key is unpinned")
		return nil, nil
	})
	f.e.Getenv = func(key string) string {
		if key == airgapEnvVar {
			return "1"
		}
		return ""
	}
	attackerKey := armorPublicKey(syntheticOpenPGPPacket(openPGPTagPublicKey, []byte{4, 0, 0, 0, 1, 22, 0, 9, 8, 7, 6}))
	attackerSum := sha256.Sum256(attackerKey)

	repoRoot, _, gpgPath, pinnedKeyPath := stageAirgapRepo(t, func(st *airgapRepoState, _ string) {
		st.RPMGPGSHA256 = hex.EncodeToString(attackerSum[:])
	})
	if err := os.WriteFile(gpgPath, attackerKey, 0o644); err != nil {
		t.Fatal(err)
	}
	f.e.AirgapRepoDir = repoRoot
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)

	err := refresh(context.Background(), f.e)
	if !errors.Is(err, errAirgapUnpinnedGPGKey) {
		t.Fatalf("refresh() with unpinned GPG key error = %v, want %v", err, errAirgapUnpinnedGPGKey)
	}
}

func TestRefreshAirgapRefusesTamperedRepomdChecksum(t *testing.T) {
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		t.Fatal("online dnf-refresh must not run when air-gap checksum fails")
		return nil, nil
	})
	f.e.Getenv = func(key string) string {
		if key == airgapEnvVar {
			return "1"
		}
		return ""
	}
	repoRoot, repoMDPath, _, pinnedKeyPath := stageAirgapRepo(t, nil)
	f.e.AirgapRepoDir = repoRoot
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)
	if err := os.WriteFile(repoMDPath, []byte("<repomd><revision>tampered</revision></repomd>\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := refresh(context.Background(), f.e)
	if !errors.Is(err, errAirgapChecksumMismatch) {
		t.Fatalf("refresh() error = %v, want %v", err, errAirgapChecksumMismatch)
	}
	if _, statErr := os.Stat(filepath.Join(f.e.RepoDir, entitled.RepoFile)); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("entitled repo file should not be written on checksum failure: %v", statErr)
	}
	if len(f.ran) != 0 {
		t.Fatalf("RunProduct called %d times, want 0", len(f.ran))
	}
}

func TestRefreshAirgapRefusesMissingSignature(t *testing.T) {
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		t.Fatal("online dnf-refresh must not run when repomd.xml.asc is missing")
		return nil, nil
	})
	f.e.Getenv = func(key string) string {
		if key == airgapEnvVar {
			return "1"
		}
		return ""
	}
	repoRoot, repoMDPath, _, pinnedKeyPath := stageAirgapRepo(t, nil)
	f.e.AirgapRepoDir = repoRoot
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)
	if err := os.Remove(repoMDPath + ".asc"); err != nil {
		t.Fatal(err)
	}

	err := refresh(context.Background(), f.e)
	if !errors.Is(err, errAirgapSignatureMissing) {
		t.Fatalf("refresh() error = %v, want %v", err, errAirgapSignatureMissing)
	}
}

func TestRefreshAirgapRefusesInvalidGPGKey(t *testing.T) {
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		t.Fatal("online dnf-refresh must not run when air-gap GPG key is invalid")
		return nil, nil
	})
	f.e.Getenv = func(key string) string {
		if key == airgapEnvVar {
			return "1"
		}
		return ""
	}
	repoRoot, _, gpgPath, pinnedKeyPath := stageAirgapRepo(t, func(st *airgapRepoState, _ string) {
		st.RPMGPGSHA256 = ""
	})
	f.e.AirgapRepoDir = repoRoot
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)
	if err := os.WriteFile(gpgPath, []byte("not a valid pgp public key"), 0o644); err != nil {
		t.Fatal(err)
	}

	err := refresh(context.Background(), f.e)
	if !errors.Is(err, errAirgapInvalidGPGKey) {
		t.Fatalf("refresh() error = %v, want %v", err, errAirgapInvalidGPGKey)
	}
}

func TestRefreshAirgapRefusesPathTraversal(t *testing.T) {
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		t.Fatal("online dnf-refresh must not run on path traversal")
		return nil, nil
	})
	f.e.Getenv = func(key string) string {
		if key == airgapEnvVar {
			return "1"
		}
		return ""
	}
	repoRoot, _, _, pinnedKeyPath := stageAirgapRepo(t, func(st *airgapRepoState, _ string) {
		st.RepomdPath = "../../etc/passwd"
	})
	f.e.AirgapRepoDir = repoRoot
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)

	err := refresh(context.Background(), f.e)
	if !errors.Is(err, errAirgapUnsafePath) {
		t.Fatalf("refresh() error = %v, want %v", err, errAirgapUnsafePath)
	}
}

func TestRefreshAirgapFailsClosedWhenAirgapEnabledWithoutState(t *testing.T) {
	f := newFixture(t, func(*fixture, string) ([]byte, error) {
		t.Fatal("online dnf-refresh must never be invoked when OLIVARES_AIRGAP=1")
		return nil, nil
	})
	f.e.Getenv = func(key string) string {
		if key == airgapEnvVar {
			return "1"
		}
		return ""
	}
	_, pinnedKeyPath := loadPinnedReleaseKey(t)
	f.e.AirgapRepoDir = filepath.Join(t.TempDir(), "missing-repo")
	f.e.RepoKeyPath = pinnedKeyPath
	f.e.AirgapRequireRoot = boolPtr(false)

	err := refresh(context.Background(), f.e)
	if !errors.Is(err, errAirgapStateMissing) {
		t.Fatalf("refresh() error = %v, want %v", err, errAirgapStateMissing)
	}
	if len(f.ran) != 0 {
		t.Fatalf("RunProduct called %d times, want 0", len(f.ran))
	}
}

func TestEditionOfflineRoundTripCommunityToBusinessAndBack(t *testing.T) {
	h := newHost(t, entitled.CommunityPackage, true, "")
	h.e.Now = func() time.Time { return now }
	h.e.Getenv = func(key string) string {
		if key == airgapEnvVar {
			return "1"
		}
		return ""
	}
	h.e.RunProduct = func(context.Context, int, int, []string, []string) ([]byte, error) {
		t.Fatal("online dnf-refresh must never run during air-gap edition switch")
		return nil, nil
	}
	if err := os.WriteFile(filepath.Join(h.e.RepoDir, entitled.PublicRepoFile), []byte(publicRepoFile), 0o644); err != nil {
		t.Fatal(err)
	}
	repoRoot, _, _, pinnedKeyPath := stageAirgapRepo(t, nil)
	h.e.AirgapRepoDir = repoRoot
	h.e.RepoKeyPath = pinnedKeyPath
	h.e.AirgapRequireRoot = boolPtr(false)

	// Step 1: refresh writes local file:// repo and disables online public repo.
	if err := refresh(context.Background(), h.e); err != nil {
		t.Fatalf("refresh() error = %v", err)
	}
	// Step 2: edition swaps Community -> Business purely from local repo.
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatalf("edition() forward swap error = %v", err)
	}
	if !h.held[entitled.BusinessPackage] || h.held[entitled.CommunityPackage] {
		t.Fatalf("expected %s installed after offline swap, got %v", entitled.BusinessPackage, h.held)
	}

	// Step 3: remove license and swap Business -> Community offline; online public repo stays off.
	if err := os.Remove(filepath.Join(h.e.DataDir, licenseFile)); err != nil {
		t.Fatal(err)
	}
	if err := edition(context.Background(), h.e); err != nil {
		t.Fatalf("edition() swap back error = %v", err)
	}
	if !h.held[entitled.CommunityPackage] || h.held[entitled.BusinessPackage] {
		t.Fatalf("expected %s installed after offline swap back, got %v", entitled.CommunityPackage, h.held)
	}
	pub, err := os.ReadFile(filepath.Join(h.e.RepoDir, entitled.PublicRepoFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pub), "enabled=0\n") {
		t.Errorf("online public repo must stay disabled in air-gap mode after swap back:\n%s", string(pub))
	}
}

func TestVerifyRepositoryPinsAcceptsVerifiedAirgapRepoAndRefusesTamperedOrUnpinned(t *testing.T) {
	repoDir := t.TempDir()
	repoRoot, repoMDPath, gpgPath, pinnedKeyPath := stageAirgapRepo(t, nil)

	verified, err := verifyAirgapRepoWithOwner(repoRoot, pinnedKeyPath, false)
	if err != nil {
		t.Fatalf("verifyAirgapRepoWithOwner() error = %v", err)
	}
	content, err := renderAirgapDNFRepo(verified)
	if err != nil {
		t.Fatalf("renderAirgapDNFRepo() error = %v", err)
	}
	if err := entitled.Install(repoDir, content); err != nil {
		t.Fatalf("Install() error = %v", err)
	}

	if err := verifyRepositoryPinsWithOwner(repoDir, pinnedKeyPath, false, entitled.RepoFile); err != nil {
		t.Fatalf("verifyRepositoryPinsWithOwner() on valid air-gap repo = %v, want nil", err)
	}

	// Replacing local repo GPG key with an unpinned key fails closed even if state.json is updated.
	attackerKey := armorPublicKey(syntheticOpenPGPPacket(openPGPTagPublicKey, []byte{4, 0, 0, 0, 1, 22, 0, 4, 3, 2, 1}))
	attackerSum := sha256.Sum256(attackerKey)
	if err := os.WriteFile(gpgPath, attackerKey, 0o644); err != nil {
		t.Fatal(err)
	}
	st := verified.State
	st.RPMGPGSHA256 = hex.EncodeToString(attackerSum[:])
	stateBytes, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(filepath.Join(repoRoot, airgapStateFilename), stateBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyRepositoryPinsWithOwner(repoDir, pinnedKeyPath, false, entitled.RepoFile); !errors.Is(err, errAirgapUnpinnedGPGKey) {
		t.Fatalf("verifyRepositoryPinsWithOwner() with unpinned local key = %v, want %v", err, errAirgapUnpinnedGPGKey)
	}

	// Restore pinned key, then tamper repomd.xml -> fails closed on checksum mismatch.
	releaseAsc, _ := loadPinnedReleaseKey(t)
	releaseSum := sha256.Sum256(releaseAsc)
	if err := os.WriteFile(gpgPath, releaseAsc, 0o644); err != nil {
		t.Fatal(err)
	}
	st.RPMGPGSHA256 = hex.EncodeToString(releaseSum[:])
	stateBytes, _ = json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(filepath.Join(repoRoot, airgapStateFilename), stateBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(repoMDPath, []byte("<repomd><revision>tampered</revision></repomd>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyRepositoryPinsWithOwner(repoDir, pinnedKeyPath, false, entitled.RepoFile); !errors.Is(err, errAirgapChecksumMismatch) {
		t.Fatalf("verifyRepositoryPinsWithOwner() after tamper = %v, want %v", err, errAirgapChecksumMismatch)
	}
}
