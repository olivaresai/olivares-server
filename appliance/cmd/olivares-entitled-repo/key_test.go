// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license/dnfrefresh"
)

func syntheticOpenPGPPacket(tag byte, body []byte) []byte {
	var out bytes.Buffer
	out.WriteByte(0xC0 | (tag & 0x3F))
	out.WriteByte(byte(len(body)))
	out.Write(body)
	return out.Bytes()
}

func armorPublicKey(raw []byte) []byte {
	return []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" +
		base64.StdEncoding.EncodeToString(raw) +
		"\n-----END PGP PUBLIC KEY BLOCK-----\n")
}

func TestPinnedFingerprintsAgreeWithTheImageRecipeAndChannelKeyFiles(t *testing.T) {
	var pins struct {
		ReleaseFingerprint       string `json:"release_fingerprint"`
		RCTestFingerprint        string `json:"rc_test_fingerprint"`
		RCTestPackageFingerprint string `json:"rc_test_package_fingerprint"`
		ChannelRoutes            struct {
			RCTest struct {
				LicensingOrigin string `json:"licensing_origin"`
			} `json:"rc-test"`
		} `json:"channel_routes"`
	}
	rawPins, err := os.ReadFile(filepath.Join("..", "..", "images", "kiwi", "package-repository-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawPins, &pins); err != nil {
		t.Fatal(err)
	}
	if pins.ReleaseFingerprint != releaseRepositoryFingerprint ||
		pins.RCTestFingerprint != sandboxRepositoryFingerprint ||
		pins.RCTestPackageFingerprint != sandboxPackageFingerprint ||
		pins.ChannelRoutes.RCTest.LicensingOrigin != sandboxLicensingOrigin {
		t.Fatalf("pinned constants disagree with package-repository-key.json: %+v", pins)
	}

	releaseAsc, err := os.ReadFile(filepath.Join("..", "..", "images", "kiwi", "channel-keys", "release.asc"))
	if err != nil {
		t.Fatal(err)
	}
	gotRelease, err := publicKeyFingerprints(releaseAsc)
	if err != nil || !slices.Equal(gotRelease, []string{releaseRepositoryFingerprint}) {
		t.Fatalf("release.asc fingerprints = %v, %v; want [%s]", gotRelease, err, releaseRepositoryFingerprint)
	}

	rcTestAsc, err := os.ReadFile(filepath.Join("..", "..", "images", "kiwi", "channel-keys", "rc-test.asc"))
	if err != nil {
		t.Fatal(err)
	}
	gotRCTest, err := publicKeyFingerprints(rcTestAsc)
	wantRCTest := []string{sandboxRepositoryFingerprint, sandboxPackageFingerprint}
	if err != nil || !slices.Equal(gotRCTest, wantRCTest) {
		t.Fatalf("rc-test.asc fingerprints = %v, %v; want %v", gotRCTest, err, wantRCTest)
	}
}

func TestVerifyRepositoryPinsAcceptsShippedReleaseAndSandboxRoutesAndRefusesMismatches(t *testing.T) {
	releaseAsc, err := os.ReadFile(filepath.Join("..", "..", "images", "kiwi", "channel-keys", "release.asc"))
	if err != nil {
		t.Fatal(err)
	}
	rcTestAsc, err := os.ReadFile(filepath.Join("..", "..", "images", "kiwi", "channel-keys", "rc-test.asc"))
	if err != nil {
		t.Fatal(err)
	}
	inv := invocation
	issued := dnfrefresh.Issued(invocation, &inv, dnfrefresh.Answer{
		Class: "current", Set: "biz", Suites: []string{"entitled-security", "entitled-stable"},
		Context: ctxID, Credential: credential, Exp: now.Add(24 * 3600e9).Unix(),
	}, now)

	writeEnv := func(t *testing.T, keyBytes []byte, repoName string, repoContent []byte) (string, string) {
		t.Helper()
		dir := t.TempDir()
		repoDir := filepath.Join(dir, "repos")
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		keyFile := filepath.Join(dir, "RPM-GPG-KEY-olivares-package-repository")
		if err := os.WriteFile(keyFile, keyBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		rewritten := bytes.ReplaceAll(repoContent,
			[]byte("gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository"),
			[]byte("gpgkey=file://"+keyFile))
		if err := os.WriteFile(filepath.Join(repoDir, repoName), rewritten, 0o600); err != nil {
			t.Fatal(err)
		}
		return repoDir, keyFile
	}

	prodEntitled, err := entitled.Render("https://licenses.olivares.ai", issued, now)
	if err != nil {
		t.Fatal(err)
	}
	sandboxEntitled, err := entitled.Render(sandboxLicensingOrigin, issued, now)
	if err != nil {
		t.Fatal(err)
	}
	shippedPublic, err := os.ReadFile(filepath.Join("..", "..", "layer", "base", "almalinux", "olivares.repo"))
	if err != nil {
		t.Fatal(err)
	}

	// Production entitled and public repositories pass with the release key.
	repoDir, keyFile := writeEnv(t, releaseAsc, entitled.RepoFile, prodEntitled)
	if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false, entitled.RepoFile); err != nil {
		t.Fatalf("production entitled repository with release key refused: %v", err)
	}
	repoDir, keyFile = writeEnv(t, releaseAsc, entitled.PublicRepoFile, shippedPublic)
	if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false); err != nil {
		t.Fatalf("shipped public repository with release key refused: %v", err)
	}

	// Sandbox entitled repository passes with rc-test.asc and with release.asc (before key swap, so DNF reports Bad GPG signature).
	repoDir, keyFile = writeEnv(t, rcTestAsc, entitled.RepoFile, sandboxEntitled)
	if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false, entitled.RepoFile); err != nil {
		t.Fatalf("sandbox entitled repository with rc-test key refused: %v", err)
	}
	repoDir, keyFile = writeEnv(t, releaseAsc, entitled.RepoFile, sandboxEntitled)
	if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false, entitled.RepoFile); err != nil {
		t.Fatalf("sandbox entitled repository with release key refused: %v", err)
	}

	// Rehearsal keys are refused for production origins.
	repoDir, keyFile = writeEnv(t, rcTestAsc, entitled.RepoFile, prodEntitled)
	if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false, entitled.RepoFile); err == nil || !strings.Contains(err.Error(), sandboxRepositoryFingerprint) {
		t.Fatalf("rehearsal key on production origin: err = %v, want unpinned fingerprint refusal", err)
	}
	repoDir, keyFile = writeEnv(t, rcTestAsc, entitled.PublicRepoFile, shippedPublic)
	if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false, entitled.PublicRepoFile); err == nil {
		t.Fatal("rehearsal key on public packages.olivares.ai repository was accepted")
	}

	// Any unpinned key (alone or appended beside the release key) is refused everywhere.
	unpinned := syntheticOpenPGPPacket(openPGPTagPublicKey, []byte{4, 0, 0, 0, 1, 22, 1, 2, 3, 4})
	for name, keyData := range map[string][]byte{
		"unpinned key alone":            armorPublicKey(unpinned),
		"unpinned key beside release":   armorPublicKey(append(mustUnarmor(t, releaseAsc), unpinned...)),
		"secret key packet":             armorPublicKey(syntheticOpenPGPPacket(openPGPTagSecretKey, []byte{4, 0, 0, 0, 1, 22})),
		"two armored blocks":            append(slices.Clone(releaseAsc), releaseAsc...),
		"no public-key packet":          armorPublicKey(syntheticOpenPGPPacket(13, []byte("uid"))),
		"v6 unpinned public-key packet": armorPublicKey(syntheticOpenPGPPacket(openPGPTagPublicKey, []byte{6, 0, 0, 0, 1, 27, 0, 0, 0, 4, 1, 2, 3, 4})),
	} {
		t.Run(name, func(t *testing.T) {
			repoDir, keyFile := writeEnv(t, keyData, entitled.RepoFile, sandboxEntitled)
			if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false, entitled.RepoFile); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}

	// Repository pin tampering (missing gpgcheck, missing repo_gpgcheck, network gpgkey URL, symlink) is refused.
	for name, badRepo := range map[string]string{
		"gpgcheck off":      "[olivares-entitled-stable]\nbaseurl=https://licenses.olivares.ai/dnf/v1/ctx/x/s\nenabled=1\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository\n",
		"repo_gpgcheck off": "[olivares-entitled-stable]\nbaseurl=https://licenses.olivares.ai/dnf/v1/ctx/x/s\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=0\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository\n",
		"https gpgkey URL":  "[olivares-entitled-stable]\nbaseurl=https://licenses.olivares.ai/dnf/v1/ctx/x/s\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=https://packages.olivares.ai/olivares-packages.asc\n",
		"http baseurl":      "[olivares-entitled-stable]\nbaseurl=http://licenses.olivares.ai/dnf/v1/ctx/x/s\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository\n",
	} {
		t.Run(name, func(t *testing.T) {
			repoDir, keyFile := writeEnv(t, releaseAsc, entitled.RepoFile, []byte(badRepo))
			if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false, entitled.RepoFile); err == nil {
				t.Fatalf("%s was accepted", name)
			}
		})
	}

	// World-writable key file and symlink key file are refused.
	repoDir, keyFile = writeEnv(t, releaseAsc, entitled.RepoFile, prodEntitled)
	if err := os.Chmod(keyFile, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, false, entitled.RepoFile); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("world-writable key file: err = %v, want writable refusal", err)
	}
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		if err := verifyRepositoryPinsWithOwner(repoDir, keyFile, true, entitled.RepoFile); err == nil || !strings.Contains(err.Error(), "owned by root") {
			t.Fatalf("non-root key file with requireRoot=true: err = %v, want root-ownership refusal", err)
		}
	}
	linkPath := filepath.Join(t.TempDir(), "key-link")
	if err := os.Symlink(keyFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := verifyRepositoryPinsWithOwner(repoDir, linkPath, false, entitled.RepoFile); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("symlink key file: err = %v, want regular-file refusal", err)
	}
}

func mustUnarmor(t *testing.T, armored []byte) []byte {
	t.Helper()
	raw, err := unarmorPublicKey(armored)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
