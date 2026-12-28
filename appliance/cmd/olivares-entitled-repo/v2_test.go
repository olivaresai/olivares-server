// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license"
	"github.com/olivaresai/olivares/core/license/activation"
	"github.com/olivaresai/olivares/core/license/editionswitch"
)

func signTestV2Channel(t *testing.T, priv ed25519.PrivateKey, sub, licID, set string, iat, exp time.Time) string {
	t.Helper()
	payload, err := json.Marshal(activation.ChannelTokenClaims{
		Version:   2,
		Subject:   sub,
		LicenseID: licID,
		Set:       set,
		IssuedAt:  iat.Unix(),
		ExpiresAt: exp.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, payload)
	return activation.ChannelTokenPrefix + base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signTestV2License(t *testing.T, priv ed25519.PrivateKey, deploymentID string, now time.Time) string {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	kid, err := license.KeyID(pub)
	if err != nil {
		t.Fatal(err)
	}
	nowUTC := now.UTC().Truncate(time.Second)
	exp := nowUTC.Add(72 * time.Hour)
	payload, err := json.Marshal(map[string]any{
		"schema":          "olivares.commercial.credential.v3",
		"serial":          "OLV-APPLIANCE-V2",
		"issue_seq":       1,
		"key_id":          kid,
		"key_epoch":       1,
		"issued_at":       nowUTC.Format(time.RFC3339),
		"not_before":      nowUTC.Format(time.RFC3339),
		"entity_id":       "cus_appliance",
		"deployment_id":   deploymentID,
		"purpose":         "production",
		"licensee":        map[string]string{"display_name": "Appliance Test"},
		"support_profile": "business",
		"max_users":       0,
		"clock_policy":    "local",
		"grants": []map[string]any{{
			"grant_id":                "gr_biz",
			"order_line_id":           "ol_biz",
			"product_id":              "self_hosted.business",
			"kind":                    "base",
			"cadence":                 "month",
			"paid_through":            exp.Format(time.RFC3339),
			"expires_at":              exp.Format(time.RFC3339),
			"issuance_phase":          "term",
			"guarantee_deadline":      nil,
			"promotion_hold_deadline": nil,
			"lease_until":             nil,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(payload) + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, payload))
}

func TestRefreshV2WritesEntitledRepoAndLeavesThePublicRepository(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	dataDir := t.TempDir()
	repoDir := t.TempDir()

	// Seed public olivares.repo enabled=1.
	pubRepo := "[olivares]\nname=Olivares AI\nbaseurl=https://packages.olivares.ai/rpm\nenabled=1\ngpgcheck=1\n"
	if err := os.WriteFile(filepath.Join(repoDir, entitled.PublicRepoFile), []byte(pubRepo), 0o644); err != nil {
		t.Fatal(err)
	}

	instID := "inst_0123456789abcdef01234567"
	licBlob := signTestV2License(t, priv, instID, now)
	chTok := signTestV2Channel(t, priv, instID, "lic_appliance", "biz", now, now.Add(24*time.Hour))

	if err := os.WriteFile(filepath.Join(dataDir, "license.key"), []byte(licBlob+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, activation.ChannelCredentialFile), []byte(chTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := activation.WriteRefreshState(dataDir, &activation.RefreshState{
		InstanceID:   instID,
		RefreshToken: "ort_" + strings.Repeat("a", 64),
		RefreshAfter: now.Add(12 * time.Hour),
		Edition:      "business",
		State:        activation.StateActive,
		ActivatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	e := env{
		DataDir:   dataDir,
		RepoDir:   repoDir,
		Now:       func() time.Time { return now },
		Installed: func(_ context.Context, pkg string) (bool, error) { return pkg == "olivares-business", nil },
		Log:       &logBuf,
		V2Config: func(e env) editionswitch.Config {
			return editionswitch.Config{
				DataDir:          e.DataDir,
				EtcTrustPath:     "",
				ServiceEnvPath:   "",
				EnforceRootOwner: false,
				Now:              e.Now,
				EmbeddedKeys:     func() []ed25519.PublicKey { return []ed25519.PublicKey{pub} },
			}
		},
		RunProduct: func(context.Context, int, int, []string, []string) ([]byte, error) {
			t.Fatal("v2 refresh must NOT invoke legacy connect dnf-refresh")
			return nil, nil
		},
	}

	if err := refresh(context.Background(), e); err != nil {
		t.Fatalf("refreshV2 failed: %v", err)
	}

	gotRepo, err := os.ReadFile(filepath.Join(repoDir, entitled.RepoFile))
	if err != nil {
		t.Fatalf("read entitled repo: %v", err)
	}
	if !entitled.HasFeatureSuite(gotRepo) {
		t.Fatalf("entitled repo lacks [olivares-entitled-stable]:\n%s", gotRepo)
	}
	if !strings.Contains(string(gotRepo), "https://licenses.olivares.ai/connect/v2/dnf/entitled-stable") {
		t.Fatalf("entitled repo does not point to /connect/v2/dnf/:\n%s", gotRepo)
	}
	if !strings.Contains(string(gotRepo), "password="+chTok) {
		t.Fatalf("entitled repo missing verified channel token")
	}

	gotPub, err := os.ReadFile(filepath.Join(repoDir, entitled.PublicRepoFile))
	if err != nil {
		t.Fatal(err)
	}
	// The public repository is the edition step's: it goes off once Business is installed, never at the refresh.
	if string(gotPub) != pubRepo {
		t.Fatalf("the refresh changed the public repository:\n%s", gotPub)
	}
	if gotLog := logBuf.String(); !strings.Contains(gotLog, "olivares-entitled-repo: entitled channel edition business,") ||
		strings.Contains(strings.ToLower(gotLog), "stage 2") || strings.Contains(strings.ToLower(gotLog), "v2 ") {
		t.Fatalf("unexpected entitled channel refresh log line: %q", gotLog)
	}
}

func TestRefreshV2RefusesUntrustedLicenseAndLeavesRepoUntouched(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	dataDir := t.TempDir()
	repoDir := t.TempDir()

	instID := "inst_0123456789abcdef01234567"
	if err := os.WriteFile(filepath.Join(dataDir, "license.key"), []byte(signTestV2License(t, attackerPriv, instID, now)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, activation.ChannelCredentialFile), []byte(signTestV2Channel(t, attackerPriv, instID, "lic_evil", "biz", now, now.Add(24*time.Hour))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := activation.WriteRefreshState(dataDir, &activation.RefreshState{
		InstanceID:   instID,
		RefreshToken: "ort_" + strings.Repeat("b", 64),
		RefreshAfter: now.Add(12 * time.Hour),
		Edition:      "business",
		State:        activation.StateActive,
		ActivatedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}

	e := env{
		DataDir:   dataDir,
		RepoDir:   repoDir,
		Now:       func() time.Time { return now },
		Installed: func(_ context.Context, pkg string) (bool, error) { return pkg == "olivares-business", nil },
		Log:       &bytes.Buffer{},
		V2Config: func(e env) editionswitch.Config {
			return editionswitch.Config{
				DataDir:          e.DataDir,
				EtcTrustPath:     "",
				ServiceEnvPath:   "",
				EnforceRootOwner: false,
				Now:              e.Now,
				EmbeddedKeys:     func() []ed25519.PublicKey { return []ed25519.PublicKey{pub} },
			}
		},
	}

	err = refresh(context.Background(), e)
	if err == nil {
		t.Fatal("expected refusal for untrusted attacker-signed license")
	}
	if !strings.Contains(err.Error(), "entitled channel verification failed:") ||
		strings.Contains(strings.ToLower(err.Error()), "stage 2") || strings.Contains(strings.ToLower(err.Error()), "v2 channel") {
		t.Fatalf("unexpected entitled channel verification error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, entitled.RepoFile)); !os.IsNotExist(err) {
		t.Fatalf("entitled repo should not have been created on untrusted license")
	}
}
