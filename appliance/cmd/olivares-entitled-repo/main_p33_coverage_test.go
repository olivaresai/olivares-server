// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license/dnfrefresh"
)

func TestLicenceFromEnvironmentAndStripExportP33(t *testing.T) {
	dir := t.TempDir()
	if ok, err := licenceFromEnvironment(filepath.Join(dir, "missing.env")); err != nil || ok {
		t.Fatalf("missing env file = (%v, %v), want (false, nil)", ok, err)
	}

	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"commentsOnly", "# OLIVARES_LICENSE=abc\n; OLIVARES_LICENSE_PATH=/x\n", false},
		{"emptyValue", "OLIVARES_LICENSE=\"   \"\nOLIVARES_LICENSE_PATH=''\n", false},
		{"directKey", "FOO=bar\nOLIVARES_LICENSE=tok-123\n", true},
		{"exportPath", "export \t OLIVARES_LICENSE_PATH='/etc/olivares/lic.key'\n", true},
		{"doubleQuoted", "OLIVARES_LICENSE=\"signed-blob\"\n", true},
	}
	for _, tc := range cases {
		p := filepath.Join(dir, tc.name+".env")
		if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := licenceFromEnvironment(p)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: licenceFromEnvironment = %v, want %v", tc.name, got, tc.want)
		}
	}

	if got := stripExportPrefix("export   KEY"); got != "KEY" {
		t.Errorf("stripExportPrefix(export   KEY) = %q, want KEY", got)
	}
	if got := stripExportPrefix("exportKEY"); got != "exportKEY" {
		t.Errorf("stripExportPrefix(exportKEY) = %q, want exportKEY", got)
	}
}

func TestLicencePresentAndHostLicensedP33(t *testing.T) {
	dir := t.TempDir()
	licPath := filepath.Join(dir, licenseFile)
	envPath := filepath.Join(dir, "olivares.env")

	if ok, err := licencePresent(licPath); err != nil || ok {
		t.Fatalf("missing license = (%v, %v), want (false, nil)", ok, err)
	}

	// A directory at license.key is not a regular file and must error.
	if err := os.Mkdir(licPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := licencePresent(licPath); err == nil {
		t.Fatal("directory at license.key must fail licencePresent")
	}
	if err := os.Remove(licPath); err != nil {
		t.Fatal(err)
	}

	// Fallback to environment file when license.key is absent.
	if err := os.WriteFile(envPath, []byte("OLIVARES_LICENSE=env-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := hostLicensed(env{DataDir: dir, EnvFile: envPath}); err != nil || !ok {
		t.Fatalf("hostLicensed(env fallback) = (%v, %v), want (true, nil)", ok, err)
	}

	// Regular file at license.key takes precedence.
	if err := os.WriteFile(licPath, []byte("key-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, err := hostLicensed(env{DataDir: dir, EnvFile: filepath.Join(dir, "no-such.env")}); err != nil || !ok {
		t.Fatalf("hostLicensed(file) = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestOperatorActiveAddonsFilteringP33(t *testing.T) {
	if got, err := operatorActiveAddons("   "); err != nil || got != nil {
		t.Fatalf("blank dataDir = (%v, %v), want (nil, nil)", got, err)
	}
	dir := t.TempDir()
	if got, err := operatorActiveAddons(dir); err != nil || got != nil {
		t.Fatalf("missing manifest = (%v, %v), want (nil, nil)", got, err)
	}

	manifestPath := filepath.Join(dir, "enterprise-activation.json")
	if err := os.WriteFile(manifestPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := operatorActiveAddons(dir); err == nil {
		t.Fatal("invalid JSON must return error")
	}

	// Legacy licensed-defaults manifest omits entries without explicit source.
	legacyJSON := `{"preset":"licensed-defaults","updated_by":"system:licensed-defaults","entries":[
		{"addon":"voice","env":"OLIVARES_VOICE","value":"1","state":"active","source":""},
		{"addon":"deploy","env":"OLIVARES_DEPLOY","value":"1","state":"active","source":"operator"}
	]}`
	if err := os.WriteFile(manifestPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := operatorActiveAddons(dir)
	if err != nil {
		t.Fatalf("legacy manifest: %v", err)
	}
	if !slices.Equal(got, []string{"deploy"}) {
		t.Fatalf("legacy manifest addons = %v, want [deploy]", got)
	}

	// Deduplication, sorting, and skipping inactive / empty env / licensed-defaults.
	mixedJSON := `{"preset":"custom","updated_by":"admin","entries":[
		{"addon":"siem","env":"OLIVARES_SIEM","value":"1","state":"active","source":"operator"},
		{"addon":"audit","env":"OLIVARES_AUDIT","value":"1","state":"active","source":"operator"},
		{"addon":"siem","env":"OLIVARES_SIEM_2","value":"1","state":"active","source":"operator"},
		{"addon":"off","env":"OLIVARES_OFF","value":"1","state":"disabled","source":"operator"},
		{"addon":"noenv","env":"","value":"1","state":"active","source":"operator"},
		{"addon":"lic","env":"OLIVARES_LIC","value":"1","state":"active","source":"licensed-defaults"}
	]}`
	if err := os.WriteFile(manifestPath, []byte(mixedJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = operatorActiveAddons(dir)
	if err != nil {
		t.Fatalf("mixed manifest: %v", err)
	}
	if !slices.Equal(got, []string{"audit", "siem"}) {
		t.Fatalf("mixed manifest addons = %v, want [audit siem]", got)
	}
}

func TestInstalledNameAndNextStepP33(t *testing.T) {
	if got := installedName(true, false); got != entitled.CommunityPackage {
		t.Errorf("installedName(true,false) = %q, want %q", got, entitled.CommunityPackage)
	}
	if got := installedName(false, true); got != entitled.BusinessPackage {
		t.Errorf("installedName(false,true) = %q, want %q", got, entitled.BusinessPackage)
	}
	if got := installedName(true, true); got != "both packages" {
		t.Errorf("installedName(true,true) = %q, want both packages", got)
	}
	if got := installedName(false, false); got != "neither package" {
		t.Errorf("installedName(false,false) = %q, want neither package", got)
	}

	if got := nextStep(dnfrefresh.OutcomeNotBound, "/var/lib/olivares"); !strings.Contains(got, "--data-dir /var/lib/olivares") {
		t.Errorf("nextStep(NotBound) = %q, want data-dir hint", got)
	}
	if got := nextStep(dnfrefresh.OutcomeUnavailable, "/var/lib/olivares"); !strings.Contains(got, "next run tries again") {
		t.Errorf("nextStep(Unavailable) = %q, want retry hint", got)
	}
	if got := nextStep(dnfrefresh.OutcomeIssued, "/var/lib/olivares"); got != "" {
		t.Errorf("nextStep(Issued) = %q, want empty", got)
	}
}

func TestWriterSlotAndRunUsageErrorsP33(t *testing.T) {
	var nilSlot *writerSlot
	if n, err := nilSlot.Write([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("nil writerSlot.Write = (%d, %v), want (3, nil)", n, err)
	}
	emptySlot := &writerSlot{}
	if n, err := emptySlot.Write([]byte("xy")); err != nil || n != 2 {
		t.Fatalf("empty writerSlot.Write = (%d, %v), want (2, nil)", n, err)
	}
	var buf bytes.Buffer
	slot := &writerSlot{w: &buf}
	if n, err := slot.Write([]byte("hello")); err != nil || n != 5 || buf.String() != "hello" {
		t.Fatalf("writerSlot.Write = (%d, %v, %q), want (5, nil, hello)", n, err, buf.String())
	}

	for _, args := range [][]string{nil, {"unknown"}, {"refresh", "extra"}} {
		var stderr bytes.Buffer
		if code := run(context.Background(), args, &bytes.Buffer{}, &stderr); code != 2 {
			t.Errorf("run(%v) exit = %d, want 2", args, code)
		}
		if !strings.Contains(stderr.String(), "usage: olivares-entitled-repo") {
			t.Errorf("run(%v) stderr = %q, want usage line", args, stderr.String())
		}
	}
}
