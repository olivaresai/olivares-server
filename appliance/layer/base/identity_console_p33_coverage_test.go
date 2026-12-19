// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func p33WriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestProductIdentitiesAndTemplateFindingsCleanP33(t *testing.T) {
	root := t.TempDir()
	// Empty and "uninitialized" machine-id files are valid template forms.
	for _, content := range []string{"", "   \n", "uninitialized\n"} {
		p33WriteFile(t, filepath.Join(root, "etc/machine-id"), []byte(content))
		found, err := TemplateFindings(root)
		if err != nil {
			t.Fatalf("TemplateFindings(%q): %v", content, err)
		}
		if len(found) != 0 {
			t.Fatalf("TemplateFindings(%q) = %v, want empty", content, found)
		}
	}
	ids, err := ProductIdentities(root)
	if err != nil {
		t.Fatalf("ProductIdentities: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("ProductIdentities = %v, want empty", ids)
	}
}

func TestTemplateFindingsDetectsProductSSHMachineIDAndRecordP33(t *testing.T) {
	root := t.TempDir()
	p33WriteFile(t, filepath.Join(root, ProductDataDir, "olivares.db"), []byte("db"))
	p33WriteFile(t, filepath.Join(root, ProductDataDir, setupTokenIdentity), []byte("tok"))
	p33WriteFile(t, filepath.Join(root, "etc/ssh/ssh_host_ed25519_key"), []byte("key"))
	p33WriteFile(t, filepath.Join(root, "etc/machine-id"), []byte("0123456789abcdef0123456789abcdef\n"))
	p33WriteFile(t, filepath.Join(root, StateDir, recordFile), []byte(`{}`))

	found, err := TemplateFindings(root)
	if err != nil {
		t.Fatalf("TemplateFindings: %v", err)
	}
	for _, want := range []string{
		"olivares.db",
		setupTokenIdentity,
		"SSH host key ssh_host_ed25519_key",
		"machine-id",
		"first-boot record",
	} {
		if !slices.Contains(found, want) {
			t.Errorf("TemplateFindings missing %q in %v", want, found)
		}
	}
}

func TestManagementSelectionLegacyPortalP33(t *testing.T) {
	ifaces := []string{"eth0", "eth1"}
	bTrue, bFalse := true, false
	mgmt, all := "management", "all"

	if got := managementSelection(nil, ifaces); !slices.Equal(got, ifaces) {
		t.Fatalf("managementSelection(nil) = %v, want %v", got, ifaces)
	}
	if got := managementSelection(&legacyPortal{Enabled: &bTrue, Listen: &mgmt}, ifaces); !slices.Equal(got, ifaces) {
		t.Fatalf("managementSelection(enabled+management) = %v, want %v", got, ifaces)
	}
	for name, portal := range map[string]*legacyPortal{
		"disabled":   {Enabled: &bFalse, Listen: &mgmt},
		"nilEnabled": {Listen: &mgmt},
		"nilListen":  {Enabled: &bTrue},
		"listenAll":  {Enabled: &bTrue, Listen: &all},
	} {
		if got := managementSelection(portal, ifaces); got != nil {
			t.Errorf("managementSelection(%s) = %v, want nil", name, got)
		}
	}
}

func TestMigrateConsoleAddressNoOpPathsP33(t *testing.T) {
	root := t.TempDir()
	storeDir := filepath.Join(root, "state")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := Store{Dir: storeDir}
	host := Host{Root: root}
	fixedNow := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }

	// 1. Missing record.
	rewrote, why, err := MigrateConsoleAddress(context.Background(), store, host, fixedNow)
	if err != nil || rewrote || why == "" {
		t.Fatalf("missing record = (%v, %q, %v), want (false, reason, nil)", rewrote, why, err)
	}

	// 2. Record not Ready.
	if err := store.Save(Record{Schema: recordSchema, State: Pending, Observed: "2026-06-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	rewrote, why, err = MigrateConsoleAddress(context.Background(), store, host, fixedNow)
	if err != nil || rewrote || !strings.Contains(why, "not ready") {
		t.Fatalf("pending record = (%v, %q, %v), want not-ready no-op", rewrote, why, err)
	}

	// 3. Ready record without StageProductConfig.
	if err := store.Save(Record{Schema: recordSchema, State: Ready, Observed: "2026-06-01T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	rewrote, why, err = MigrateConsoleAddress(context.Background(), store, host, fixedNow)
	if err != nil || rewrote || !strings.Contains(why, "no product configuration") {
		t.Fatalf("no product config = (%v, %q, %v), want no-product-config no-op", rewrote, why, err)
	}

	// 4. Invalid hostname.
	p33WriteFile(t, filepath.Join(root, hostnameFile), []byte("bad host/name\n"))
	if err := store.Save(Record{
		Schema:    recordSchema,
		State:     Ready,
		Completed: []Completed{{Stage: StageProductConfig, Effect: "ok"}},
		Observed:  "2026-06-01T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	rewrote, why, err = MigrateConsoleAddress(context.Background(), store, host, fixedNow)
	if err != nil || rewrote || !strings.Contains(why, "no static name") {
		t.Fatalf("invalid hostname = (%v, %q, %v), want no-static-name no-op", rewrote, why, err)
	}
}

func TestMigrateConsoleAddressRewritesLegacyDefaultP33(t *testing.T) {
	root := t.TempDir()
	storeDir := filepath.Join(root, "state")
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := Store{Dir: storeDir}
	hostname := "appliance01"
	p33WriteFile(t, filepath.Join(root, hostnameFile), []byte(hostname+"\n"))

	legacy := []byte(productDropInContent("https://" + hostname + ":9443"))
	p33WriteFile(t, filepath.Join(root, productDropIn), legacy)

	rec := Record{
		Schema: recordSchema,
		State:  Ready,
		Completed: []Completed{{
			Stage:  StageProductConfig,
			Effect: Effect("configured drop-in=" + dropInSum(legacy)),
		}},
		Observed: "2026-06-01T00:00:00Z",
	}
	if err := store.Save(rec); err != nil {
		t.Fatal(err)
	}

	// If another file declares OLIVARES_PUBLIC_URL, migration must leave it untouched.
	overridePath := filepath.Join(root, filepath.Dir(productDropIn), "override.conf")
	p33WriteFile(t, overridePath, []byte("[Service]\nEnvironment=OLIVARES_PUBLIC_URL=https://custom:8443\n"))
	fixedNow := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
	rewrote, why, err := MigrateConsoleAddress(context.Background(), store, Host{Root: root}, fixedNow)
	if err != nil || rewrote || !strings.Contains(why, publicURLKey) {
		t.Fatalf("override declared = (%v, %q, %v), want no-op naming %s", rewrote, why, err, publicURLKey)
	}
	if err := os.Remove(overridePath); err != nil {
		t.Fatal(err)
	}

	var cmds []string
	host := Host{
		Root: root,
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil, nil
		},
	}
	rewrote, why, err = MigrateConsoleAddress(context.Background(), store, host, fixedNow)
	if err != nil || !rewrote || why != "" {
		t.Fatalf("MigrateConsoleAddress = (%v, %q, %v), want (true, \"\", nil)", rewrote, why, err)
	}

	gotDropIn, err := os.ReadFile(filepath.Join(root, productDropIn))
	if err != nil {
		t.Fatal(err)
	}
	wantDropIn := productDropInContent("https://" + hostname + ":8443")
	if string(gotDropIn) != wantDropIn {
		t.Fatalf("drop-in content = %q, want %q", string(gotDropIn), wantDropIn)
	}

	updated, ok, err := store.Load()
	if err != nil || !ok {
		t.Fatalf("store.Load = (%v, %v), want ok", ok, err)
	}
	if updated.ConsoleAddressMigration == nil || updated.ConsoleAddressMigration.To != "https://"+hostname+":8443" {
		t.Fatalf("ConsoleAddressMigration = %+v, want To=https://%s:8443", updated.ConsoleAddressMigration, hostname)
	}
	wantCmds := []string{"systemctl daemon-reload", "systemctl try-restart " + productUnit}
	if !slices.Equal(cmds, wantCmds) {
		t.Fatalf("cmds = %v, want %v", cmds, wantCmds)
	}
}
