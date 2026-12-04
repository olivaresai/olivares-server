// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/appliance/layer/base"
	"github.com/olivaresai/olivares/core/secure"
)

func TestReconcile_ExitsByOutcomeAndNamesTheUnitToRunNext(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code int
		says string
	}{
		{"reconciled", nil, 0, "sudo systemctl start olivares-appliance-firstboot.service"},
		{"refused: the product may have started", base.Refuse("the product may have started"), 1, "cannot reconcile: refused"},
		{"refused: another record schema", &base.SchemaError{Found: "olivares-appliance-firstboot/v9"}, 1, "v9"},
		{"pending: no carrier", base.Wait("no answers carrier is present"), 2, "cannot reconcile: pending"},
		{"the record cannot be written", errors.New("disk full"), 2, "disk full"},
	}
	for _, tc := range cases {
		code, line := reconcileOutcome(base.Record{}, tc.err)
		if code != tc.code || !strings.Contains(line, tc.says) {
			t.Fatalf("%s: exit %d %q, want %d and %q", tc.name, code, line, tc.code, tc.says)
		}
	}
	if code, line := reconcileOutcome(base.Record{}, nil); code != 0 || strings.Contains(line, "appliance-firstboot apply") {
		t.Fatalf("the next step runs outside the unit: %q", line)
	}
}

func TestHandOverHostSettingsCommand_RequiresVerifiedRecord(t *testing.T) {
	for _, verified := range []bool{false, true} {
		t.Run(map[bool]string{false: "unverified", true: "verified"}[verified], func(t *testing.T) {
			root := t.TempDir()
			store := base.Store{Dir: filepath.Join(root, "state")}
			if err := os.MkdirAll(store.Dir, 0700); err != nil {
				t.Fatal(err)
			}
			rec := base.Record{Schema: "olivares-appliance-firstboot/v1", State: base.Pending}
			if verified {
				rec.Completed = []base.Completed{{Stage: base.StageHostSettings, Effect: "verified"}}
			}
			if err := store.Save(rec); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			code := handOverHostSettings(store, base.HostSettingsHandoff{Host: base.Host{Root: root}}, &output, &output)
			_, err := os.Stat(filepath.Join(root, base.HostOwnerFile))
			if verified {
				if code != 0 || err != nil {
					t.Fatalf("verified handoff failed: %d %v", code, err)
				}
			} else if code != 1 || !os.IsNotExist(err) {
				t.Fatalf("unverified handoff had effect: %d %v", code, err)
			}
		})
	}
	root := t.TempDir()
	var output bytes.Buffer
	if code := handOverHostSettings(base.Store{Dir: filepath.Join(root, "state")}, base.HostSettingsHandoff{Host: base.Host{Root: root}}, &output, &output); code != 1 {
		t.Fatalf("missing record exit %d", code)
	}
}

func TestHandOverHostSettingsCommand_UsesTheExistingLock(t *testing.T) {
	root := t.TempDir()
	store := base.Store{Dir: filepath.Join(root, "state")}
	unlock, err := store.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	var out bytes.Buffer
	if code := handOverHostSettings(store, base.HostSettingsHandoff{Host: base.Host{Root: root}}, &out, &out); code != 2 {
		t.Fatalf("contending handoff exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(root, base.HostOwnerFile)); !os.IsNotExist(err) {
		t.Fatal("contending handoff touched owner file")
	}
}

func consoleHost(t *testing.T, engineStarted bool) base.Host {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, base.ConsoleTLSDir), 0o755); err != nil {
		t.Fatal(err)
	}
	// The unit's RuntimeDirectory, where the step writes the authority's fingerprint for the login screen.
	if err := os.MkdirAll(filepath.Join(root, base.ConsoleIssueDir), 0o700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(root, base.ProductDataDir)
	if err := os.MkdirAll(data, 0o750); err != nil {
		t.Fatal(err)
	}
	if engineStarted {
		if _, _, err := secure.EnsureTLSCert(filepath.Join(data, "tls.crt"), filepath.Join(data, "tls.key")); err != nil {
			t.Fatal(err)
		}
	}
	return base.Host{Root: root}
}

func TestConsoleCertificateCommand_ExitsByOutcome(t *testing.T) {
	var out, errOut bytes.Buffer
	host := consoleHost(t, true)
	if code := consoleCertificate(context.Background(), base.ConsoleCertificate{Host: host}, &out, &errOut); code != 0 {
		t.Fatalf("issue exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "issued") || !strings.Contains(out.String(), "sha256:") {
		t.Errorf("first run says %q", out.String())
	}
	if !strings.Contains(out.String(), "the login screen shows the authority's SHA-256 ") {
		t.Errorf("first run does not say the login screen shows the authority: %q", out.String())
	}
	out.Reset()
	if code := consoleCertificate(context.Background(), base.ConsoleCertificate{Host: host}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "unchanged") {
		t.Errorf("second run: exit %d, %q", code, out.String())
	}

	// The product has not made its CA: a failed unit, with the reason, and nothing written.
	out.Reset()
	errOut.Reset()
	waiting := consoleHost(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if code := consoleCertificate(ctx, base.ConsoleCertificate{Host: waiting, Poll: 10 * time.Millisecond}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "local CA") {
		t.Errorf("no CA: exit %d, %q", code, errOut.String())
	}
	if entries, _ := os.ReadDir(filepath.Join(waiting.Root, base.ConsoleTLSDir)); len(entries) != 0 {
		t.Errorf("files written without a CA: %v", entries)
	}
}

func TestConsoleBannerCommand_IsOneOfTheUsageForms(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"console-banner", "extra"}, &out, &errOut); code != 2 {
		t.Fatalf("an argument was accepted: exit %d", code)
	}
	if !strings.Contains(errOut.String(), "console-banner") {
		t.Errorf("the usage does not name console-banner: %q", errOut.String())
	}
}

func TestConsoleBannerCommand_ExitsByOutcome(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, base.ConsoleIssueDir), 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	step := base.ConsoleBanner{
		Host:     base.Host{Root: root},
		Hostname: func() (string, error) { return "olivares-r5.lan", nil },
		Interfaces: func() ([]base.NetInterfaceInfo, error) {
			return []base.NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
			}, nil
		},
		DefaultRouteInterfaces: func() ([]string, error) { return nil, nil },
	}
	if code := consoleBanner(step, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "no LAN link") || !strings.Contains(out.String(), "https://olivares-r5.local:8443/setup") {
		t.Errorf("unexpected output: %q", out.String())
	}
	// Missing runtime directory exits 1.
	out.Reset()
	errOut.Reset()
	if code := consoleBanner(base.ConsoleBanner{Host: base.Host{Root: t.TempDir()}}, &out, &errOut); code != 1 {
		t.Fatalf("missing runtime dir exit %d, want 1", code)
	}
}

func TestConsoleCertificateCommand_IsOneOfTheUsageForms(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"console-certificate", "extra"}, &out, &errOut); code != 2 {
		t.Fatalf("an argument was accepted: exit %d", code)
	}
	if !strings.Contains(errOut.String(), "console-certificate") {
		t.Errorf("the usage does not name the command: %q", errOut.String())
	}
}

func TestMigrateConsoleAddressCommand_IsOneOfTheUsageForms(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"migrate-console-address", "extra"}, &out, &errOut); code != 2 {
		t.Fatalf("an argument was accepted: exit %d", code)
	}
	if !strings.Contains(errOut.String(), "migrate-console-address") {
		t.Errorf("the usage does not name the command: %q", errOut.String())
	}
}

// The package's postinstall runs the step on every upgrade: an address it leaves is not a failure,
// and a contended lock is one the scriptlet reports.
func TestMigrateConsoleAddressCommand_ExitsByOutcome(t *testing.T) {
	root := t.TempDir()
	store := base.Store{Dir: filepath.Join(root, "state")}
	var out, errOut bytes.Buffer
	if code := migrateConsoleAddress(context.Background(), store, base.Host{Root: root}, &out, &errOut); code != 0 {
		t.Fatalf("no record: exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "left as it is") {
		t.Errorf("no record: says %q", out.String())
	}
	unlock, err := store.Lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	out.Reset()
	errOut.Reset()
	if code := migrateConsoleAddress(context.Background(), store, base.Host{Root: root}, &out, &errOut); code != 2 {
		t.Fatalf("contended lock: exit %d", code)
	}
}
