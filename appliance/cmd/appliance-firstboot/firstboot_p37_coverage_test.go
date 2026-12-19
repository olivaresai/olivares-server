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

	"github.com/olivaresai/olivares/appliance/layer/base"
)

func TestRunUsageAndInvalidArgsP37(t *testing.T) {
	badArgSets := [][]string{
		nil,
		{},
		{"unknown-subcommand"},
		{"apply", "extra"},
		{"status", "extra"},
		{"reconcile", "extra"},
		{"plan", "extra"},
		{"check-template"},
		{"check-template", ""},
		{"check-template", "/tmp", "extra"},
		{"console-port", "extra"},
		{"console-setup", "extra"},
		{"desktop-setup", "extra"},
	}
	for _, args := range badArgSets {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 {
			t.Errorf("run(%v) exit = %d, want 2", args, code)
		}
		if !strings.Contains(errOut.String(), "usage: appliance-firstboot") {
			t.Errorf("run(%v) stderr = %q, want usage line", args, errOut.String())
		}
		if out.Len() != 0 {
			t.Errorf("run(%v) wrote to stdout: %q", args, out.String())
		}
	}
}

func TestCheckTemplateCleanAndFindingsP37(t *testing.T) {
	// Clean root with empty machine-id passes with exit 0.
	cleanRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cleanRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanRoot, "etc", "machine-id"), []byte("uninitialized\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"check-template", cleanRoot}, &out, &errOut); code != 0 {
		t.Fatalf("clean check-template exit = %d, stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "clean template: no instance identity") {
		t.Errorf("clean stdout = %q", out.String())
	}

	// Dirty root with an SSH host key exits 1 and names the identity.
	dirtyRoot := t.TempDir()
	sshDir := filepath.Join(dirtyRoot, "etc", "ssh")
	if err := os.MkdirAll(sshDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "ssh_host_ed25519_key"), []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := checkTemplate(dirtyRoot, &out, &errOut); code != 1 {
		t.Fatalf("dirty check-template exit = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "instance identity present: SSH host key ssh_host_ed25519_key") {
		t.Errorf("dirty stdout = %q", out.String())
	}
}

func TestRefusedRecordAndReconcileOutcomeP37(t *testing.T) {
	if refusedRecord(nil) {
		t.Error("refusedRecord(nil) = true, want false")
	}
	if refusedRecord(errors.New("plain error")) {
		t.Error("refusedRecord(plain) = true, want false")
	}
	if !refusedRecord(&base.SchemaError{Found: "v99"}) {
		t.Error("refusedRecord(*base.SchemaError) = false, want true")
	}

	code, line := reconcileOutcome(base.Record{}, nil)
	if code != 0 || !strings.Contains(line, reconcileNext) {
		t.Errorf("reconcileOutcome(nil) = (%d, %q)", code, line)
	}
	code, line = reconcileOutcome(base.Record{}, base.Refuse("already started"))
	if code != 1 || !strings.Contains(line, "already started") {
		t.Errorf("reconcileOutcome(Refuse) = (%d, %q)", code, line)
	}
	code, line = reconcileOutcome(base.Record{}, errors.New("io failure"))
	if code != 2 || !strings.Contains(line, "io failure") {
		t.Errorf("reconcileOutcome(io) = (%d, %q)", code, line)
	}
}

func TestConsoleBannerWithLANLinkP37(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, base.ConsoleIssueDir), 0o700); err != nil {
		t.Fatal(err)
	}
	step := base.ConsoleBanner{
		Host:     base.Host{Root: root},
		Hostname: func() (string, error) { return "appliance-p37", nil },
		Interfaces: func() ([]base.NetInterfaceInfo, error) {
			return []base.NetInterfaceInfo{
				{Name: "eth0", Up: true, Running: true, IPv4: []string{"192.0.2.42"}},
			}, nil
		},
		DefaultRouteInterfaces: func() ([]string, error) { return []string{"eth0"}, nil },
	}
	var out, errOut bytes.Buffer
	if code := consoleBanner(step, &out, &errOut); code != 0 {
		t.Fatalf("consoleBanner exit = %d, stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "LAN 192.0.2.42") || !strings.Contains(out.String(), "appliance-p37.local") {
		t.Errorf("consoleBanner stdout = %q", out.String())
	}
}

func TestMigrateConsoleAddressAndHandOverSchemaErrorP37(t *testing.T) {
	root := t.TempDir()
	store := base.Store{Dir: filepath.Join(root, "state")}
	if err := os.MkdirAll(store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Write a record with an unknown schema version to trigger SchemaError -> exit 1.
	futureRec := []byte(`{"schema":"olivares-appliance-firstboot/v99","state":"pending"}`)
	if err := os.WriteFile(filepath.Join(store.Dir, "state.json"), futureRec, 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := migrateConsoleAddress(context.Background(), store, base.Host{Root: root}, &out, &errOut); code != 1 {
		t.Errorf("migrateConsoleAddress future schema exit = %d, want 1 (stderr=%q)", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := handOverHostSettings(store, base.HostSettingsHandoff{Host: base.Host{Root: root}}, &out, &errOut); code != 1 {
		t.Errorf("handOverHostSettings future schema exit = %d, want 1 (stderr=%q)", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "host handoff refused:") {
		t.Errorf("handOverHostSettings stderr = %q", errOut.String())
	}
}
