// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/base"
)

func TestRunInvalidArgsPrintsUsageP31(t *testing.T) {
	cases := [][]string{
		nil,
		{"unknown"},
		{"apply", "extra"},
		{"status", "extra"},
		{"reconcile", "extra"},
		{"plan", "extra"},
		{"console-port", "extra"},
		{"console-setup", "extra"},
		{"desktop-setup", "extra"},
		{"hand-over-host-settings", "extra"},
		{"check-template"},
		{"check-template", ""},
		{"check-template", "/tmp", "extra"},
	}
	for _, args := range cases {
		var out, errOut bytes.Buffer
		code := run(args, &out, &errOut)
		if code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
		if out.Len() != 0 {
			t.Errorf("run(%q) stdout = %q, want empty", args, out.String())
		}
		if !strings.Contains(errOut.String(), usage) {
			t.Errorf("run(%q) stderr = %q, want usage", args, errOut.String())
		}
	}
}

func TestRefusedRecordDetectsSchemaErrorP31(t *testing.T) {
	if refusedRecord(nil) {
		t.Fatal("refusedRecord(nil) = true, want false")
	}
	if refusedRecord(errors.New("plain error")) {
		t.Fatal("refusedRecord(plain) = true, want false")
	}
	schemaErr := &base.SchemaError{Found: "olivares-appliance-firstboot/v99"}
	if !refusedRecord(schemaErr) {
		t.Fatal("refusedRecord(SchemaError) = false, want true")
	}
	if !refusedRecord(fmt.Errorf("wrapped: %w", schemaErr)) {
		t.Fatal("refusedRecord(wrapped SchemaError) = false, want true")
	}
}

func TestCheckTemplateCleanAndDirtyRootsP31(t *testing.T) {
	cleanRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cleanRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cleanRoot, "etc", "machine-id"), []byte("uninitialized\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if code := run([]string{"check-template", cleanRoot}, &out, &errOut); code != 0 {
		t.Fatalf("clean root exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "clean template: no instance identity") {
		t.Fatalf("clean root stdout = %q", out.String())
	}

	dirtyRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dirtyRoot, "etc", "ssh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyRoot, "etc", "machine-id"), []byte("0123456789abcdef0123456789abcdef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirtyRoot, "etc", "ssh", "ssh_host_ed25519_key"), []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errOut.Reset()
	if code := checkTemplate(dirtyRoot, &out, &errOut); code != 1 {
		t.Fatalf("dirty root exit %d, want 1 (stderr=%q)", code, errOut.String())
	}
	if !strings.Contains(out.String(), "instance identity present: machine-id") ||
		!strings.Contains(out.String(), "ssh_host_ed25519_key") {
		t.Fatalf("dirty root stdout = %q, want machine-id and ssh host key findings", out.String())
	}
}

func TestConsoleSetupAndDesktopSetupErrorPathsP31(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := consoleSetup(base.ConsoleSetup{Host: base.Host{Root: t.TempDir()}}, &out, &errOut); code != 1 {
		t.Fatalf("consoleSetup on empty root exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "console setup:") {
		t.Fatalf("consoleSetup stderr = %q, want prefix", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := desktopSetup(base.DesktopSetup{Host: base.Host{Root: t.TempDir()}}, &out, &errOut); code != 1 {
		t.Fatalf("desktopSetup on empty root exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "desktop setup:") {
		t.Fatalf("desktopSetup stderr = %q, want prefix", errOut.String())
	}
}

func TestConsoleBannerWithLANInterfaceP31(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, base.ConsoleIssueDir), 0o700); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	step := base.ConsoleBanner{
		Host:     base.Host{Root: root},
		Hostname: func() (string, error) { return "node-02.example.internal", nil },
		Interfaces: func() ([]base.NetInterfaceInfo, error) {
			return []base.NetInterfaceInfo{
				{Name: "eth0", Up: true, Running: true, IPv4: []string{"192.0.2.55"}},
			}, nil
		},
		DefaultRouteInterfaces: func() ([]string, error) { return []string{"eth0"}, nil },
	}
	if code := consoleBanner(step, &out, &errOut); code != 0 {
		t.Fatalf("consoleBanner exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "console banner: LAN 192.0.2.55") ||
		!strings.Contains(out.String(), "https://node-02.local:8443/setup") {
		t.Fatalf("consoleBanner stdout = %q", out.String())
	}
}
