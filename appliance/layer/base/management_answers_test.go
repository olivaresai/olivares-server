// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// productHost is an installation root with what generate-product-config needs: the product
// binary, the product configuration directory and the drop-in directory the base package ships.
// Its runner stands in for the product's generator and for systemd.
func productHost(t *testing.T) Host {
	t.Helper()
	root := t.TempDir()
	place(t, root, productBinary, "#!/bin/sh\n")
	for _, dir := range []string{"/etc/olivares", filepath.Dir(productDropIn)} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == filepath.Join(root, productBinary) && len(args) > 1 && args[0] == "config" && args[1] == "generate":
			out := ""
			for i := range args[:len(args)-1] {
				if args[i] == "--out" {
					out = args[i+1]
				}
			}
			return nil, os.WriteFile(filepath.Join(root, out), []byte("# generated (profile: single-node-prod)\n"), 0o600)
		case name == "systemctl" && len(args) == 1 && args[0] == "daemon-reload":
			return nil, nil
		}
		return nil, errors.New("unexpected command " + name)
	}
	return Host{Root: root, Run: run}
}

// managementAnswers is the answers fixture with root fields added beside "source" and host fields beside
// host.network, as the answers module's own tests add them.
func managementAnswers(t *testing.T, root, host string) Input {
	t.Helper()
	doc, err := os.ReadFile("../../answers/testdata/cloud-init.json")
	if err != nil {
		t.Fatal(err)
	}
	if root != "" {
		doc = bytes.Replace(doc, []byte(`"source": "file",`), []byte(`"source": "file", `+root+`,`), 1)
	}
	if host != "" {
		doc = bytes.Replace(doc, []byte(`"network": { "mode": "dhcp" },`), []byte(`"network": { "mode": "dhcp" }, `+host+`,`), 1)
	}
	in, err := NewInput("file:/etc/olivares-appliance/answers.json", "", doc)
	if err != nil {
		t.Fatalf("the answers were refused: %v", err)
	}
	return in
}

// #4876 iii-5: host.management_interfaces alone names the interfaces bound to olivares-management, where Cockpit's
// 9090 is open. An answers file written for the removed Appliance Console still boots and keeps its meaning: its
// portal.* fields are accepted, and it selects the interfaces only when they exposed the console on them.
func TestManagementInterfaces_HostFieldSelectsAndOldPortalFieldsStillBoot(t *testing.T) {
	list := `"management_interfaces": ["eth1", "eth0"]`
	both := []string{"eth0", "eth1"}
	for _, tc := range []struct {
		name, root, host string
		want             []string
	}{
		{"the host field alone", "", list, both},
		{"an old file that exposed the console on them", `"portal": {"enabled": true, "listen": "management"}`, list, both},
		{"an old file with an empty portal object", `"portal": {}`, list, nil},
		{"an old file that turned the console off", `"portal": {"enabled": false}`, list, nil},
		{"an old file that kept the console on loopback", `"portal": {"enabled": true, "listen": "local"}`, list, nil},
		{"an old file that enabled the console without a listen", `"portal": {"enabled": true}`, list, nil},
		{"an old file with portal fields and no interface", `"portal": {"enabled": true}`, "", nil},
		{"no field at all", "", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := managementAnswers(t, tc.root, tc.host)
			if got := ManagementInterfaces(in.Answers); !slices.Equal(got, tc.want) {
				t.Fatalf("management interfaces %q, want %q", got, tc.want)
			}
		})
	}
}

// The removed console's selection file has no reader any more: first boot writes nothing under /etc/olivares-portal
// and its record names no selection, whatever portal.* fields the answers still carry.
func TestProductConfig_PublishesNoConsoleSelection(t *testing.T) {
	in := managementAnswers(t, `"portal": {"enabled": true, "listen": "management"}`, `"management_interfaces": ["eth1"]`)
	h := productHost(t)
	stage := ProductConfig{Host: h}
	effect, err := stage.Apply(context.Background(), in)
	if err != nil {
		t.Fatalf("generate-product-config refused answers with the old portal fields: %v", err)
	}
	if strings.Contains(string(effect), "portal") {
		t.Fatalf("the record names the removed console's selection: %q", effect)
	}
	if _, err := os.Lstat(filepath.Join(h.Root, "etc/olivares-portal")); !os.IsNotExist(err) {
		t.Fatalf("first boot made the removed console's directory: %v", err)
	}
	if err := stage.Verify(context.Background(), in, effect); err != nil {
		t.Fatalf("the configuration does not verify against its record: %v", err)
	}
}
