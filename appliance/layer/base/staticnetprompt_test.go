// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/olivaresai/olivares/appliance/answers"
)

func staticNetTestHost(t *testing.T, withToken, withAdmin bool) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ProductDataDir), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if withToken {
		if err := os.WriteFile(filepath.Join(root, ProductDataDir, "setup.token"), []byte("hash\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	groupContent := "root:x:0:\nwheel:x:10:\n"
	if withAdmin {
		groupContent = "root:x:0:\nwheel:x:10:alice\n"
	}
	if err := os.WriteFile(filepath.Join(root, "/etc/group"), []byte(groupContent), 0o644); err != nil {
		t.Fatal(err)
	}
	passwdContent := "root:x:0:0:root:/root:/bin/bash\nolivares:x:990:990:Olivares:/var/lib/olivares:/sbin/nologin\n"
	if err := os.WriteFile(filepath.Join(root, "/etc/passwd"), []byte(passwdContent), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func staticNetEligiblePrompt(root string, run func(context.Context, string, ...string) ([]byte, error)) StaticNetPrompt {
	return StaticNetPrompt{
		Host:     Host{Root: root, Run: run},
		Hostname: func() (string, error) { return "olivares-node", nil },
		Interfaces: func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "ens3", Up: true, Running: true},
			}, nil
		},
		DefaultRouteInterfaces: func() ([]string, error) { return nil, nil },
		ManagementInterfaces:   func() []string { return nil },
		TTYPath:                func() (string, error) { return "/dev/tty1", nil },
	}
}

func TestStaticNetPrompt_PreSetupGuard(t *testing.T) {
	t.Run("eligible on tty1 pre-setup without IPv4", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		p := staticNetEligiblePrompt(root, nil)
		if err := p.CheckEligibility(); err != nil {
			t.Fatalf("expected eligible pre-setup host, got %v", err)
		}
	})

	t.Run("refuses serial console ttyS0", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		p := staticNetEligiblePrompt(root, nil)
		p.TTYPath = func() (string, error) { return "/dev/ttyS0", nil }
		if err := p.CheckEligibility(); !errors.Is(err, ErrStaticNetNotTTY1) {
			t.Fatalf("got %v, want ErrStaticNetNotTTY1", err)
		}
	})

	t.Run("refuses pseudo-terminal and tty read error", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		p := staticNetEligiblePrompt(root, nil)
		p.TTYPath = func() (string, error) { return "/dev/pts/0", nil }
		if err := p.CheckEligibility(); !errors.Is(err, ErrStaticNetNotTTY1) {
			t.Fatalf("pts: got %v, want ErrStaticNetNotTTY1", err)
		}
		p.TTYPath = func() (string, error) { return "", errors.New("not a symlink") }
		if err := p.CheckEligibility(); !errors.Is(err, ErrStaticNetNotTTY1) {
			t.Fatalf("error: got %v, want ErrStaticNetNotTTY1", err)
		}
	})

	t.Run("refuses once setup is complete with olivares.db", func(t *testing.T) {
		root := staticNetTestHost(t, false, false)
		if err := os.WriteFile(filepath.Join(root, ProductDataDir, "olivares.db"), []byte("db"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := staticNetEligiblePrompt(root, nil)
		if err := p.CheckEligibility(); !errors.Is(err, ErrStaticNetSetupComplete) {
			t.Fatalf("got %v, want ErrStaticNetSetupComplete", err)
		}
	})

	t.Run("refuses when host-admin.closed exists even if setup.token lingers", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		if err := os.MkdirAll(filepath.Join(root, "/etc/olivares-appliance"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "/etc/olivares-appliance/host-admin.closed"), []byte("closed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		p := staticNetEligiblePrompt(root, nil)
		if err := p.CheckEligibility(); !errors.Is(err, ErrStaticNetSetupComplete) {
			t.Fatalf("got %v, want ErrStaticNetSetupComplete", err)
		}
	})

	t.Run("refuses when setup.token is absent", func(t *testing.T) {
		root := staticNetTestHost(t, false, false)
		p := staticNetEligiblePrompt(root, nil)
		if err := p.CheckEligibility(); !errors.Is(err, ErrStaticNetTokenMissing) {
			t.Fatalf("got %v, want ErrStaticNetTokenMissing", err)
		}
	})

	t.Run("refuses when wheel administrator exists", func(t *testing.T) {
		root := staticNetTestHost(t, true, true)
		p := staticNetEligiblePrompt(root, nil)
		if err := p.CheckEligibility(); !errors.Is(err, ErrStaticNetAdminExists) {
			t.Fatalf("got %v, want ErrStaticNetAdminExists", err)
		}
	})

	t.Run("refuses when etc/group is unreadable (fails closed)", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		if err := os.Remove(filepath.Join(root, "/etc/group")); err != nil {
			t.Fatal(err)
		}
		p := staticNetEligiblePrompt(root, nil)
		if err := p.CheckEligibility(); err == nil {
			t.Fatal("expected error when /etc/group is missing")
		}
	})

	t.Run("refuses when LAN IPv4 is already assigned", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		p := staticNetEligiblePrompt(root, nil)
		p.Interfaces = func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{
				{Name: "ens3", Up: true, Running: true, IPv4: []string{"192.0.2.10"}},
			}, nil
		}
		if err := p.CheckEligibility(); !errors.Is(err, ErrStaticNetAlreadyAssigned) {
			t.Fatalf("got %v, want ErrStaticNetAlreadyAssigned", err)
		}
	})
}

func TestBuildStaticNetworkConfig_Validation(t *testing.T) {
	cfg, err := BuildStaticNetworkConfig("ens3", "192.0.2.10/24", "192.0.2.1", "192.0.2.53, 198.51.100.53")
	if err != nil {
		t.Fatalf("valid full config rejected: %v", err)
	}
	if cfg.Mode != "static" || len(cfg.Interfaces) != 1 || cfg.Interfaces[0].Name != "ens3" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if cfg.Interfaces[0].IPv4.Gateway == nil || *cfg.Interfaces[0].IPv4.Gateway != "192.0.2.1" {
		t.Fatalf("unexpected gateway: %+v", cfg.Interfaces[0].IPv4.Gateway)
	}
	if cfg.DNS == nil || !slices.Equal(cfg.DNS.Servers, []string{"192.0.2.53", "198.51.100.53"}) {
		t.Fatalf("unexpected DNS: %+v", cfg.DNS)
	}

	minimal, err := BuildStaticNetworkConfig("ens3", "192.0.2.10/24", "", "")
	if err != nil {
		t.Fatalf("valid minimal config rejected: %v", err)
	}
	if minimal.Interfaces[0].IPv4.Gateway != nil || minimal.DNS != nil {
		t.Fatalf("expected nil gateway and DNS, got %+v", minimal)
	}

	rejectCases := []struct {
		name, iface, cidr, gw, dns string
	}{
		{"empty cidr", "ens3", "", "", ""},
		{"missing prefix", "ens3", "192.0.2.10", "", ""},
		{"zero prefix", "ens3", "192.0.2.10/0", "", ""},
		{"loopback address", "ens3", "127.0.0.1/8", "", ""},
		{"ipv6 in ipv4 field", "ens3", "2001:db8::10/64", "", ""},
		{"gateway off link", "ens3", "192.0.2.10/24", "198.51.100.1", ""},
		{"gateway equals address", "ens3", "192.0.2.10/24", "192.0.2.10", ""},
		{"gateway invalid", "ens3", "192.0.2.10/24", "not-an-ip", ""},
		{"dns loopback", "ens3", "192.0.2.10/24", "", "127.0.0.1"},
		{"dns duplicate", "ens3", "192.0.2.10/24", "", "192.0.2.53,192.0.2.53"},
		{"dns hostname", "ens3", "192.0.2.10/24", "", "dns.example.test"},
		{"loopback iface", "lo", "192.0.2.10/24", "", ""},
		{"path traversal iface", "../ens3", "192.0.2.10/24", "", ""},
		{"empty iface", "", "192.0.2.10/24", "", ""},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := BuildStaticNetworkConfig(tc.iface, tc.cidr, tc.gw, tc.dns); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}
}

func TestRenderStaticNMKeyfile(t *testing.T) {
	t.Run("full ipv4 with gateway and dns", func(t *testing.T) {
		cfg, err := BuildStaticNetworkConfig("ens3", "192.0.2.10/24", "192.0.2.1", "192.0.2.53 198.51.100.53")
		if err != nil {
			t.Fatal(err)
		}
		connID, filename, content, err := RenderStaticNMKeyfile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if connID != "olivares-static-ens3" || filename != "olivares-static-ens3.nmconnection" {
			t.Fatalf("got connID=%q filename=%q", connID, filename)
		}
		for _, want := range []string{
			"[connection]\n",
			"id=olivares-static-ens3\n",
			"type=ethernet\n",
			"interface-name=ens3\n",
			"autoconnect=true\n",
			"[ipv4]\n",
			"method=manual\n",
			"address1=192.0.2.10/24,192.0.2.1\n",
			"dns=192.0.2.53;198.51.100.53;\n",
			"ignore-auto-dns=true\n",
			"[ipv6]\n",
			"method=auto\n",
		} {
			if !strings.Contains(content, want) {
				t.Errorf("keyfile missing %q:\n%s", want, content)
			}
		}
		if strings.Contains(content, "method=disabled") {
			t.Errorf("keyfile must not disable IPv6 by default:\n%s", content)
		}
		// Deterministic UUID across repeated renders.
		_, _, second, err := RenderStaticNMKeyfile(cfg)
		if err != nil || second != content {
			t.Fatalf("keyfile render is not deterministic")
		}
	})

	t.Run("minimal without gateway or dns", func(t *testing.T) {
		cfg, err := BuildStaticNetworkConfig("ens4", "192.0.2.20/24", "", "")
		if err != nil {
			t.Fatal(err)
		}
		_, _, content, err := RenderStaticNMKeyfile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(content, "address1=192.0.2.20/24\n") {
			t.Errorf("unexpected address1 line:\n%s", content)
		}
		if strings.Contains(content, "dns=") || strings.Contains(content, "ignore-auto-dns=") {
			t.Errorf("minimal keyfile should not emit DNS keys:\n%s", content)
		}
		if !strings.Contains(content, "[ipv6]\nmethod=auto\n") || strings.Contains(content, "method=disabled") {
			t.Errorf("minimal keyfile should keep IPv6 method=auto:\n%s", content)
		}
	})

	t.Run("ipv4 and ipv6 dns split by family", func(t *testing.T) {
		cfg, err := BuildStaticNetworkConfig("ens3", "192.0.2.10/24", "", "192.0.2.53, 2001:db8::53")
		if err != nil {
			t.Fatal(err)
		}
		_, _, content, err := RenderStaticNMKeyfile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(content, "dns=192.0.2.53;\n") || !strings.Contains(content, "[ipv6]\nmethod=auto\ndns=2001:db8::53;\n") {
			t.Errorf("unexpected DNS split:\n%s", content)
		}
	})

	t.Run("rejects unvalidated direct answers.Network", func(t *testing.T) {
		invalid := answers.Network{Mode: "dhcp"}
		if _, _, _, err := RenderStaticNMKeyfile(invalid); err == nil {
			t.Fatal("dhcp config accepted by RenderStaticNMKeyfile")
		}
	})
}

func TestStaticNetPrompt_RunAppliesKeyfileReloadsAndRefreshes(t *testing.T) {
	root := staticNetTestHost(t, true, false)
	var commands [][]string
	runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
		commands = append(commands, append([]string{name}, args...))
		return nil, nil
	}
	p := staticNetEligiblePrompt(root, runner)

	input := strings.NewReader("\n192.0.2.10/24\n192.0.2.1\n192.0.2.53\n")
	var out bytes.Buffer
	if err := p.Run(context.Background(), input, &out); err != nil {
		t.Fatalf("Run failed: %v\noutput:\n%s", err, out.String())
	}

	keyfilePath := filepath.Join(root, NMConnectionsDir, "olivares-static-ens3.nmconnection")
	info, err := os.Stat(keyfilePath)
	if err != nil {
		t.Fatalf("keyfile not written: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("keyfile mode %04o, want 0600", perm)
	}
	data, err := os.ReadFile(keyfilePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "address1=192.0.2.10/24,192.0.2.1\n") {
		t.Fatalf("unexpected keyfile content:\n%s", data)
	}

	wantCmds := [][]string{
		{"nmcli", "connection", "reload"},
		{"nmcli", "connection", "up", "olivares-static-ens3"},
		{"systemctl", "start", "olivares-console-banner.service", "olivares-console-setup.service"},
	}
	if len(commands) != len(wantCmds) {
		t.Fatalf("commands = %v, want %v", commands, wantCmds)
	}
	for i := range wantCmds {
		if !slices.Equal(commands[i], wantCmds[i]) {
			t.Fatalf("command[%d] = %v, want %v", i, commands[i], wantCmds[i])
		}
	}
	if !strings.Contains(out.String(), "https://192.0.2.10:8443/setup") {
		t.Errorf("stdout missing setup URL:\n%s", out.String())
	}
}

func TestStaticNetPrompt_RunRetriesInvalidInputThenSucceeds(t *testing.T) {
	root := staticNetTestHost(t, true, false)
	refreshed := false
	p := staticNetEligiblePrompt(root, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return nil, nil
	})
	p.Refresh = func(context.Context) error {
		refreshed = true
		return nil
	}

	// Attempt 1: bad CIDR; Attempt 2: valid CIDR with no gateway or DNS.
	input := strings.NewReader("ens3\nnot-a-cidr\n\n\nens3\n192.0.2.15/24\n\n\n")
	var out bytes.Buffer
	if err := p.Run(context.Background(), input, &out); err != nil {
		t.Fatalf("expected retry to succeed, got %v\noutput:\n%s", err, out.String())
	}
	if !refreshed {
		t.Fatal("expected Refresh hook to be called")
	}
	if !strings.Contains(out.String(), "Invalid network settings:") {
		t.Errorf("expected validation error message on first attempt:\n%s", out.String())
	}
}

func TestStaticNetPrompt_SafeExitPaths(t *testing.T) {
	assertNoSideEffects := func(t *testing.T, root string, ran int) {
		t.Helper()
		if ran != 0 {
			t.Fatalf("expected 0 commands run, got %d", ran)
		}
		entries, err := os.ReadDir(filepath.Join(root, NMConnectionsDir))
		if err == nil && len(entries) != 0 {
			t.Fatalf("unexpected keyfiles written: %v", entries)
		}
	}

	t.Run("operator cancels", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		ran := 0
		p := staticNetEligiblePrompt(root, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			ran++
			return nil, nil
		})
		var out bytes.Buffer
		err := p.Run(context.Background(), strings.NewReader("ens3\ncancel\n"), &out)
		if !errors.Is(err, ErrStaticNetCancelled) {
			t.Fatalf("got %v, want ErrStaticNetCancelled", err)
		}
		assertNoSideEffects(t, root, ran)
	})

	t.Run("EOF cancels cleanly", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		ran := 0
		p := staticNetEligiblePrompt(root, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			ran++
			return nil, nil
		})
		var out bytes.Buffer
		err := p.Run(context.Background(), strings.NewReader(""), &out)
		if !errors.Is(err, ErrStaticNetCancelled) {
			t.Fatalf("got %v, want ErrStaticNetCancelled", err)
		}
		assertNoSideEffects(t, root, ran)
	})

	t.Run("no carrier-active non-virtual NIC", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		ran := 0
		p := staticNetEligiblePrompt(root, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			ran++
			return nil, nil
		})
		p.Interfaces = func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "ens3", Up: true, Running: false},
			}, nil
		}
		var out bytes.Buffer
		err := p.Run(context.Background(), strings.NewReader(""), &out)
		if !errors.Is(err, ErrStaticNetNoCarrier) {
			t.Fatalf("got %v, want ErrStaticNetNoCarrier", err)
		}
		assertNoSideEffects(t, root, ran)
	})

	t.Run("exhausted invalid attempts exit without writing", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		ran := 0
		p := staticNetEligiblePrompt(root, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			ran++
			return nil, nil
		})
		var out bytes.Buffer
		err := p.Run(context.Background(), strings.NewReader("bad0\nbad1\nbad2\n"), &out)
		if err == nil {
			t.Fatal("expected error after exhausting invalid interface attempts")
		}
		assertNoSideEffects(t, root, ran)
	})

	t.Run("ApplyStaticNetwork direct call refuses post-setup", func(t *testing.T) {
		root := staticNetTestHost(t, false, true)
		ran := 0
		p := staticNetEligiblePrompt(root, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			ran++
			return nil, nil
		})
		cfg, err := BuildStaticNetworkConfig("ens3", "192.0.2.10/24", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.ApplyStaticNetwork(context.Background(), cfg); !errors.Is(err, ErrStaticNetTokenMissing) {
			t.Fatalf("got %v, want ErrStaticNetTokenMissing", err)
		}
		assertNoSideEffects(t, root, ran)
	})
}

func TestStaticNetPrompt_ApplyRollsBackKeyfileOnFailure(t *testing.T) {
	t.Run("removes keyfile and reloads NM when nmcli connection up fails", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		var commands [][]string
		runner := func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := append([]string{name}, args...)
			commands = append(commands, cmd)
			if len(args) >= 2 && args[0] == "connection" && args[1] == "up" {
				return []byte("Error: Connection activation failed"), errors.New("exit status 4")
			}
			return nil, nil
		}
		p := staticNetEligiblePrompt(root, runner)
		cfg, err := BuildStaticNetworkConfig("ens3", "192.0.2.10/24", "192.0.2.1", "192.0.2.53")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.ApplyStaticNetwork(context.Background(), cfg); err == nil {
			t.Fatal("expected error when nmcli connection up fails")
		}
		keyfilePath := filepath.Join(root, NMConnectionsDir, "olivares-static-ens3.nmconnection")
		if _, err := os.Stat(keyfilePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("broken keyfile must be removed on nmcli up failure, stat err = %v", err)
		}
		wantCmds := [][]string{
			{"nmcli", "connection", "reload"},
			{"nmcli", "connection", "up", "olivares-static-ens3"},
			{"nmcli", "connection", "reload"},
		}
		if len(commands) != len(wantCmds) {
			t.Fatalf("commands = %v, want %v", commands, wantCmds)
		}
		for i := range wantCmds {
			if !slices.Equal(commands[i], wantCmds[i]) {
				t.Fatalf("command[%d] = %v, want %v", i, commands[i], wantCmds[i])
			}
		}
	})

	t.Run("removes keyfile when initial nmcli connection reload fails", func(t *testing.T) {
		root := staticNetTestHost(t, true, false)
		runner := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("Error: NetworkManager is not running"), errors.New("exit status 1")
		}
		p := staticNetEligiblePrompt(root, runner)
		cfg, err := BuildStaticNetworkConfig("ens3", "192.0.2.10/24", "", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.ApplyStaticNetwork(context.Background(), cfg); err == nil {
			t.Fatal("expected error when nmcli connection reload fails")
		}
		keyfilePath := filepath.Join(root, NMConnectionsDir, "olivares-static-ens3.nmconnection")
		if _, err := os.Stat(keyfilePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("keyfile must be removed on nmcli reload failure, stat err = %v", err)
		}
	})
}

func TestStaticNetPrompt_CheckEligibilityFailsClosedOnInterfaceError(t *testing.T) {
	root := staticNetTestHost(t, true, false)
	p := staticNetEligiblePrompt(root, nil)
	p.Interfaces = func() ([]NetInterfaceInfo, error) {
		return nil, errors.New("netlink unavailable")
	}
	err := p.CheckEligibility()
	if err == nil || !strings.Contains(err.Error(), "cannot inspect host network interfaces") {
		t.Fatalf("CheckEligibility = %v, want interface inspection error", err)
	}
}

func TestStaticNetPrompt_UnitAndSELinuxWiring(t *testing.T) {
	unit, _ := readUnit(t, "appliance/layer/base/units/olivares-static-net-prompt.service")
	pathUnit, _ := readUnit(t, "appliance/layer/base/units/olivares-static-net-prompt.path")
	consoleSetupUnit, _ := readUnit(t, "appliance/layer/base/units/olivares-console-setup.service")
	firstBoot, _ := readUnit(t, firstBootUnitPath)
	if slices.Contains(firstBoot["Wants"], "olivares-static-net-prompt.service") {
		t.Fatalf("first boot must not directly want olivares-static-net-prompt.service (got %q)", firstBoot["Wants"])
	}
	if !slices.Contains(consoleSetupUnit["Wants"], "olivares-static-net-prompt.path") {
		t.Fatalf("olivares-console-setup.service wants %q, missing olivares-static-net-prompt.path", consoleSetupUnit["Wants"])
	}
	for _, cond := range []string{"/dev/tty1", "!/etc/olivares-appliance/host-admin.closed"} {
		if !slices.Contains(pathUnit["ConditionPathExists"], cond) {
			t.Errorf("olivares-static-net-prompt.path missing ConditionPathExists=%s (got %q)", cond, pathUnit["ConditionPathExists"])
		}
	}
	if got, _ := pathUnit.last("PathExists"); got != "/run/olivares-console/need-static-net" {
		t.Errorf("olivares-static-net-prompt.path PathExists=%q, want /run/olivares-console/need-static-net", got)
	}
	if got, _ := pathUnit.last("Unit"); got != "olivares-static-net-prompt.service" {
		t.Errorf("olivares-static-net-prompt.path Unit=%q, want olivares-static-net-prompt.service", got)
	}
	if !slices.Contains(unit["Conflicts"], "getty@tty1.service") {
		t.Errorf("olivares-static-net-prompt.service missing Conflicts=getty@tty1.service (got %q)", unit["Conflicts"])
	}
	for _, after := range []string{"olivares-appliance-firstboot.service", "olivares-console-setup.service", "network-online.target", "getty@tty1.service"} {
		if !slices.Contains(unit["After"], after) {
			t.Errorf("olivares-static-net-prompt.service missing After=%s (got %q)", after, unit["After"])
		}
	}
	for _, cond := range []string{"/dev/tty1", "!/etc/olivares-appliance/host-admin.closed", "/var/lib/olivares/setup.token", "/run/olivares-console/setup.issue"} {
		if !slices.Contains(unit["ConditionPathExists"], cond) {
			t.Errorf("olivares-static-net-prompt.service missing ConditionPathExists=%s (got %q)", cond, unit["ConditionPathExists"])
		}
	}
	if len(unit["ExecStartPre"]) != 0 {
		t.Errorf("olivares-static-net-prompt.service must not use ExecStartPre (got %q); Conflicts=getty@tty1.service stops getty before tty1 setup", unit["ExecStartPre"])
	}
	wantStopPost := []string{"+/usr/bin/systemctl --no-block start getty@tty1.service", "+/usr/sbin/agetty --reload"}
	if !slices.Equal(unit["ExecStopPost"], wantStopPost) {
		t.Errorf("olivares-static-net-prompt.service ExecStopPost=%q, want %q", unit["ExecStopPost"], wantStopPost)
	}
	for key, want := range map[string]string{
		"Type":           "oneshot",
		"StandardInput":  "tty",
		"StandardOutput": "tty",
		"StandardError":  "tty",
		"TTYPath":        "/dev/tty1",
		"ExecStart":      "/usr/bin/appliance-firstboot static-net-prompt",
		"SELinuxContext": "system_u:system_r:olivares_firstboot_t:s0",
	} {
		if got, _ := unit.last(key); got != want {
			t.Errorf("olivares-static-net-prompt.service %s=%q, want %q", key, got, want)
		}
	}

	te := readRepo(t, "appliance/selinux/olivares_appliance.te")
	for _, want := range []string{"FBOOT-124", "FBOOT-125", "FBOOT-126", "FBOOT-127", "FBOOT-128", "FBOOT-129", "FBOOT-130", "NetworkManager_etc_rw_t", "tty_device_t"} {
		if !strings.Contains(te, want) {
			t.Errorf("olivares_appliance.te missing %q", want)
		}
	}
	manifest := readRepo(t, "appliance/selinux/manifest.tsv")
	for _, want := range []string{"M-FBOOT-124", "M-FBOOT-125", "M-FBOOT-126", "M-FBOOT-127", "M-FBOOT-128", "M-FBOOT-129", "M-FBOOT-130", "M-FBOOT-131"} {
		if !strings.Contains(manifest, want) {
			t.Errorf("manifest.tsv missing %q", want)
		}
	}
}

type fakeStaticNMClient struct {
	reloaded        bool
	reloadErr       error
	reloadCalls     int
	reloadCtxErrors []error
	connPath        dbus.ObjectPath
	devPath         dbus.ObjectPath
	activePath      dbus.ObjectPath
	states          []uint32
	stateIdx        int
	stateErr        error
	closed          bool
}

func (f *fakeStaticNMClient) ReloadConnections(ctx context.Context) (bool, error) {
	f.reloadCalls++
	f.reloadCtxErrors = append(f.reloadCtxErrors, ctx.Err())
	if f.reloadCalls == 1 {
		return f.reloaded, f.reloadErr
	}
	return true, nil
}

func (f *fakeStaticNMClient) GetConnectionByUUID(_ context.Context, _ string) (dbus.ObjectPath, error) {
	if f.connPath == "" {
		return "/org/freedesktop/NetworkManager/Settings/1", nil
	}
	return f.connPath, nil
}

func (f *fakeStaticNMClient) GetDeviceByIPIface(_ context.Context, _ string) (dbus.ObjectPath, error) {
	if f.devPath == "" {
		return "/org/freedesktop/NetworkManager/Devices/2", nil
	}
	return f.devPath, nil
}

func (f *fakeStaticNMClient) ActivateConnection(_ context.Context, _, _ dbus.ObjectPath) (dbus.ObjectPath, error) {
	if f.activePath == "" {
		return "/org/freedesktop/NetworkManager/ActiveConnection/3", nil
	}
	return f.activePath, nil
}

func (f *fakeStaticNMClient) ActiveConnectionState(_ context.Context, _ dbus.ObjectPath) (uint32, error) {
	if f.stateErr != nil {
		return 0, f.stateErr
	}
	if len(f.states) == 0 {
		return nmActiveStateActivated, nil
	}
	idx := f.stateIdx
	if idx >= len(f.states) {
		idx = len(f.states) - 1
	} else {
		f.stateIdx++
	}
	return f.states[idx], nil
}

func (f *fakeStaticNMClient) Close() error {
	f.closed = true
	return nil
}

func TestActivateStaticNMOverDBus_AsyncStateAndRollback(t *testing.T) {
	writeKeyfile := func(t *testing.T) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "olivares-static-ens3.nmconnection")
		if err := os.WriteFile(p, []byte("[connection]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("waits from ACTIVATING to ACTIVATED and keeps keyfile", func(t *testing.T) {
		keyfile := writeKeyfile(t)
		fake := &fakeStaticNMClient{
			reloaded: true,
			states:   []uint32{nmActiveStateActivating, nmActiveStateActivating, nmActiveStateActivated},
		}
		err := activateStaticNMOverDBus(context.Background(), "ens3", "uuid-1", keyfile,
			func(context.Context) (staticNMClient, error) { return fake, nil },
			2*time.Second, time.Millisecond)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if fake.reloadCalls != 1 {
			t.Fatalf("reloadCalls = %d, want 1", fake.reloadCalls)
		}
		if _, err := os.Stat(keyfile); err != nil {
			t.Fatalf("keyfile should remain on success: %v", err)
		}
	})

	t.Run("ACTIVATING to DEACTIVATED rolls back keyfile and reloads NM", func(t *testing.T) {
		keyfile := writeKeyfile(t)
		fake := &fakeStaticNMClient{
			reloaded: true,
			states:   []uint32{nmActiveStateActivating, nmActiveStateDeactivated},
		}
		err := activateStaticNMOverDBus(context.Background(), "ens3", "uuid-1", keyfile,
			func(context.Context) (staticNMClient, error) { return fake, nil },
			2*time.Second, time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "failed to activate") {
			t.Fatalf("err = %v, want activation failure", err)
		}
		if fake.reloadCalls != 2 {
			t.Fatalf("reloadCalls = %d, want 2 (initial + rollback)", fake.reloadCalls)
		}
		if _, err := os.Stat(keyfile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("keyfile must be removed on DEACTIVATED, stat err = %v", err)
		}
	})

	t.Run("timeout triggers rollback with bounded non-canceled context", func(t *testing.T) {
		keyfile := writeKeyfile(t)
		fake := &fakeStaticNMClient{
			reloaded: true,
			states:   []uint32{nmActiveStateActivating},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		err := activateStaticNMOverDBus(ctx, "ens3", "uuid-1", keyfile,
			func(context.Context) (staticNMClient, error) { return fake, nil },
			time.Second, time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("err = %v, want timeout error", err)
		}
		if fake.reloadCalls != 2 {
			t.Fatalf("reloadCalls = %d, want 2 (initial + rollback)", fake.reloadCalls)
		}
		if fake.reloadCtxErrors[1] != nil {
			t.Fatalf("rollback ReloadConnections received canceled context: %v", fake.reloadCtxErrors[1])
		}
		if _, err := os.Stat(keyfile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("keyfile must be removed on timeout, stat err = %v", err)
		}
	})

	t.Run("ReloadConnections false triggers rollback", func(t *testing.T) {
		keyfile := writeKeyfile(t)
		fake := &fakeStaticNMClient{reloaded: false}
		err := activateStaticNMOverDBus(context.Background(), "ens3", "uuid-1", keyfile,
			func(context.Context) (staticNMClient, error) { return fake, nil },
			time.Second, time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "reported false") {
			t.Fatalf("err = %v, want false reload error", err)
		}
		if fake.reloadCalls != 2 {
			t.Fatalf("reloadCalls = %d, want 2 (initial + rollback)", fake.reloadCalls)
		}
		if _, err := os.Stat(keyfile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("keyfile must be removed when reload reports false, stat err = %v", err)
		}
	})
}

func TestStaticNetPrompt_RunHonorsContextCancellationOnStdin(t *testing.T) {
	root := staticNetTestHost(t, true, false)
	if err := os.MkdirAll(filepath.Join(root, ConsoleIssueDir), 0o700); err != nil {
		t.Fatal(err)
	}
	needPath := filepath.Join(root, ConsoleIssueDir, ConsoleNeedStaticNetFile)
	if err := os.WriteFile(needPath, []byte("ens3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ran := 0
	p := staticNetEligiblePrompt(root, func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		ran++
		return nil, nil
	})
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	var out bytes.Buffer
	err := p.Run(ctx, pr, &out)
	if !errors.Is(err, ErrStaticNetCancelled) {
		t.Fatalf("Run = %v, want ErrStaticNetCancelled on context deadline", err)
	}
	if ran != 0 {
		t.Fatalf("expected 0 commands run on canceled prompt, got %d", ran)
	}
	if _, err := os.Stat(needPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("need-static-net marker must be removed on exit, stat err = %v", err)
	}
}
