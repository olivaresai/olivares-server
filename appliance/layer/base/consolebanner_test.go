// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/answers/carriers"
)

// Static tty1-banner.txt must not carry agetty's \4 or \n.local escapes, because
// \4 prints docker0's 172.17.0.1 when no link is up and \n.local prints <fqdn>.local, which avahi never publishes.
func TestTTY1Banner_HasNoUnfilteredAgettyAddressOrLocalHostEscape(t *testing.T) {
	banner := readRepo(t, "appliance/layer/base/units/tty1-banner.txt")
	if first := strings.SplitN(banner, "\n", 2)[0]; first != `Olivares AI Server \n` {
		t.Fatalf("banner starts with %q, want %q", first, `Olivares AI Server \n`)
	}
	for _, bad := range []string{`\4`, `\n.local`} {
		if strings.Contains(banner, bad) {
			t.Errorf("tty1-banner.txt contains raw agetty escape %q that leaks docker0 or <fqdn>.local:\n%s", bad, banner)
		}
	}
}

// console-setup must not write agetty's \4 into setup.issue (which prints docker0 on no link),
// and must publish the rendered banner.issue alongside setup.issue in /run/olivares-console.
func TestConsoleSetup_NoAgettyEscapeAndPublishesBannerIssue(t *testing.T) {
	host := seedlessHost(t, "root:x:0:\nwheel:x:10:\nolivares:x:990:\n")
	shown, err := ConsoleSetup{
		Host:     host,
		Hostname: func() (string, error) { return "olivares", nil },
		Interfaces: func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{
				{Name: "lo", Up: true, Running: true, IPv4: []string{"127.0.0.1"}},
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"10.0.2.15"}},
			}, nil
		},
		DefaultRouteInterfaces: func() ([]string, error) { return []string{"enp0s1"}, nil },
	}.Show()
	if err != nil || !shown {
		t.Fatalf("shown=%v: %v", shown, err)
	}
	setupText, ok := consoleIssue(host)
	if !ok {
		t.Fatal("setup.issue was not written")
	}
	if strings.Contains(setupText, `\4`) {
		t.Errorf("setup.issue still uses agetty's \\4 escape:\n%s", setupText)
	}
	if !strings.Contains(setupText, "https://10.0.2.15:8443/setup") || !strings.Contains(setupText, "https://10.0.2.15:9090") {
		t.Errorf("setup.issue lacks LAN IP addresses:\n%s", setupText)
	}
	if strings.Contains(setupText, "172.17.0.1") {
		t.Errorf("setup.issue leaked docker0:\n%s", setupText)
	}
	bannerBytes, err := os.ReadFile(consoleBannerPath(host))
	if err != nil {
		t.Fatalf("banner.issue was not written to %s: %v", ConsoleIssueDir, err)
	}
	bannerText := string(bannerBytes)
	for _, bad := range []string{`\4`, `\n.local`, `172.17.0.1`} {
		if strings.Contains(bannerText, bad) {
			t.Errorf("banner.issue contains forbidden string %q:\n%s", bad, bannerText)
		}
	}
	if !strings.Contains(bannerText, "https://10.0.2.15:8443/setup") || !strings.Contains(bannerText, "https://10.0.2.15:9090") {
		t.Errorf("banner.issue lacks LAN IP:\n%s", bannerText)
	}
}

// Packaging and unit wiring: the base package links /etc/issue.d/olivares-banner.issue to
// /run/olivares-console/banner.issue (after the static header and before CA and setup token), and
// olivares-console-setup.service must not isolate the host network namespace so it can inspect LAN interfaces.
func TestConsoleBanner_PackageLinksRuntimeBannerAndInspectsHostNetwork(t *testing.T) {
	if "olivares-appliance.issue" >= "olivares-banner.issue" || "olivares-banner.issue" >= "olivares-ca.issue" {
		t.Fatal("olivares-banner.issue does not sort between olivares-appliance.issue and olivares-ca.issue")
	}
	foundLink := false
	for _, c := range readManifest(t).Contents {
		if c.Dst == "/etc/issue.d/olivares-banner.issue" {
			if c.Type != "symlink" || c.Src != ConsoleIssueDir+"/"+ConsoleBannerIssueFile {
				t.Fatalf("olivares-banner.issue is %+v, want symlink to %s/%s", c, ConsoleIssueDir, ConsoleBannerIssueFile)
			}
			foundLink = true
		}
	}
	if !foundLink {
		t.Fatal("packaging/nfpm/olivares-appliance-base.yaml does not ship /etc/issue.d/olivares-banner.issue")
	}
	unit, _ := readUnit(t, "appliance/layer/base/units/olivares-console-setup.service")
	if got, _ := unit.last("PrivateNetwork"); got == "true" || got == "yes" {
		t.Fatalf("olivares-console-setup.service sets PrivateNetwork=%q, hiding host LAN interfaces", got)
	}
}

// LAN IPv4 selection prefers management interface, then default route, then active LAN interface,
// and never returns docker0, br-*, podman*, virbr*, veth*, loopback, link-local, or an unlinked interface.
func TestConsoleBanner_SelectConsoleLANIPv4(t *testing.T) {
	cases := []struct {
		name          string
		ifaces        []NetInterfaceInfo
		mgmt          []string
		defaultRoutes []string
		want          string
	}{
		{
			name: "no link with docker0 and custom bridge up returns empty",
			ifaces: []NetInterfaceInfo{
				{Name: "lo", Up: true, Running: true, IPv4: []string{"127.0.0.1"}},
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "br-0123456789ab", Up: true, Running: true, IPv4: []string{"172.18.0.1"}},
				{Name: "podman0", Up: true, Running: true, IPv4: []string{"10.88.0.1"}},
				{Name: "virbr0", Up: true, Running: true, IPv4: []string{"192.168.122.1"}},
				{Name: "enp0s1", Up: true, Running: false, IPv4: []string{"10.0.2.15"}},
			},
			want: "",
		},
		{
			name: "link up alongside docker0 returns LAN address",
			ifaces: []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"10.0.2.15"}},
			},
			defaultRoutes: []string{"enp0s1"},
			want:          "10.0.2.15",
		},
		{
			name: "default route wins over alphabetically earlier non-default LAN interface",
			ifaces: []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"192.168.50.10"}},
				{Name: "enp0s2", Up: true, Running: true, IPv4: []string{"10.20.30.40"}},
			},
			defaultRoutes: []string{"enp0s2"},
			want:          "10.20.30.40",
		},
		{
			name: "management interface wins over default route",
			ifaces: []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"192.168.1.50"}},
				{Name: "enp0s2", Up: true, Running: true, IPv4: []string{"10.99.0.5"}},
			},
			mgmt:          []string{"enp0s2"},
			defaultRoutes: []string{"enp0s1"},
			want:          "10.99.0.5",
		},
		{
			name: "explicit non-docker management bridge is accepted while docker0 is rejected",
			ifaces: []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "br-mgmt.10", Up: true, Running: true, IPv4: []string{"10.99.10.5"}},
			},
			mgmt: []string{"docker0", "br-mgmt.10"},
			want: "10.99.10.5",
		},
		{
			name: "offline guest with no default route falls back to active LAN interface",
			ifaces: []NetInterfaceInfo{
				{Name: "lo", Up: true, Running: true, IPv4: []string{"127.0.0.1"}},
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"169.254.1.2", "10.0.2.15"}},
			},
			want: "10.0.2.15",
		},
		{
			name: "container bridge in default routes is still rejected",
			ifaces: []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
			},
			defaultRoutes: []string{"docker0"},
			want:          "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SelectConsoleLANIPv4(tc.ifaces, tc.mgmt, tc.defaultRoutes)
			if got != tc.want {
				t.Fatalf("SelectConsoleLANIPv4 = %q, want %q", got, tc.want)
			}
		})
	}
}

// The banner names the validated declared console address when given, else <first label>.local (what avahi
// publishes), never <fqdn>.local, and falls back on invalid URLs or non-DNS host labels.
func TestConsoleBanner_NameSetupURL(t *testing.T) {
	cases := []struct {
		name      string
		hostname  string
		publicURL string
		want      string
	}{
		{"fqdn with declared console url uses declared url", "host-01.lan", "https://host-01.lan:8443", "https://host-01.lan:8443/setup"},
		{"fqdn with trailing slash declared url", "host-01.lan", "https://host-01.lan:8443/", "https://host-01.lan:8443/setup"},
		{"declared url on default 443 normalizes port", "host-01.lan", "https://host-01.lan:443", "https://host-01.lan/setup"},
		{"fqdn without declared url uses first label .local", "host-01.lan", "", "https://host-01.local:8443/setup"},
		{"multi-label fqdn without declared url uses first label .local", "server.corp.example", "", "https://server.local:8443/setup"},
		{"short host name uses host.local", "olivares", "", "https://olivares.local:8443/setup"},
		{"short custom host name uses host.local", "node1", "", "https://node1.local:8443/setup"},
		{"uppercase hostname normalizes to lowercase", "Server-01.LAN", "", "https://server-01.local:8443/setup"},
		{"already .local host name never doubles .local", "olivares.local", "", "https://olivares.local:8443/setup"},
		{"localhost falls back to olivares.local", "localhost.localdomain", "", "https://olivares.local:8443/setup"},
		{"empty hostname falls back to olivares.local", "", "", "https://olivares.local:8443/setup"},
		// Malformed or spoofed declared URLs must be rejected and fall back to hostname.
		{"declared url with backslash falls back", "host-01.lan", `https://bad\4.lan:8443`, "https://host-01.local:8443/setup"},
		{"declared url with credentials and @ falls back", "host-01.lan", "https://user:pass@evil.example:8443", "https://host-01.local:8443/setup"},
		{"declared url with bare @ userinfo falls back", "host-01.lan", "https://x@evil.example:8443", "https://host-01.local:8443/setup"},
		{"declared url with query falls back", "host-01.lan", "https://host-01.lan:8443?x=1", "https://host-01.local:8443/setup"},
		{"declared url with fragment falls back", "host-01.lan", "https://host-01.lan:8443#frag", "https://host-01.local:8443/setup"},
		{"declared url with non-https scheme falls back", "host-01.lan", "http://host-01.lan:8443", "https://host-01.local:8443/setup"},
		{"declared url with extra path falls back", "host-01.lan", "https://host-01.lan:8443/other", "https://host-01.local:8443/setup"},
		{"declared url with ESC falls back", "host-01.lan", "https://host-01\x1b[31m.lan:8443", "https://host-01.local:8443/setup"},
		{"declared url with newline falls back", "host-01.lan", "https://host-01.lan:8443\nhttps://evil.example", "https://host-01.local:8443/setup"},
		// Hostname label must satisfy strict DNS label allowlist ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$.
		{"hostname with @ falls back to olivares.local", "x@evil", "", "https://olivares.local:8443/setup"},
		{"hostname with ESC falls back to olivares.local", "bad\x1bhost", "", "https://olivares.local:8443/setup"},
		{"hostname with newline falls back to olivares.local", "bad\nhost", "", "https://olivares.local:8443/setup"},
		{"hostname with leading hyphen falls back", "-badhost", "", "https://olivares.local:8443/setup"},
		{"hostname with trailing hyphen falls back", "badhost-", "", "https://olivares.local:8443/setup"},
		{"hostname over 63 chars falls back", strings.Repeat("a", 64), "", "https://olivares.local:8443/setup"},
		{"both url and hostname with @ fall back to olivares.local", "x@evil", "https://user:pass@evil.example:8443", "https://olivares.local:8443/setup"},
		{"both url and hostname with ESC fall back to olivares.local", "bad\x1bhost", "https://bad\x1b.example:8443", "https://olivares.local:8443/setup"},
		{"both url and hostname with newline fall back to olivares.local", "bad\nhost", "https://bad.example:8443\nevil", "https://olivares.local:8443/setup"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ConsoleNameSetupURL(tc.hostname, tc.publicURL)
			if got != tc.want {
				t.Fatalf("ConsoleNameSetupURL(%q, %q) = %q, want %q", tc.hostname, tc.publicURL, got, tc.want)
			}
			for _, bad := range []string{".lan.local", ".example.local", ".local.local", `\`, "@", "\x1b", "\n", "?", "#"} {
				if strings.Contains(got, bad) {
					t.Fatalf("ConsoleNameSetupURL produced invalid name %q (contains %q)", got, bad)
				}
			}
		})
	}
	// RenderConsoleBanner must also enforce the same URL validation on its nameURL argument.
	for _, unsafeURL := range []string{
		"https://user:pass@evil.example:8443/setup",
		"https://bad\x1b.example:8443/setup",
		"https://bad.example:8443/setup\nevil",
		"https://olivares.local:8443/setup?x=1",
	} {
		rendered := RenderConsoleBanner("10.0.2.15", unsafeURL)
		if !strings.Contains(rendered, "On this network, also by name: https://olivares.local:8443/setup\n") {
			t.Errorf("RenderConsoleBanner accepted unsafe nameURL %q:\n%s", unsafeURL, rendered)
		}
	}
}

// End-to-end rendered banner and setup.issue tests for all four console banner scenarios:
// (1) no link with docker0 up, (2) link + docker0, (3) FQDN host name (with & without declared URL),
// (4) short host name.
func TestConsoleBanner_RenderedForAllFourScenarios(t *testing.T) {
	newHost := func(t *testing.T, dropInURL, answersJSON string, firewallEffect Effect) Host {
		t.Helper()
		host := Host{Root: t.TempDir()}
		if err := os.MkdirAll(host.path(ConsoleIssueDir), 0o700); err != nil {
			t.Fatal(err)
		}
		if dropInURL != "" {
			p := host.path(productDropIn)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(productDropInContent(dropInURL)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if answersJSON != "" {
			p := host.path(carriers.FilePath)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(answersJSON), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if firewallEffect != "" {
			store := Store{Dir: host.path(StateDir)}
			if err := os.MkdirAll(store.Dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := store.Save(Record{
				Schema:    recordSchema,
				State:     Ready,
				Completed: []Completed{{Stage: StageFirewall, Effect: firewallEffect}},
			}); err != nil {
				t.Fatal(err)
			}
		}
		return host
	}

	t.Run("no link with docker0 up shows no IP and holds cable guidance", func(t *testing.T) {
		host := seedlessHost(t, "root:x:0:\nwheel:x:10:\nolivares:x:990:\n")
		// NoCloud seed with FQDN declared URL in carriers/nocloud.json before first boot finishes (no 50-olivares-appliance.conf yet).
		ansPath := host.path(carriers.NoCloudPath)
		if err := os.MkdirAll(filepath.Dir(ansPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ansPath, []byte(`{"product":{"public_console_url":"https://host-01.lan:8443"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		shown, err := ConsoleSetup{
			Host:     host,
			Hostname: func() (string, error) { return "host-01.lan", nil },
			Interfaces: func() ([]NetInterfaceInfo, error) {
				return []NetInterfaceInfo{
					{Name: "lo", Up: true, Running: true, IPv4: []string{"127.0.0.1"}},
					{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
					{Name: "enp0s1", Up: true, Running: false, IPv4: []string{"192.168.1.50"}},
				}, nil
			},
			DefaultRouteInterfaces: func() ([]string, error) { return nil, nil },
		}.Show()
		if err != nil || !shown {
			t.Fatalf("shown=%v: %v", shown, err)
		}
		banner, err := os.ReadFile(consoleBannerPath(host))
		if err != nil {
			t.Fatal(err)
		}
		text := string(banner)
		for _, want := range []string{
			"Product console and first setup: unavailable (no IPv4 address assigned yet; port 8443, path /setup)\n",
			"On this network, also by name: https://host-01.lan:8443/setup\n",
			"No network link detected. Connect an Ethernet cable and press Ctrl+Alt+Del to restart",
			"Host administration (Cockpit): unavailable until a network address is assigned (port 9090, from a network bound to the olivares-management firewall zone).\n",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("banner lacks %q:\n%s", want, text)
			}
		}
		for _, bad := range []string{"https://:8443", "https://:9090", "172.17.0.1", "192.168.1.50", "host-01.lan.local", `\4`, `\n`, "\u2014"} {
			if strings.Contains(text, bad) {
				t.Errorf("banner contains forbidden %q:\n%s", bad, text)
			}
		}
		setupText, ok := consoleIssue(host)
		if !ok {
			t.Fatal("setup.issue missing")
		}
		if !strings.Contains(setupText, "Once this machine has an IPv4 address,") ||
			!strings.Contains(setupText, "open https://<address>:8443/setup and enter this one-time setup token:") ||
			!strings.Contains(setupText, "for Cockpit (port 9090) and SSH.") {
			t.Errorf("setup.issue does not show truthful no-address guidance:\n%s", setupText)
		}
		for _, bad := range []string{"https://:8443", "https://:9090", "172.17.0.1", `\4`, "\u2014"} {
			if strings.Contains(setupText, bad) {
				t.Errorf("setup.issue contains forbidden %q:\n%s", bad, setupText)
			}
		}
	})

	t.Run("link up with docker0 shows management or LAN IP and never docker0", func(t *testing.T) {
		host := newHost(t, "", "", Effect("firewalld enabled and active; nftables.service disabled and stopped; olivares-management: enp0s2"))
		lanIP, nameURL, err := ConsoleBanner{
			Host:     host,
			Hostname: func() (string, error) { return "olivares", nil },
			Interfaces: func() ([]NetInterfaceInfo, error) {
				return []NetInterfaceInfo{
					{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
					{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"192.168.1.10"}},
					{Name: "enp0s2", Up: true, Running: true, IPv4: []string{"10.99.0.5"}},
				}, nil
			},
			DefaultRouteInterfaces: func() ([]string, error) { return []string{"enp0s1"}, nil },
		}.Write()
		if err != nil {
			t.Fatal(err)
		}
		if lanIP != "10.99.0.5" || nameURL != "https://olivares.local:8443/setup" {
			t.Fatalf("got (%q, %q), want (10.99.0.5, https://olivares.local:8443/setup)", lanIP, nameURL)
		}
		banner, err := os.ReadFile(consoleBannerPath(host))
		if err != nil {
			t.Fatal(err)
		}
		text := string(banner)
		if !strings.Contains(text, "https://10.99.0.5:8443/setup") || !strings.Contains(text, "https://10.99.0.5:9090") {
			t.Errorf("banner did not use management IP:\n%s", text)
		}
		if strings.Contains(text, "172.17.0.1") {
			t.Errorf("banner leaked docker0:\n%s", text)
		}
	})

	t.Run("FQDN hostname with drop-in uses declared URL and without drop-in uses first label .local", func(t *testing.T) {
		withDropIn := newHost(t, "https://host-01.lan:8443", "", "")
		_, nameURL, err := ConsoleBanner{
			Host:                   withDropIn,
			Hostname:               func() (string, error) { return "host-01.lan", nil },
			Interfaces:             func() ([]NetInterfaceInfo, error) { return nil, nil },
			DefaultRouteInterfaces: func() ([]string, error) { return nil, nil },
		}.Write()
		if err != nil {
			t.Fatal(err)
		}
		if nameURL != "https://host-01.lan:8443/setup" {
			t.Fatalf("with drop-in: got %q, want https://host-01.lan:8443/setup", nameURL)
		}
		data, _ := os.ReadFile(consoleBannerPath(withDropIn))
		if !strings.Contains(string(data), "On this network, also by name: https://host-01.lan:8443/setup\n") ||
			strings.Contains(string(data), "host-01.lan.local") {
			t.Errorf("unexpected banner with drop-in:\n%s", data)
		}

		noDropIn := newHost(t, "", "", "")
		_, nameURL, err = ConsoleBanner{
			Host:                   noDropIn,
			Hostname:               func() (string, error) { return "host-01.lan", nil },
			Interfaces:             func() ([]NetInterfaceInfo, error) { return nil, nil },
			DefaultRouteInterfaces: func() ([]string, error) { return nil, nil },
		}.Write()
		if err != nil {
			t.Fatal(err)
		}
		if nameURL != "https://host-01.local:8443/setup" {
			t.Fatalf("without drop-in: got %q, want https://host-01.local:8443/setup", nameURL)
		}
		data, _ = os.ReadFile(consoleBannerPath(noDropIn))
		if !strings.Contains(string(data), "On this network, also by name: https://host-01.local:8443/setup\n") ||
			strings.Contains(string(data), "host-01.lan.local") {
			t.Errorf("unexpected banner without drop-in:\n%s", data)
		}
	})

	t.Run("short hostname renders host.local and writes 0600 even when wheel admin exists", func(t *testing.T) {
		host := seedlessHost(t, "root:x:0:\nwheel:x:10:admin\nolivares:x:990:\n")
		shown, err := ConsoleSetup{
			Host:     host,
			Hostname: func() (string, error) { return "olivares", nil },
			Interfaces: func() ([]NetInterfaceInfo, error) {
				return []NetInterfaceInfo{
					{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"10.0.2.15"}},
				}, nil
			},
			DefaultRouteInterfaces: func() ([]string, error) { return []string{"enp0s1"}, nil },
		}.Show()
		if err != nil || shown {
			t.Fatalf("shown=%v: %v (want false, nil when wheel member exists)", shown, err)
		}
		info, err := os.Stat(consoleBannerPath(host))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("banner.issue mode=%v err=%v, want 0600", info, err)
		}
		data, err := os.ReadFile(consoleBannerPath(host))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "On this network, also by name: https://olivares.local:8443/setup\n") ||
			!strings.Contains(string(data), "Product console and first setup: https://10.0.2.15:8443/setup\n") {
			t.Errorf("unexpected short-hostname banner:\n%s", data)
		}
	})
}

func TestConsoleBannerUnit_DoesNotDelayGettyAndKeepsHardeningAndDomain(t *testing.T) {
	unit, _ := readUnit(t, "appliance/layer/base/units/olivares-console-banner.service")
	dropIn, _ := readUnit(t, "appliance/layer/base/units/getty.target.d/50-olivares-console-banner.conf")
	if !slices.Contains(dropIn["Wants"], "olivares-console-banner.service") {
		t.Fatalf("getty.target drop-in wants %q, lack olivares-console-banner.service", dropIn["Wants"])
	}
	if !slices.Contains(unit["After"], "network-online.target") ||
		!slices.Contains(unit["Wants"], "network-online.target") {
		t.Fatalf("network ordering After=%q Wants=%q", unit["After"], unit["Wants"])
	}
	// Getty must not wait for network-online.target on a boot with no cable: do not order before getty-pre.target.
	if slices.Contains(unit["Before"], "getty-pre.target") || slices.Contains(unit["Wants"], "getty-pre.target") {
		t.Fatalf("olivares-console-banner.service must not block getty-pre.target (Before=%q Wants=%q)", unit["Before"], unit["Wants"])
	}
	for key, want := range map[string]string{
		"Type":                     "oneshot",
		"ExecStart":                "/usr/bin/appliance-firstboot console-banner",
		"ExecStartPost":            "+/usr/sbin/agetty --reload",
		"SELinuxContext":           "system_u:system_r:olivares_firstboot_t:s0",
		"RuntimeDirectory":         strings.TrimPrefix(ConsoleIssueDir, "/run/"),
		"RuntimeDirectoryMode":     "0700",
		"RuntimeDirectoryPreserve": "yes",
		"ProtectSystem":            "strict",
		"RestrictAddressFamilies":  "AF_NETLINK",
		"IPAddressDeny":            "any",
		"CapabilityBoundingSet":    "CAP_DAC_READ_SEARCH",
		"UMask":                    "0077",
	} {
		if got, _ := unit.last(key); got != want {
			t.Errorf("%s=%q, want %q", key, got, want)
		}
	}
	if got, _ := unit.last("PrivateNetwork"); got == "true" || got == "yes" {
		t.Fatalf("PrivateNetwork=%q hides host interfaces", got)
	}
}

func TestConsoleBanner_NoDHCPCarrierUpVsNoLink(t *testing.T) {
	t.Run("carrier up without IPv4 reports no DHCP and static seed guidance", func(t *testing.T) {
		host := Host{Root: t.TempDir()}
		if err := os.MkdirAll(host.path(ConsoleIssueDir), 0o700); err != nil {
			t.Fatal(err)
		}
		lanIP, _, err := ConsoleBanner{
			Host:     host,
			Hostname: func() (string, error) { return "olivares", nil },
			Interfaces: func() ([]NetInterfaceInfo, error) {
				return []NetInterfaceInfo{
					{Name: "lo", Up: true, Running: true, IPv4: []string{"127.0.0.1"}},
					{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
					{Name: "enp0s1", Up: true, Running: true, IPv4: nil},
				}, nil
			},
			DefaultRouteInterfaces: func() ([]string, error) { return nil, nil },
		}.Write()
		if err != nil {
			t.Fatal(err)
		}
		if lanIP != "" {
			t.Fatalf("lanIP = %q, want empty", lanIP)
		}
		data, err := os.ReadFile(consoleBannerPath(host))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		for _, want := range []string{
			"Product console and first setup: unavailable (no IPv4 address assigned yet; port 8443, path /setup)\n",
			"Network link is up on enp0s1, but no IPv4 address was assigned (no DHCP server detected).\n",
			"Use the pre-setup static network prompt on tty1 to configure a static IPv4 address (no account required),\n",
			"host.network.mode set to static",
			"Host administration (Cockpit): unavailable until a network address is assigned (port 9090,",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("banner lacks %q:\n%s", want, text)
			}
		}
		for _, bad := range []string{"https://:8443", "https://:9090", "No network link detected", "172.17.0.1", "\u2014", `\`, "or sign in", "sign in, configure"} {
			if strings.Contains(text, bad) {
				t.Errorf("banner contains forbidden %q:\n%s", bad, text)
			}
		}
	})

	t.Run("management interface carrier is preferred over other carrier-up interfaces", func(t *testing.T) {
		ifaces := []NetInterfaceInfo{
			{Name: "docker0", Up: true, Running: true},
			{Name: "enp0s1", Up: true, Running: true},
			{Name: "enp0s2", Up: true, Running: true},
		}
		if got := selectCarrierUpInterface(ifaces, []string{"docker0", "enp0s2"}); got != "enp0s2" {
			t.Fatalf("selectCarrierUpInterface = %q, want enp0s2", got)
		}
	})

	t.Run("container bridges and unsafe interface names are ignored for carrier detection", func(t *testing.T) {
		ifaces := []NetInterfaceInfo{
			{Name: "lo", Up: true, Running: true},
			{Name: "docker0", Up: true, Running: true},
			{Name: "br-0123456789ab", Up: true, Running: true},
			{Name: "virbr0", Up: true, Running: true},
			{Name: `bad\4`, Up: true, Running: true},
			{Name: "enp0s1", Up: true, Running: false},
		}
		if got := selectCarrierUpInterface(ifaces, nil); got != "" {
			t.Fatalf("selectCarrierUpInterface = %q, want empty", got)
		}
	})

	t.Run("post-setup banner with no IPv4 never prints malformed URLs", func(t *testing.T) {
		withCarrier := RenderPostSetupBannerWithCarrierForPort("", "enp0s1", "https://olivares.local:8443/setup", 8443)
		for _, want := range []string{
			"Product console: unavailable (no IPv4 address assigned yet; port 8443)\n",
			"Network link is up on enp0s1, but no IPv4 address was assigned (no DHCP server detected).\n",
			"Host administration (Cockpit): unavailable until a network address is assigned (port 9090,",
		} {
			if !strings.Contains(withCarrier, want) {
				t.Errorf("post-setup carrier banner lacks %q:\n%s", want, withCarrier)
			}
		}
		noLink := RenderPostSetupBannerWithCarrierForPort("", "", "https://olivares.local:8443/setup", 8443)
		if !strings.Contains(noLink, "No network link detected.") {
			t.Errorf("post-setup no-link banner lacks cable guidance:\n%s", noLink)
		}
		for _, text := range []string{withCarrier, noLink} {
			for _, bad := range []string{"https://:8443", "https://:9090", "/setup", "\u2014", `\`} {
				if strings.Contains(text, bad) {
					t.Errorf("post-setup banner contains forbidden %q:\n%s", bad, text)
				}
			}
		}
	})
}

func TestConsoleBanner_EmptyIPv4AndIPv6Addresses(t *testing.T) {
	t.Run("valid IPv4 formats standard host:port URLs", func(t *testing.T) {
		pre := RenderConsoleBannerForPort("10.0.2.15", "https://olivares.local:9443/setup", 9443)
		if !strings.Contains(pre, "Product console and first setup: https://10.0.2.15:9443/setup\n") ||
			!strings.Contains(pre, "Host administration (Cockpit): https://10.0.2.15:9090,") {
			t.Errorf("pre-setup IPv4 banner unexpected:\n%s", pre)
		}
		post := RenderPostSetupBannerForPort("::ffff:10.0.2.15", "https://olivares.local:9443/setup", 9443)
		if !strings.Contains(post, "Product console: https://10.0.2.15:9443\n") ||
			!strings.Contains(post, "Host administration (Cockpit): https://10.0.2.15:9090,") {
			t.Errorf("post-setup IPv4-mapped banner unexpected:\n%s", post)
		}
	})

	t.Run("valid unicast IPv6 brackets host in URLs", func(t *testing.T) {
		for _, addr := range []string{"2001:db8::1", "fd00:1::42"} {
			pre := RenderConsoleBannerForPort(addr, "https://olivares.local:8443/setup", 8443)
			if !strings.Contains(pre, "Product console and first setup: https://["+addr+"]:8443/setup\n") ||
				!strings.Contains(pre, "Host administration (Cockpit): https://["+addr+"]:9090,") {
				t.Errorf("pre-setup IPv6 banner for %q unexpected:\n%s", addr, pre)
			}
			post := RenderPostSetupBannerForPort(addr, "https://olivares.local:8443/setup", 8443)
			if !strings.Contains(post, "Product console: https://["+addr+"]:8443\n") ||
				!strings.Contains(post, "Host administration (Cockpit): https://["+addr+"]:9090,") {
				t.Errorf("post-setup IPv6 banner for %q unexpected:\n%s", addr, post)
			}
		}
	})

	t.Run("empty, invalid, loopback, link-local, unspecified, and multicast inputs never emit malformed URLs", func(t *testing.T) {
		for _, raw := range []string{
			"",
			"   ",
			"not-an-ip",
			"127.0.0.1",
			"0.0.0.0",
			"169.254.1.2",
			"224.0.0.1",
			"::1",
			"::",
			"fe80::1",
			"fe80::1%eth0",
			"ff02::1",
		} {
			for _, rendered := range []string{
				RenderConsoleBannerForPort(raw, "https://olivares.local:8443/setup", 8443),
				RenderPostSetupBannerForPort(raw, "https://olivares.local:8443/setup", 8443),
			} {
				for _, bad := range []string{"https://:8443", "https://:9090", "https://[" + raw + "]", "\u2014", `\`} {
					if bad != "https://[]" && strings.Contains(rendered, bad) {
						t.Errorf("input %q produced forbidden %q:\n%s", raw, bad, rendered)
					}
				}
				if !strings.Contains(rendered, "unavailable (no IPv4 address assigned yet;") {
					t.Errorf("input %q missing unavailable status:\n%s", raw, rendered)
				}
			}
		}
	})
}
