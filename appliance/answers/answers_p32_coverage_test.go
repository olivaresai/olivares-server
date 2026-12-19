// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package answers

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type p32ErrReader struct{}

func (p32ErrReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func p32ValidSSHKey(seed byte) string {
	blob := make([]byte, 51)
	binary.BigEndian.PutUint32(blob[:4], 11)
	copy(blob[4:15], "ssh-ed25519")
	binary.BigEndian.PutUint32(blob[15:19], 32)
	for i := 19; i < 51; i++ {
		blob[i] = seed + byte(i)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

func TestBuildPlanLocalAndCloudInitP32(t *testing.T) {
	t.Parallel()

	if _, err := (Plan{}).JSON(); err == nil {
		t.Fatal("zero Plan.JSON() should fail")
	}

	localDoc := `{
		"schema_version": "appliance-answers/v1",
		"source": "file",
		"host": {
			"owner": "local",
			"administrator": "deferred",
			"hostname": "NODE-01.Example.COM",
			"network": {"mode": "dhcp"},
			"time": {"timezone": "Europe/Madrid", "servers": ["ntp2.example.com", "ntp1.example.com"]},
			"ssh_authorized_keys": [],
			"management_interfaces": ["eth1", "eth0"]
		},
		"product": {
			"storage_profile": "single-node-prod",
			"public_console_url": "https://CONSOLE.example.com:443/",
			"update_channel": "stable",
			"node_role": "control"
		},
		"portal": {"enabled": true, "listen": "management"}
	}`

	plan, err := Build(strings.NewReader(localDoc))
	if err != nil {
		t.Fatalf("Build(local) failed: %v", err)
	}
	raw, err := plan.JSON()
	if err != nil {
		t.Fatalf("Plan.JSON() failed: %v", err)
	}
	if !strings.HasSuffix(string(raw), "\n") {
		t.Fatal("Plan.JSON() must be newline-terminated")
	}
	var parsed planDocument
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal plan JSON: %v", err)
	}
	if parsed.SchemaVersion != "appliance-plan/v1" || parsed.Executable {
		t.Fatalf("unexpected plan header: %+v", parsed)
	}
	if parsed.Answers.Host.Hostname != "node-01.example.com" {
		t.Fatalf("hostname not lowercased: %q", parsed.Answers.Host.Hostname)
	}
	if parsed.Answers.Product.PublicConsoleURL != "https://console.example.com" {
		t.Fatalf("console URL not canonicalized: %q", parsed.Answers.Product.PublicConsoleURL)
	}
	if len(parsed.Operations) != 3 || parsed.Operations[0].Owner != "olivares" {
		t.Fatalf("unexpected local operations: %+v", parsed.Operations)
	}

	cloudDoc := `{
		"schema_version": "appliance-answers/v1",
		"source": "nocloud",
		"host": {
			"owner": "cloud-init",
			"hostname": "cloud-node.example.com",
			"network": {"mode": "dhcp"},
			"time": {"timezone": "UTC", "servers": ["192.0.2.123"]},
			"ssh_authorized_keys": ["` + p32ValidSSHKey(7) + `"]
		},
		"product": {
			"storage_profile": "single-node-prod",
			"public_console_url": "",
			"update_channel": "lts",
			"node_role": "control"
		}
	}`
	cloudPlan, err := Build(strings.NewReader(cloudDoc))
	if err != nil {
		t.Fatalf("Build(cloud-init) failed: %v", err)
	}
	cloudJSON, err := cloudPlan.JSON()
	if err != nil {
		t.Fatalf("cloud Plan.JSON() failed: %v", err)
	}
	var cloudParsed planDocument
	if err := json.Unmarshal(cloudJSON, &cloudParsed); err != nil {
		t.Fatalf("unmarshal cloud plan: %v", err)
	}
	if len(cloudParsed.Operations) != 4 || cloudParsed.Operations[0].Owner != "cloud-init" {
		t.Fatalf("unexpected cloud-init operations: %+v", cloudParsed.Operations)
	}
}

func TestDecodeLimitsAndMalformedJSONP32(t *testing.T) {
	t.Parallel()

	if _, err := Build(nil); !errors.Is(err, ErrCannotRead) {
		t.Fatalf("Build(nil) = %v, want ErrCannotRead", err)
	}
	if _, err := Build(p32ErrReader{}); !errors.Is(err, ErrCannotRead) {
		t.Fatalf("Build(errReader) = %v, want ErrCannotRead", err)
	}

	oversized := strings.Repeat(" ", maxInputBytes+1)
	if _, err := Build(strings.NewReader(oversized)); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("Build(oversized) = %v", err)
	}

	if _, err := Build(strings.NewReader(string([]byte{0xff, 0xfe}))); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("Build(invalid UTF-8) = %v", err)
	}

	// Trailing JSON document, duplicate key, unknown field, and wrong type.
	cases := []struct {
		name string
		body string
		want string
	}{
		{"not-object", `[]`, "expected object"},
		{"unknown-field", `{"unknown": "x"}`, "unknown field"},
		{"duplicate-key", `{"schema_version": "a", "schema_version": "b"}`, "duplicate object key"},
		{"wrong-type", `{"schema_version": 123}`, "expected string"},
	}
	for _, tc := range cases {
		_, err := Build(strings.NewReader(tc.body))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: Build() = %v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestValidateNetworkAndDNSP32(t *testing.T) {
	t.Parallel()

	gw := "192.0.2.1"
	n := Network{
		Mode: "static",
		Interfaces: []NetworkInterface{
			{
				Name: "eth1",
				IPv4: &AddressFamily{Addresses: []string{"192.0.2.20/24", "192.0.2.10/24"}, Gateway: &gw},
			},
			{
				Name: "eth0",
				IPv6: &AddressFamily{Addresses: []string{"2001:db8::2/64"}},
			},
		},
		DNS: &DNS{
			Servers: []string{"192.0.2.53", "2001:db8::53"},
			Search:  []string{"Corp.Example.COM", "lab.example.com"},
		},
	}
	if err := validateNetwork(&n); err != nil {
		t.Fatalf("validateNetwork(valid static) = %v", err)
	}
	if n.Interfaces[0].Name != "eth0" || n.Interfaces[1].IPv4.Addresses[0] != "192.0.2.10/24" {
		t.Fatalf("validateNetwork did not sort interfaces/addresses: %+v", n.Interfaces)
	}
	if n.DNS.Search[0] != "corp.example.com" {
		t.Fatalf("DNS search suffix not normalized: %q", n.DNS.Search[0])
	}

	// Refusal cases:
	if err := validateNetwork(&Network{Mode: "dhcp", Interfaces: []NetworkInterface{}}); err == nil {
		t.Fatal("dhcp with interfaces should fail")
	}
	if err := validateNetwork(&Network{Mode: "static"}); err == nil {
		t.Fatal("static without interfaces should fail")
	}
	if err := validateNetwork(&Network{Mode: "unknown"}); err == nil {
		t.Fatal("unknown network mode should fail")
	}
	if err := validateNetwork(&Network{Mode: "static", Interfaces: []NetworkInterface{{Name: "lo", IPv4: &AddressFamily{Addresses: []string{"192.0.2.10/24"}}}}}); err == nil {
		t.Fatal("loopback interface name should fail")
	}
	if err := validateNetwork(&Network{Mode: "static", Interfaces: []NetworkInterface{{Name: "eth0"}}}); err == nil {
		t.Fatal("interface without address family should fail")
	}

	offLinkGW := "198.51.100.1"
	if err := validateNetwork(&Network{
		Mode: "static",
		Interfaces: []NetworkInterface{{
			Name: "eth0",
			IPv4: &AddressFamily{Addresses: []string{"192.0.2.10/24"}, Gateway: &offLinkGW},
		}},
	}); err == nil || !strings.Contains(err.Error(), "within an interface prefix") {
		t.Fatalf("off-link gateway error = %v", err)
	}

	sameGW := "192.0.2.10"
	if err := validateNetwork(&Network{
		Mode: "static",
		Interfaces: []NetworkInterface{{
			Name: "eth0",
			IPv4: &AddressFamily{Addresses: []string{"192.0.2.10/24"}, Gateway: &sameGW},
		}},
	}); err == nil || !strings.Contains(err.Error(), "conflicts with an interface address") {
		t.Fatalf("conflicting gateway error = %v", err)
	}

	if err := validateDNS(&DNS{}, "$.host.network.dns"); err == nil {
		t.Fatal("empty DNS object should fail")
	}
	if err := validateDNS(&DNS{Servers: []string{"192.0.2.53", "192.0.2.53"}}, "$.host.network.dns"); err == nil {
		t.Fatal("duplicate DNS server should fail")
	}
	if err := validateDNS(&DNS{Search: []string{"192.0.2.53"}}, "$.host.network.dns"); err == nil {
		t.Fatal("IP literal in DNS search should fail")
	}
}

func TestConsoleURLAndEndpointHostP32(t *testing.T) {
	t.Parallel()

	good := []struct {
		in   string
		want string
	}{
		{"https://Console.Example.COM", "https://console.example.com"},
		{"https://console.example.com:443/", "https://console.example.com"},
		{"https://console.example.com:8443", "https://console.example.com:8443"},
		{"https://[2001:db8::1]:443", "https://[2001:db8::1]"},
		{"https://[2001:db8::1]:8443/", "https://[2001:db8::1]:8443"},
		{"https://192.0.2.10", "https://192.0.2.10"},
	}
	for _, tc := range good {
		got, ok := ConsoleURL(tc.in)
		if !ok || got != tc.want {
			t.Fatalf("ConsoleURL(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}

	bad := []string{
		"http://console.example.com",
		"https://user:pass@console.example.com",
		"https://console.example.com/subpath",
		"https://console.example.com?q=1",
		"https://console.example.com#frag",
		"https://console.example.com:",
		"https://console.example.com:0",
		"https://console.example.com:70000",
		"https://localhost",
		"https://127.0.0.1",
		"https://console.example.com/%2f",
	}
	for _, in := range bad {
		if got, ok := ConsoleURL(in); ok {
			t.Fatalf("ConsoleURL(%q) unexpectedly succeeded with %q", in, got)
		}
	}

	if _, ok := endpointHost("fe80::1%eth0"); ok {
		t.Fatal("scoped IPv6 address must be rejected")
	}
	if _, ok := endpointHost("123.456.789.0"); ok {
		t.Fatal("numeric IP lookalike must be rejected")
	}
}

func TestValidateHostnameTimezoneSSHAndPortalP32(t *testing.T) {
	t.Parallel()

	if !kernelHostname("node-1.example.com") || kernelHostname("localhost") || kernelHostname("a.localhost") || kernelHostname("node.123") {
		t.Fatal("kernelHostname returned unexpected result")
	}
	if !timeZoneName("UTC") || !timeZoneName("Europe/Madrid") || !timeZoneName("America/Argentina/Buenos_Aires") || !timeZoneName("Etc/GMT+5") {
		t.Fatal("timeZoneName rejected valid timezone")
	}
	if timeZoneName("") || timeZoneName("../UTC") || timeZoneName("A/B/C/D") || timeZoneName("1UTC") {
		t.Fatal("timeZoneName accepted invalid timezone")
	}
	if !interfaceName("eth0") || !interfaceName("ens3.100_a-b") || interfaceName("") || interfaceName("-eth0") || interfaceName("abcdefghijklmnop") {
		t.Fatal("interfaceName returned unexpected result")
	}
	if !sshPublicKey(p32ValidSSHKey(1)) || sshPublicKey("ssh-rsa AAAAB3") || sshPublicKey(p32ValidSSHKey(1)+" user@host") {
		t.Fatal("sshPublicKey returned unexpected result")
	}

	// Portal listen="management" without management_interfaces must fail.
	listenMgmt := "management"
	d := document{
		SchemaVersion: "appliance-answers/v1",
		Source:        "file",
		Host: host{
			Owner:    "local",
			Hostname: "node.example.com",
			Network:  Network{Mode: "dhcp"},
			Time:     clockSettings{Timezone: "UTC", Servers: []string{"ntp.example.com"}},
		},
		Product: product{
			StorageProfile: "single-node-prod",
			UpdateChannel:  "stable",
			NodeRole:       "control",
		},
		Portal: &portal{Listen: &listenMgmt},
	}
	if err := validate(&d); err == nil || !strings.Contains(err.Error(), "host.management_interfaces") {
		t.Fatalf("validate(portal.listen=management without interfaces) = %v", err)
	}
}
