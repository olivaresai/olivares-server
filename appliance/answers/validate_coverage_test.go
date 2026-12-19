// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package answers

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

type covErrReader struct{}

func (covErrReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func covSyntheticEd25519Key(seed byte) string {
	blob := make([]byte, 51)
	binary.BigEndian.PutUint32(blob[0:4], 11)
	copy(blob[4:15], "ssh-ed25519")
	binary.BigEndian.PutUint32(blob[15:19], 32)
	for i := 19; i < 51; i++ {
		blob[i] = seed + byte(i)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

func covValidDocJSON(overrides func(map[string]any)) string {
	doc := map[string]any{
		"schema_version": "appliance-answers/v1",
		"source":         "file",
		"host": map[string]any{
			"owner":    "cloud-init",
			"hostname": "Appliance.Example.Test",
			"network":  map[string]any{"mode": "dhcp"},
			"time": map[string]any{
				"timezone": "UTC",
				"servers":  []string{"time.example.test"},
			},
			"ssh_authorized_keys": []string{covSyntheticEd25519Key(1)},
		},
		"product": map[string]any{
			"storage_profile":    "single-node-prod",
			"public_console_url": "https://console.example.test:443/",
			"update_channel":     "stable",
			"node_role":          "control",
		},
	}
	if overrides != nil {
		overrides(doc)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestConsoleURL_CoverageTable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		input  string
		want   string
		wantOK bool
	}{
		{"plain hostname", "https://console.example.test", "https://console.example.test", true},
		{"uppercase hostname and trailing slash", "https://CONSOLE.EXAMPLE.TEST/", "https://console.example.test", true},
		{"default port 443 stripped", "https://console.example.test:443", "https://console.example.test", true},
		{"default port 443 with slash stripped", "https://console.example.test:443/", "https://console.example.test", true},
		{"custom port preserved", "https://console.example.test:8443", "https://console.example.test:8443", true},
		{"minimum valid port", "https://console.example.test:1", "https://console.example.test:1", true},
		{"maximum valid port", "https://console.example.test:65535", "https://console.example.test:65535", true},
		{"ipv4 literal", "https://192.0.2.10:8443/", "https://192.0.2.10:8443", true},
		{"ipv6 literal default port", "https://[2001:0db8::1]:443/", "https://[2001:db8::1]", true},
		{"ipv6 literal custom port", "https://[2001:0db8::1]:8443", "https://[2001:db8::1]:8443", true},
		{"http scheme rejected", "http://console.example.test", "", false},
		{"credentials rejected", "https://user:pass@console.example.test", "", false},
		{"query rejected", "https://console.example.test/?a=1", "", false},
		{"fragment rejected", "https://console.example.test/#frag", "", false},
		{"percent encoding rejected", "https://console.example.test/%2f", "", false},
		{"whitespace rejected", "https://console.example.test ", "", false},
		{"non-root path rejected", "https://console.example.test/app", "", false},
		{"empty port rejected", "https://console.example.test:", "", false},
		{"port zero rejected", "https://console.example.test:0", "", false},
		{"port above 65535 rejected", "https://console.example.test:65536", "", false},
		{"non-numeric port rejected", "https://console.example.test:https", "", false},
		{"localhost rejected", "https://localhost:8443", "", false},
		{"subdomain of localhost rejected", "https://app.localhost:8443", "", false},
		{"loopback ipv4 rejected", "https://127.0.0.1:8443", "", false},
		{"loopback ipv6 rejected", "https://[::1]:8443", "", false},
		{"numeric lookalike rejected", "https://1.2.3.4.5:8443", "", false},
		{"missing host rejected", "https://", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ConsoleURL(tc.input)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("ConsoleURL(%q) = (%q, %v), want (%q, %v)", tc.input, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestValidationHelpers_CoverageTable(t *testing.T) {
	t.Run("timeZoneName", func(t *testing.T) {
		for _, tc := range []struct {
			input string
			want  bool
		}{
			{"UTC", true},
			{"EST5EDT", true},
			{"Europe/Madrid", true},
			{"America/Argentina/Buenos_Aires", true},
			{"Etc/GMT+5", true},
			{"Etc/GMT-12", true},
			{"", false},
			{strings.Repeat("a", 65), false},
			{"A/B/C/D", false},
			{"Europe/", false},
			{"/Europe/Madrid", false},
			{"../UTC", false},
			{"Europe/..", false},
			{"0/UTC", false},
			{"Europe/-Madrid", false},
			{"Europe/" + strings.Repeat("a", 33), false},
			{"Europe/Madrid!", false},
		} {
			if got := timeZoneName(tc.input); got != tc.want {
				t.Errorf("timeZoneName(%q) = %v, want %v", tc.input, got, tc.want)
			}
		}
	})

	t.Run("interfaceName", func(t *testing.T) {
		for _, tc := range []struct {
			input string
			want  bool
		}{
			{"eth0", true},
			{"ens3f0", true},
			{"br-0.1_a", true},
			{"0123456789abcde", true},
			{"", false},
			{"0123456789abcdef", false},
			{"-eth0", false},
			{".eth0", false},
			{"_eth0", false},
			{"eth 0", false},
			{"eth/0", false},
		} {
			if got := interfaceName(tc.input); got != tc.want {
				t.Errorf("interfaceName(%q) = %v, want %v", tc.input, got, tc.want)
			}
		}
	})

	t.Run("kernelHostname", func(t *testing.T) {
		for _, tc := range []struct {
			input string
			want  bool
		}{
			{"node01", true},
			{"node-1.example.test", true},
			{strings.Repeat("a", 63), true},
			{"a." + strings.Repeat("b", 62), true},
			{strings.Repeat("a", 63) + ".b", false},
			{"12345", false},
			{"node.123", false},
			{"localhost", false},
			{"LOCALHOST", false},
			{"a.localhost", false},
			{"node.example.", false},
			{"node-.example", false},
			{"-node.example", false},
			{"", false},
		} {
			if got := kernelHostname(tc.input); got != tc.want {
				t.Errorf("kernelHostname(%q) = %v, want %v", tc.input, got, tc.want)
			}
		}
	})

	t.Run("endpointHost and usableAddress", func(t *testing.T) {
		for _, tc := range []struct {
			input  string
			want   string
			wantOK bool
		}{
			{"Time.Example.Test", "time.example.test", true},
			{"192.0.2.10", "192.0.2.10", true},
			{"2001:0db8::1", "2001:db8::1", true},
			{"::ffff:192.0.2.10", "192.0.2.10", true},
			{"fe80::1%eth0", "", false},
			{"::ffff:192.0.2.10%eth0", "", false},
			{"127.0.0.1", "127.0.0.1", false},
			{"::1", "::1", false},
			{"224.0.0.1", "224.0.0.1", false},
			{"0.0.0.0", "0.0.0.0", false},
			{"localhost", "", false},
			{"1.2.3.4.5", "", false},
		} {
			got, ok := endpointHost(tc.input)
			if ok != tc.wantOK || got != tc.want {
				t.Errorf("endpointHost(%q) = (%q, %v), want (%q, %v)", tc.input, got, ok, tc.want, tc.wantOK)
			}
		}

		for _, tc := range []struct {
			addr string
			want bool
		}{
			{"192.0.2.1", true},
			{"2001:db8::1", true},
			{"::ffff:192.0.2.1", false},
			{"127.0.0.1", false},
			{"::1", false},
			{"fe80::1", false},
			{"fe80::1%eth0", false},
			{"ff02::1", false},
			{"0.0.0.0", false},
		} {
			a := netip.MustParseAddr(tc.addr)
			if got := usableAddress(a); got != tc.want {
				t.Errorf("usableAddress(%s) = %v, want %v", tc.addr, got, tc.want)
			}
		}
		if usableAddress(netip.Addr{}) {
			t.Error("zero netip.Addr reported usable")
		}
	})

	t.Run("sshPublicKey", func(t *testing.T) {
		validKey := covSyntheticEd25519Key(7)
		wrongTypeBlob := make([]byte, 51)
		binary.BigEndian.PutUint32(wrongTypeBlob[0:4], 11)
		copy(wrongTypeBlob[4:15], "ssh-ed99999")
		binary.BigEndian.PutUint32(wrongTypeBlob[15:19], 32)
		wrongKeyLenBlob := make([]byte, 51)
		binary.BigEndian.PutUint32(wrongKeyLenBlob[0:4], 11)
		copy(wrongKeyLenBlob[4:15], "ssh-ed25519")
		binary.BigEndian.PutUint32(wrongKeyLenBlob[15:19], 31)

		for _, tc := range []struct {
			name string
			key  string
			want bool
		}{
			{"valid ed25519", validKey, true},
			{"trailing comment rejected", validKey + " admin@host", false},
			{"options prefix rejected", "no-pty " + validKey, false},
			{"wrong prefix rejected", "ssh-rsa " + strings.TrimPrefix(validKey, "ssh-ed25519 "), false},
			{"embedded newline rejected", validKey[:20] + "\n" + validKey[20:], false},
			{"embedded tab rejected", validKey[:20] + "\t" + validKey[20:], false},
			{"wrong blob length rejected", "ssh-ed25519 " + base64.StdEncoding.EncodeToString(make([]byte, 50)), false},
			{"wrong inner type rejected", "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wrongTypeBlob), false},
			{"wrong key length header rejected", "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wrongKeyLenBlob), false},
			{"bad base64 rejected", "ssh-ed25519 @@@not-base64@@@", false},
		} {
			if got := sshPublicKey(tc.key); got != tc.want {
				t.Errorf("%s: sshPublicKey = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("sortAndHasDuplicate and hasDNSDuplicate", func(t *testing.T) {
		vals := []string{"b", "a", "c"}
		if sortAndHasDuplicate(vals) {
			t.Fatal("distinct values reported duplicate")
		}
		if !slices.Equal(vals, []string{"a", "b", "c"}) {
			t.Fatalf("values not sorted: %v", vals)
		}
		if !sortAndHasDuplicate([]string{"b", "a", "b"}) {
			t.Fatal("duplicate values not detected")
		}
		if hasDNSDuplicate([]string{"192.0.2.1", "192.0.2.2"}) {
			t.Fatal("distinct DNS entries reported duplicate")
		}
		if !hasDNSDuplicate([]string{"192.0.2.1", "192.0.2.2", "192.0.2.1"}) {
			t.Fatal("duplicate DNS entry not detected")
		}
	})
}

func TestBuild_CoverageReadersAdministratorNetworkAndPlan(t *testing.T) {
	if _, err := (Plan{}).JSON(); err == nil {
		t.Fatal("zero Plan.JSON() succeeded")
	}
	if _, err := Build(nil); !errors.Is(err, ErrCannotRead) {
		t.Fatalf("Build(nil) = %v, want ErrCannotRead", err)
	}
	if _, err := Build(covErrReader{}); !errors.Is(err, ErrCannotRead) {
		t.Fatalf("Build(errReader) = %v, want ErrCannotRead", err)
	}

	t.Run("local owner plan has three operations and accepts empty console URL", func(t *testing.T) {
		raw := covValidDocJSON(func(doc map[string]any) {
			hostMap := doc["host"].(map[string]any)
			hostMap["owner"] = "local"
			hostMap["administrator"] = "installed"
			hostMap["ssh_authorized_keys"] = []string{}
			productMap := doc["product"].(map[string]any)
			productMap["public_console_url"] = ""
			productMap["update_channel"] = "lts"
		})
		plan, err := Build(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("local owner document refused: %v", err)
		}
		out, err := plan.JSON()
		if err != nil {
			t.Fatal(err)
		}
		var parsed struct {
			Operations []struct{ Owner, Action string } `json:"operations"`
			Answers    struct {
				Host struct {
					Hostname string `json:"hostname"`
				} `json:"host"`
			} `json:"answers"`
		}
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.Operations) != 3 || parsed.Operations[0].Owner != "olivares" || parsed.Operations[0].Action != "verify-host-settings" {
			t.Fatalf("unexpected local operations: %+v", parsed.Operations)
		}
		if parsed.Answers.Host.Hostname != "appliance.example.test" {
			t.Fatalf("hostname was not normalized to lowercase: %q", parsed.Answers.Host.Hostname)
		}
	})

	t.Run("validation refusal paths", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			mutate   func(map[string]any)
			wantPath string
		}{
			{
				name: "local owner requires file source",
				mutate: func(doc map[string]any) {
					doc["source"] = "nocloud"
					hostMap := doc["host"].(map[string]any)
					hostMap["owner"] = "local"
					hostMap["ssh_authorized_keys"] = []string{}
				},
				wantPath: "$.source",
			},
			{
				name: "invalid administrator value",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["administrator"] = "manual"
				},
				wantPath: "$.host.administrator",
			},
			{
				name: "deferred administrator requires file source",
				mutate: func(doc map[string]any) {
					doc["source"] = "nocloud"
					hostMap := doc["host"].(map[string]any)
					hostMap["administrator"] = "deferred"
					hostMap["ssh_authorized_keys"] = []string{}
				},
				wantPath: "$.host.administrator",
			},
			{
				name: "deferred administrator refuses SSH keys",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["administrator"] = "deferred"
				},
				wantPath: "$.host.ssh_authorized_keys",
			},
			{
				name: "empty management interfaces array refused",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["management_interfaces"] = []string{}
				},
				wantPath: "$.host.management_interfaces",
			},
			{
				name: "duplicate management interfaces refused",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["management_interfaces"] = []string{"eth0", "eth0"}
				},
				wantPath: "$.host.management_interfaces",
			},
			{
				name: "portal listen management requires management interfaces",
				mutate: func(doc map[string]any) {
					doc["portal"] = map[string]any{"listen": "management"}
				},
				wantPath: "$.portal.listen",
			},
			{
				name: "portal listen invalid value refused",
				mutate: func(doc map[string]any) {
					doc["portal"] = map[string]any{"listen": "public"}
				},
				wantPath: "$.portal.listen",
			},
			{
				name: "unsupported update channel refused",
				mutate: func(doc map[string]any) {
					doc["product"].(map[string]any)["update_channel"] = "nightly"
				},
				wantPath: "$.product.update_channel",
			},
			{
				name: "static network loopback interface refused",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["network"] = map[string]any{
						"mode": "static",
						"interfaces": []any{
							map[string]any{"name": "lo", "ipv4": map[string]any{"addresses": []string{"192.0.2.10/24"}}},
						},
					}
				},
				wantPath: "$.host.network.interfaces[0].name",
			},
			{
				name: "static network duplicate interface refused",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["network"] = map[string]any{
						"mode": "static",
						"interfaces": []any{
							map[string]any{"name": "eth0", "ipv4": map[string]any{"addresses": []string{"192.0.2.10/24"}}},
							map[string]any{"name": "eth0", "ipv4": map[string]any{"addresses": []string{"192.0.2.11/24"}}},
						},
					}
				},
				wantPath: "$.host.network.interfaces[1].name",
			},
			{
				name: "static network interface without family refused",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["network"] = map[string]any{
						"mode":       "static",
						"interfaces": []any{map[string]any{"name": "eth0"}},
					}
				},
				wantPath: "$.host.network.interfaces[0]",
			},
			{
				name: "static network empty family addresses refused",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["network"] = map[string]any{
						"mode": "static",
						"interfaces": []any{
							map[string]any{"name": "eth0", "ipv4": map[string]any{"addresses": []string{}}},
						},
					}
				},
				wantPath: "$.host.network.interfaces[0].ipv4.addresses",
			},
			{
				name: "static network gateway conflicts with interface address",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["network"] = map[string]any{
						"mode": "static",
						"interfaces": []any{
							map[string]any{
								"name": "eth0",
								"ipv4": map[string]any{"addresses": []string{"192.0.2.10/24"}, "gateway": "192.0.2.10"},
							},
						},
					}
				},
				wantPath: "$.host.network.interfaces[0].ipv4.gateway",
			},
			{
				name: "static network gateway wrong family refused",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["network"] = map[string]any{
						"mode": "static",
						"interfaces": []any{
							map[string]any{
								"name": "eth0",
								"ipv4": map[string]any{"addresses": []string{"192.0.2.10/24"}, "gateway": "2001:db8::1"},
							},
						},
					}
				},
				wantPath: "$.host.network.interfaces[0].ipv4.gateway",
			},
			{
				name: "dns search rejects literal IP address",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["network"] = map[string]any{
						"mode": "dhcp",
						"dns":  map[string]any{"search": []string{"192.0.2.53"}},
					}
				},
				wantPath: "$.host.network.dns.search[0]",
			},
			{
				name: "duplicate time servers refused",
				mutate: func(doc map[string]any) {
					doc["host"].(map[string]any)["time"] = map[string]any{
						"timezone": "UTC",
						"servers":  []string{"time.example.test", "TIME.EXAMPLE.TEST"},
					}
				},
				wantPath: "$.host.time.servers",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := Build(strings.NewReader(covValidDocJSON(tc.mutate)))
				var verr *ValidationError
				if !errors.As(err, &verr) {
					t.Fatalf("got err=%v, want *ValidationError", err)
				}
				if verr.Path != tc.wantPath {
					t.Fatalf("ValidationError.Path = %q (err=%v), want %q", verr.Path, err, tc.wantPath)
				}
			})
		}
	})
}
