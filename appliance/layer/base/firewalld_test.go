// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/answers/carriers"
)

// systemctlStates answers systemctl is-enabled and is-active from a table, and records each call.
func systemctlStates(states map[string]string, calls *[]string) carriers.Runner {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		if name != "systemctl" || len(args) != 2 {
			return nil, errors.New("unexpected program")
		}
		state, ok := states[args[0]+" "+args[1]]
		if !ok {
			return nil, errors.New("exit status 1")
		}
		return []byte(state + "\n"), nil
	}
}

func TestFirewalld_CompletesOnlyWhileFirewalldRunsAndNftablesDoesNot(t *testing.T) {
	good := map[string]string{
		"is-enabled nftables.service":  "disabled",
		"is-active nftables.service":   "inactive",
		"is-enabled firewalld.service": "enabled",
		"is-active firewalld.service":  "active",
	}
	for _, tc := range []struct {
		name, key, state, reason string
	}{
		{"nftables enabled", "is-enabled nftables.service", "enabled", "nftables.service is enabled"},
		{"nftables unreadable", "is-enabled nftables.service", "", "could not be read"},
		{"nftables running", "is-active nftables.service", "active", "nftables.service is running"},
		{"firewalld disabled", "is-enabled firewalld.service", "disabled", `firewalld.service is "disabled", not enabled`},
		{"firewalld masked", "is-enabled firewalld.service", "masked", "not enabled"},
		{"firewalld unreadable", "is-enabled firewalld.service", "", "firewalld.service is unreadable"},
		{"firewalld stopped", "is-active firewalld.service", "inactive", `firewalld.service is "inactive", not active`},
		{"firewalld failed", "is-active firewalld.service", "failed", "not active"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			states := map[string]string{}
			for k, v := range good {
				states[k] = v
			}
			if tc.state == "" {
				delete(states, tc.key)
			} else {
				states[tc.key] = tc.state
			}
			var calls []string
			_, err := Firewalld{Run: systemctlStates(states, &calls)}.Apply(context.Background(), Input{})
			var outcome *Outcome
			if !errors.As(err, &outcome) || outcome.State != Refused || !strings.Contains(outcome.Reason, tc.reason) {
				t.Fatalf("want a refusal naming %q, got %v", tc.reason, err)
			}
		})
	}
	for _, absent := range []string{"masked", "not-found"} {
		states := map[string]string{}
		for k, v := range good {
			states[k] = v
		}
		states["is-enabled nftables.service"] = absent
		var calls []string
		effect, err := Firewalld{Run: systemctlStates(states, &calls)}.Apply(context.Background(), Input{})
		if err != nil || effect == "" {
			t.Fatalf("nftables.service %s: %q, %v", absent, effect, err)
		}
		want := []string{"systemctl is-enabled nftables.service", "systemctl is-active nftables.service",
			"systemctl is-enabled firewalld.service", "systemctl is-active firewalld.service"}
		if !slices.Equal(calls, want) {
			t.Fatalf("ran %q, want only %q", calls, want)
		}
		if err := (Firewalld{Run: systemctlStates(states, &calls)}).Verify(context.Background(), Input{}, effect); err != nil {
			t.Fatalf("the recorded stage does not verify on the same host: %v", err)
		}
		states["is-active firewalld.service"] = "inactive"
		if err := (Firewalld{Run: systemctlStates(states, &calls)}).Verify(context.Background(), Input{}, effect); err == nil {
			t.Fatal("a stopped firewalld verifies")
		}
	}
}

// appliance-firstboot runs the stage with carriers.ExecRunner, whose closed list must hold systemctl.
func TestFirewalld_RunsOnlyAProgramExecRunnerRuns(t *testing.T) {
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name)
		return nil, nil
	}
	_, _ = Firewalld{Run: run}.Apply(context.Background(), Input{})
	done, cancel := context.WithCancel(context.Background())
	cancel()
	for _, name := range calls {
		if _, err := carriers.ExecRunner(done, name); errors.Is(err, carriers.ErrUnlistedProgram) {
			t.Fatalf("the stage runs %q, which ExecRunner refuses", name)
		}
	}
	if len(calls) == 0 {
		t.Fatal("the stage ran nothing")
	}
}

type firewalldDocument struct {
	XMLName xml.Name
	Ports   []struct {
		Protocol string `xml:"protocol,attr"`
		Port     string `xml:"port,attr"`
	} `xml:"port"`
	Services []struct {
		Name string `xml:"name,attr"`
	} `xml:"service"`
	Forwards []struct {
		Port     string `xml:"port,attr"`
		Protocol string `xml:"protocol,attr"`
		ToPort   string `xml:"to-port,attr"`
		ToAddr   string `xml:"to-addr,attr"`
	} `xml:"forward-port"`
	Interfaces []struct {
		Name string `xml:"name,attr"`
	} `xml:"interface"`
	Target string `xml:"target,attr"`
}

func readFirewalld(t *testing.T, name string) firewalldDocument {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, "appliance/layer/base/firewalld", name))
	if err != nil {
		t.Fatal(err)
	}
	var doc firewalldDocument
	if err := xml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return doc
}

func serviceNames(doc firewalldDocument) []string {
	var names []string
	for _, s := range doc.Services {
		names = append(names, s.Name)
	}
	slices.Sort(names)
	return names
}

// The product's firewalld service is its two listeners and nothing else.
func TestFirewalld_TheProductServiceIsItsTwoPorts(t *testing.T) {
	var service struct {
		XMLName xml.Name
		Ports   []struct {
			Protocol string `xml:"protocol,attr"`
			Port     string `xml:"port,attr"`
		} `xml:"port"`
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, "packaging/firewalld/olivares.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(data, &service); err != nil || service.XMLName.Local != "service" {
		t.Fatalf("not a firewalld service: %v", err)
	}
	var ports []string
	for _, p := range service.Ports {
		ports = append(ports, p.Port+"/"+p.Protocol)
	}
	if !slices.Equal(ports, ProductPorts) {
		t.Fatalf("the service opens %q, the product listens on %q", ports, ProductPorts)
	}
}

// Cockpit's 9090 is admitted in the management zone alone; the default zone admits SSH and the product, with 443 on
// the product's console; neither zone admits the Appliance Console's 9443, binds an interface or changes the target.
func TestFirewalld_CockpitIsReachableOnlyFromTheManagementZone(t *testing.T) {
	defaultZone := readFirewalld(t, "zone-olivares.xml")
	management := readFirewalld(t, "zone-olivares-management.xml")
	if got := serviceNames(defaultZone); !slices.Equal(got, []string{"dhcpv6-client", "mdns", "olivares", "ssh"}) {
		t.Fatalf("the default zone admits %q", got)
	}
	if got := serviceNames(management); !slices.Equal(got, []string{"cockpit", "dhcpv6-client", "mdns", "olivares", "ssh"}) {
		t.Fatalf("the management zone admits %q", got)
	}
	for name, zone := range map[string]firewalldDocument{"olivares": defaultZone, "olivares-management": management} {
		if zone.XMLName.Local != "zone" || zone.Target != "" || len(zone.Interfaces) != 0 {
			t.Fatalf("%s: element %q, target %q, interfaces %v: the zone keeps firewalld's default target and binds no interface",
				name, zone.XMLName.Local, zone.Target, zone.Interfaces)
		}
		if len(zone.Ports) != 0 {
			t.Fatalf("%s opens ports outside a service: %+v", name, zone.Ports)
		}
		console := strings.TrimSuffix(ProductConsolePort, "/tcp")
		if len(zone.Forwards) != 1 || zone.Forwards[0].Port != "443" || zone.Forwards[0].Protocol != "tcp" ||
			zone.Forwards[0].ToPort != console || zone.Forwards[0].ToAddr != "" {
			t.Fatalf("%s forwards %+v, want 443/tcp to this host's %s", name, zone.Forwards, console)
		}
	}
	for _, file := range []string{"appliance/layer/base/firewalld/zone-olivares.xml",
		"appliance/layer/base/firewalld/zone-olivares-management.xml", "packaging/firewalld/olivares.xml"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, file))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), `port="9443"`) {
			t.Fatalf("%s opens the Appliance Console's 9443", file)
		}
	}
}

// fakeZones keeps zones in a map and records each bind.
type fakeZones struct {
	zones map[string]string
	binds []string
}

func (z *fakeZones) Zone(_ context.Context, iface string) (string, error) { return z.zones[iface], nil }
func (z *fakeZones) Bind(_ context.Context, iface, zone string) error {
	z.binds = append(z.binds, iface)
	z.zones[iface] = zone
	return nil
}

func runningFirewalld() map[string]string {
	return map[string]string{
		"is-enabled nftables.service":  "not-found",
		"is-active nftables.service":   "inactive",
		"is-enabled firewalld.service": "enabled",
		"is-active firewalld.service":  "active",
	}
}

// Owner decision (#4876, 14:0xZ): the interfaces a seed exposes the host's administration on
// (host.management_interfaces) are bound to olivares-management, permanently; Verify binds nothing and refuses a
// binding that moved.
func TestFirewalld_BindsTheDeclaredManagementInterfacesToTheManagementZone(t *testing.T) {
	in := Input{Answers: Answers{ManagementInterfaces: []string{"eth1", "eth0"}}}
	zones := &fakeZones{zones: map[string]string{}}
	var calls []string
	stage := Firewalld{Run: systemctlStates(runningFirewalld(), &calls), Zones: zones}
	effect, err := stage.Apply(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(zones.binds, []string{"eth0", "eth1"}) || zones.zones["eth0"] != ManagementZone || zones.zones["eth1"] != ManagementZone {
		t.Fatalf("bound %q, zones %v", zones.binds, zones.zones)
	}
	if !strings.Contains(string(effect), ManagementZone+": eth0 eth1") {
		t.Fatalf("the record does not name the bound interfaces: %q", effect)
	}
	zones.binds = nil
	if err := stage.Verify(context.Background(), in, effect); err != nil || len(zones.binds) != 0 {
		t.Fatalf("verify: %v, bound %q", err, zones.binds)
	}
	zones.zones["eth1"] = ""
	if err := stage.Verify(context.Background(), in, effect); err == nil || !strings.Contains(err.Error(), "eth1 is in the default zone") {
		t.Fatalf("a management interface moved back to the default zone verifies: %v", err)
	}
}

// With no interface selected nothing is bound and Cockpit's 9090 stays closed: no interface is in olivares-management.
// An old file whose console fields did not expose it on the interfaces selects none (management_answers_test.go).
func TestFirewalld_BindsNothingWhenTheAnswersSelectNoManagementInterface(t *testing.T) {
	for name, answers := range map[string]Answers{
		"none declared": {},
		"empty list":    {ManagementInterfaces: []string{}},
	} {
		t.Run(name, func(t *testing.T) {
			zones := &fakeZones{zones: map[string]string{}}
			var calls []string
			effect, err := Firewalld{Run: systemctlStates(runningFirewalld(), &calls), Zones: zones}.Apply(context.Background(), Input{Answers: answers})
			if err != nil || len(zones.binds) != 0 || !strings.Contains(string(effect), "holds no interface") {
				t.Fatalf("effect %q, err %v, bound %q", effect, err, zones.binds)
			}
		})
	}
	selected := Input{Answers: Answers{ManagementInterfaces: []string{"eth1"}}}
	var calls []string
	if _, err := (Firewalld{Run: systemctlStates(runningFirewalld(), &calls)}).Apply(context.Background(), selected); err == nil {
		t.Fatal("selected interfaces with no zone binder were left unbound")
	}
}

// B2 (#4876 review): Docker puts its bridges in a zone named docker, and makes one with target ACCEPT only when none
// exists. The shipped one admits from a container what the removed firewall owner did, SSH and the product, and never
// Cockpit; container traffic to other networks is the egress policy's, which never names the host.
func TestFirewalld_DockerBridgesReachSSHAndTheProductAndNeverCockpit(t *testing.T) {
	docker := readFirewalld(t, "zone-docker.xml")
	if docker.XMLName.Local != "zone" || docker.Target != "" || len(docker.Interfaces) != 0 || len(docker.Ports) != 0 || len(docker.Forwards) != 0 {
		t.Fatalf("the docker zone is %+v: it keeps firewalld's default target, binds no interface and opens no port", docker)
	}
	if got := serviceNames(docker); !slices.Equal(got, []string{"olivares", "ssh"}) {
		t.Fatalf("a container reaches %q on the host", got)
	}
	var policy struct {
		XMLName xml.Name
		Target  string `xml:"target,attr"`
		Ingress []struct {
			Name string `xml:"name,attr"`
		} `xml:"ingress-zone"`
		Egress []struct {
			Name string `xml:"name,attr"`
		} `xml:"egress-zone"`
		Services []struct {
			Name string `xml:"name,attr"`
		} `xml:"service"`
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, "appliance/layer/base/firewalld/policy-olivares-docker-egress.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := xml.Unmarshal(data, &policy); err != nil || policy.XMLName.Local != "policy" {
		t.Fatalf("not a firewalld policy: %v", err)
	}
	if policy.Target != "ACCEPT" || len(policy.Ingress) != 1 || policy.Ingress[0].Name != "docker" ||
		len(policy.Egress) != 1 || policy.Egress[0].Name != "ANY" || len(policy.Services) != 0 {
		t.Fatalf("the egress policy is %+v: docker to ANY (never HOST), ACCEPT", policy)
	}
	if strings.Contains(string(data), "HOST") || strings.Contains(string(data), "cockpit") {
		t.Fatal("the egress policy names the host or Cockpit")
	}
}
