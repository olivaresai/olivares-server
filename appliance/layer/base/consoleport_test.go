// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only

package base

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// portHost is the server the console port step runs on: the host CLI's read of the saved port, ss, semanage's
// loaded labels (which -a and -d change) and firewall-cmd, each call recorded.
type portHost struct {
	inUse  map[int]bool
	labels map[int]string
	failOn string // a firewall-cmd or semanage argument line that fails
	calls  []string
}

func (h *portHost) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.TrimPrefix(strings.TrimPrefix(name, "/usr/sbin/"), "/usr/bin/") + " " + strings.Join(args, " ")
	if name == semanageBinary {
		line = "semanage " + strings.Join(args, " ")
	}
	h.calls = append(h.calls, line)
	if h.failOn != "" && strings.Contains(line, h.failOn) {
		return nil, errors.New("refused")
	}
	switch name {
	case semanageBinary:
		if args[1] == "-l" {
			var b strings.Builder
			b.WriteString("unreserved_port_t              tcp      61000-65535, 1024-32767\n")
			b.WriteString("http_port_t                    tcp      80, 81, 443, 488, 8008, 8009, 9000\n")
			b.WriteString("ephemeral_port_t               tcp      32768-60999\n")
			for port, kind := range h.labels {
				b.WriteString(kind + "   tcp   " + strconv.Itoa(port) + "\n")
			}
			return []byte(b.String()), nil
		}
		port, _ := strconv.Atoi(args[len(args)-1])
		if args[1] == "-a" {
			h.labels[port] = args[3]
		} else {
			delete(h.labels, port)
		}
	}
	return nil, nil
}

func (h *portHost) firewall(_ context.Context, kind, name string, port int, enable bool) error {
	line := fmt.Sprintf("firewall %s %s %d %t", kind, name, port, enable)
	h.calls = append(h.calls, line)
	if h.failOn != "" && strings.Contains(line, h.failOn) {
		return errors.New("refused")
	}
	return nil
}

// portStep is the step on a root whose product account is the test's own user, as the engine's record's owner.
func portStep(t *testing.T, h *portHost) (ConsolePort, string) {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{consolePortStateDir, ProductDataDir, "/etc", "/proc/self/net"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, ConsoleIssueDir), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"tcp", "tcp6"} {
		rows := "  sl  local_address rem_address st\n"
		if family == "tcp6" {
			for port := range h.inUse {
				rows += fmt.Sprintf("0: 00000000000000000000000000000000:%04X 00000000000000000000000000000000:0000 0A\n", port)
			}
		}
		if err := os.WriteFile(filepath.Join(root, "proc/self/net", family), []byte(rows), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	passwd := "root:x:0:0:root:/root:/bin/bash\nolivares:x:" + strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()) + "::/var/lib/olivares:/sbin/nologin\n"
	if err := os.WriteFile(filepath.Join(root, "/etc/passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	if h.labels == nil {
		h.labels = map[int]string{8443: ConsolePortType}
	}
	return ConsolePort{
		Host:     Host{Root: root, Run: h.run},
		Hostname: func() (string, error) { return "node.example.test", nil },
		Interfaces: func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"10.0.2.15"}},
			}, nil
		},
		DefaultRouteInterfaces: func() ([]string, error) { return []string{"enp0s1"}, nil },
		firewallChange:         h.firewall,
	}, filepath.Join(root, consolePortStateDir, consolePortRecord)
}

// save writes the engine's record of the saved port as the engine does ("" removes it).
func save(t *testing.T, step ConsolePort, content string) {
	t.Helper()
	path := step.Host.path(savedPortFile)
	if content == "" {
		_ = os.Remove(path)
		return
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

func refusedFor(t *testing.T, err error, want string) {
	t.Helper()
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Refused || !strings.Contains(outcome.Reason, want) {
		t.Fatalf("got %v, want a refusal that says %q", err, want)
	}
}

func changes(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "firewall ") || strings.HasPrefix(c, "semanage port -a") || strings.HasPrefix(c, "semanage port -d") {
			out = append(out, c)
		}
	}
	return out
}

// The step never makes a port of another type, and asks semanage nothing but to list, add or delete the console's.
func boundedToTheConsoleType(t *testing.T, calls []string) {
	t.Helper()
	for _, c := range calls {
		if !strings.HasPrefix(c, "semanage") {
			continue
		}
		if c != "semanage port -l" && !strings.HasPrefix(c, "semanage port -a -t "+ConsolePortType+" -p tcp ") &&
			!strings.HasPrefix(c, "semanage port -d -t "+ConsolePortType+" -p tcp ") {
			t.Fatalf("semanage was asked %q: the step touches its own port type only", c)
		}
	}
}

func TestConsolePort_RefusesWhatTheConsoleMayNotTakeAndChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		name, saved string
		inUse       int
		want        string
	}{
		{"SSH", "22\n", 0, "SSH's"},
		{"gRPC", "8444\n", 0, "gRPC listener's"},
		{"Cockpit", "9090\n", 0, "Cockpit's"},
		{"443", "443\n", 0, "below 1024"},
		{"80", "80\n", 0, "below 1024"},
		{"in use", "9443\n", 9443, "in use by another program"},
		{"another type", "8008\n", 0, "already SELinux's http_port_t"},
		{"an ephemeral range", "40000\n", 0, "already SELinux's ephemeral_port_t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &portHost{inUse: map[int]bool{}}
			if tc.inUse != 0 {
				h.inUse[tc.inUse] = true
			}
			step, record := portStep(t, h)
			save(t, step, tc.saved)
			port, changed, _, err := step.Apply(context.Background())
			refusedFor(t, err, tc.want)
			if changed || port != DeploymentConsolePort {
				t.Fatalf("a refusal changed the console: port %d, changed %v", port, changed)
			}
			if got := changes(h.calls); len(got) != 0 {
				t.Fatalf("a refusal labeled or opened something: %q", got)
			}
			if _, err := os.Stat(record); !os.IsNotExist(err) {
				t.Fatal("a refusal wrote the record")
			}
			if h.labels[DeploymentConsolePort] != ConsolePortType {
				t.Fatal("8443 lost its label")
			}
		})
	}
}

// The engine writes the record and the root step reads it: anything but the product's account's own regular file of a
// port's digits and a newline is no saved port, and the console keeps 8443 and says why. No record at all is the
// ordinary «none saved» and says nothing.
func TestConsolePort_AnUntrustedRecordIsNoSavedPort(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, path string)
		want string
	}{
		{"missing", func(t *testing.T, path string) {}, ""},
		{"a link", func(t *testing.T, path string) {
			target := path + ".real"
			if err := os.WriteFile(target, []byte("9443\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, "is not a regular file"},
		{"a directory", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "is not a regular file"},
		{"another writer", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("9443\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o666); err != nil {
				t.Fatal(err)
			}
		}, "not the product's account's alone"},
		{"longer than a port", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("9443\n9443\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "longer than a port"},
		{"not digits", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("94a3\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "digits and a newline"},
		{"no newline", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("9443"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "digits and a newline"},
		{"out of range", func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("70000\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "not a port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &portHost{inUse: map[int]bool{}}
			step, record := portStep(t, h)
			tc.make(t, step.Host.path(savedPortFile))
			port, changed, note, err := step.Apply(context.Background())
			if err != nil || changed || port != DeploymentConsolePort || len(changes(h.calls)) != 0 {
				t.Fatalf("port %d, changed %v, %v, %q: want 8443 kept, nothing changed", port, changed, err, changes(h.calls))
			}
			if tc.want == "" && note != "" || tc.want != "" && !strings.Contains(note, tc.want) {
				t.Fatalf("note %q, want %q", note, tc.want)
			}
			if _, err := os.Stat(record); !os.IsNotExist(err) {
				t.Fatal("an untrusted record wrote the step's record")
			}
		})
	}
	// Owned by another account: the product's account is someone else in the host's passwd.
	h := &portHost{inUse: map[int]bool{}}
	step, _ := portStep(t, h)
	save(t, step, "9443\n")
	passwd := "olivares:x:" + strconv.Itoa(os.Getuid()+1) + ":0::/var/lib/olivares:/sbin/nologin\n"
	if err := os.WriteFile(step.Host.path("/etc/passwd"), []byte(passwd), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, changed, note, err := step.Apply(context.Background()); err != nil || changed || !strings.Contains(note, "not the product's account's alone") {
		t.Fatalf("a record of another owner: changed %v, %v, note %q", changed, err, note)
	}
}

func TestConsolePort_InvalidOrMissingRequestKeepsPreviouslyAppliedPort(t *testing.T) {
	for _, raw := range []string{"", "bad\n", "65536\n"} {
		t.Run(strconv.Quote(raw), func(t *testing.T) {
			h := &portHost{}
			step, record := portStep(t, h)
			save(t, step, "9443\n")
			if _, _, _, err := step.Apply(context.Background()); err != nil {
				t.Fatal(err)
			}
			h.calls = nil
			save(t, step, raw)
			port, changed, why, err := step.Apply(context.Background())
			if err != nil || changed || port != 9443 || !strings.Contains(why, "keeps 9443") {
				t.Fatalf("port=%d changed=%v reason=%q err=%v", port, changed, why, err)
			}
			if len(changes(h.calls)) != 0 {
				t.Fatalf("host changes after a refused request: %q", h.calls)
			}
			if data, err := os.ReadFile(record); err != nil || string(data) != "OLIVARES_CONSOLE_IN_FORCE=9443\n" {
				t.Fatalf("port in force: %q, %v", data, err)
			}
		})
	}
}

// The change: the new port labeled, opened and forwarded from 443 before anything is taken back, and the record last;
// the same saved port again changes nothing; the change back (no saved port) takes the port back and leaves 8443 as it
// always is.
func TestConsolePort_ChangesThePortAndBackAndRunsAgainUnchanged(t *testing.T) {
	h := &portHost{inUse: map[int]bool{}}
	step, record := portStep(t, h)
	save(t, step, "9443\n")
	port, changed, _, err := step.Apply(context.Background())
	if err != nil || !changed || port != 9443 {
		t.Fatalf("the change: port %d, changed %v, %v", port, changed, err)
	}
	want := []string{
		"semanage port -a -t olivares_console_port_t -p tcp 9443",
		"firewall service olivares 9443 true",
		"firewall zone olivares 9443 true",
		"firewall zone olivares 8443 false",
		"firewall zone olivares-management 9443 true",
		"firewall zone olivares-management 8443 false",
		"firewall reload  0 false",
	}
	if got := changes(h.calls); !slices.Equal(got, want) {
		t.Fatalf("the change ran\n%q\nwant\n%q", got, want)
	}
	if data, _ := os.ReadFile(record); string(data) != "OLIVARES_CONSOLE_IN_FORCE=9443\n" {
		t.Fatalf("record %q", data)
	}

	h.calls = nil
	if port, changed, _, err := step.Apply(context.Background()); err != nil || changed || port != 9443 || len(changes(h.calls)) != 0 {
		t.Fatalf("the same port again: port %d, changed %v, %v, %q", port, changed, err, changes(h.calls))
	}

	h.calls = nil
	save(t, step, "8443\n")
	port, changed, _, err = step.Apply(context.Background())
	if err != nil || !changed || port != DeploymentConsolePort {
		t.Fatalf("the change back: port %d, changed %v, %v", port, changed, err)
	}
	want = []string{
		"firewall zone olivares 8443 true",
		"firewall zone olivares 9443 false",
		"firewall zone olivares-management 8443 true",
		"firewall zone olivares-management 9443 false",
		"firewall reload  0 false",
		"firewall service olivares 9443 false",
		"semanage port -d -t olivares_console_port_t -p tcp 9443",
		"firewall reload  0 false",
	}
	if got := changes(h.calls); !slices.Equal(got, want) {
		t.Fatalf("the change back ran\n%q\nwant\n%q", got, want)
	}
	if _, ok := h.labels[9443]; ok || h.labels[8443] != ConsolePortType {
		t.Fatalf("labels after the change back: %v", h.labels)
	}
	if data, _ := os.ReadFile(record); string(data) != "OLIVARES_CONSOLE_IN_FORCE=8443\n" {
		t.Fatalf("record %q", data)
	}
	boundedToTheConsoleType(t, h.calls)
}

// From one saved port to another: the new one is in place before the old one is released.
func TestConsolePort_AddsTheNewPortBeforeItReleasesTheOld(t *testing.T) {
	h := &portHost{inUse: map[int]bool{}}
	step, _ := portStep(t, h)
	save(t, step, "9443\n")
	if _, _, _, err := step.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.calls = nil
	save(t, step, "9555\n")
	if _, _, _, err := step.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := changes(h.calls)
	added := slices.Index(got, "semanage port -a -t olivares_console_port_t -p tcp 9555")
	released := slices.Index(got, "semanage port -d -t olivares_console_port_t -p tcp 9443")
	opened := slices.Index(got, "firewall service olivares 9555 true")
	closed := slices.Index(got, "firewall service olivares 9443 false")
	if added < 0 || released < 0 || opened < 0 || closed < 0 || added > released || opened > closed {
		t.Fatalf("order %q", got)
	}
	boundedToTheConsoleType(t, h.calls)
}

// Stopped between the new port's label and its record (here the firewall refuses), the console keeps 8443 and the
// step's record; the next start finishes the change without labeling the port twice.
func TestConsolePort_AnInterruptedChangeLeavesTheConsoleReachableAndFinishesNextTime(t *testing.T) {
	h := &portHost{inUse: map[int]bool{}, failOn: "firewall reload"}
	step, record := portStep(t, h)
	save(t, step, "9443\n")
	_, _, _, err := step.Apply(context.Background())
	refusedFor(t, err, "firewall refused")
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatal("an interrupted change wrote the record")
	}
	if h.labels[8443] != ConsolePortType || slices.Contains(h.calls, "firewall service olivares 8443 false") {
		t.Fatal("an interrupted change took 8443 away")
	}
	h.calls, h.failOn = nil, ""
	if port, changed, why, err := step.Apply(context.Background()); err != nil || changed || port != 8443 || !strings.Contains(why, "interrupted") {
		t.Fatalf("recovery = %d, changed=%v, reason=%q, err=%v", port, changed, why, err)
	}
	if h.labels[9443] != "" {
		t.Fatal("recovery left the abandoned label")
	}
	if port, changed, _, err := step.Apply(context.Background()); err != nil || !changed || port != 9443 {
		t.Fatalf("reapplying after recovery: port %d, changed %v, %v", port, changed, err)
	}
	h.calls = nil
	if _, changed, _, err := step.Apply(context.Background()); err != nil || changed || len(changes(h.calls)) != 0 {
		t.Fatalf("the committed port was applied twice: %v, %v, %v", changed, err, h.calls)
	}
	if data, _ := os.ReadFile(record); string(data) != "OLIVARES_CONSOLE_IN_FORCE=9443\n" {
		t.Fatalf("record %q", data)
	}
}

func TestConsolePort_LateInterruptionRestoresPriorCustomPort(t *testing.T) {
	for _, interrupted := range []string{"semanage port -a -t olivares_console_port_t -p tcp 9556", "firewall zone olivares-management 9443 false", "firewall service olivares 9443 false", "semanage port -d"} {
		t.Run(interrupted, func(t *testing.T) {
			h := &portHost{}
			step, record := portStep(t, h)
			save(t, step, "9443\n")
			if _, _, _, err := step.Apply(context.Background()); err != nil {
				t.Fatal(err)
			}
			save(t, step, "9556\n")
			h.failOn = interrupted
			if port, changed, _, err := step.Apply(context.Background()); err == nil || changed || port != 9443 {
				t.Fatalf("failed transition returned port=%d changed=%v err=%v", port, changed, err)
			}
			if data, err := os.ReadFile(record); err != nil || string(data) != "OLIVARES_CONSOLE_IN_FORCE=9443\n" || h.labels[9443] != ConsolePortType {
				t.Fatalf("previous port lost: record=%q, %v, labels=%v", data, err, h.labels)
			}
		})
	}
}

// semanage can give any port any type; the step asks it for its own type only and refuses any other operation.
func TestConsolePort_TouchesNoOtherPortType(t *testing.T) {
	h := &portHost{inUse: map[int]bool{}}
	step, _ := portStep(t, h)
	refusedFor(t, step.label(context.Background(), "-m", 9443), "own port type's ports only")
	for _, c := range h.calls {
		if strings.HasPrefix(c, "semanage port -m") {
			t.Fatalf("semanage was asked to modify: %q", c)
		}
	}
	h.labels[9443] = "http_port_t"
	if err := step.label(context.Background(), "-d", 9443); err != nil {
		t.Fatal(err)
	}
	if h.labels[9443] != "http_port_t" || slices.Contains(h.calls, "semanage port -d -t olivares_console_port_t -p tcp 9443") {
		t.Fatal("the step released a port of another type")
	}
}

// PID 1 starts the root helper once per product start and supplies the
// committed record and the staged request to the unprivileged engine.
func TestConsolePortDropInStartsBoundedHelperBeforeProduct(t *testing.T) {
	dropIn := readRepo(t, "appliance/layer/base/units/olivares.service.d/40-console-port.conf")
	for _, line := range []string{"Wants=olivares-console-port.service", "After=olivares-console-port.service",
		"EnvironmentFile=-/var/lib/olivares-console-port/console-port.env", "EnvironmentFile=-/var/lib/olivares-console-port/console-port"} {
		if !slices.Contains(strings.Split(dropIn, "\n"), line) {
			t.Errorf("missing %s", line)
		}
	}
	unit := readRepo(t, "appliance/layer/base/units/olivares-console-port.service")
	lines := strings.Split(unit, "\n")
	for _, line := range []string{"After=firewalld.service", "PartOf=olivares.service", "Before=olivares.service", "StateDirectory=olivares-console-port", "StateDirectoryMode=0700", "RuntimeDirectory=olivares-console-port-label olivares-console", "RuntimeDirectoryMode=0700", "RuntimeDirectoryPreserve=yes", "Type=notify", "NotifyAccess=main", "ExecStartPre=+/usr/sbin/agetty --reload", "ExecStart=/usr/bin/appliance-firstboot console-port",
		"SELinuxContext=system_u:system_r:olivares_firstboot_t:s0", "ProtectSystem=strict", "ReadWritePaths=/var/lib/selinux /etc/selinux -/run/agetty.reload", "ProtectHome=true", "PrivateTmp=true", "ProtectKernelTunables=true", "ProtectKernelModules=true", "ProtectControlGroups=true", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "AmbientCapabilities="} {
		if !slices.Contains(lines, line) {
			t.Errorf("missing %s", line)
		}
	}
	for _, forbidden := range []string{"NoNewPrivileges=true", "NoNewPrivileges=yes", "NoNewPrivileges=1"} {
		if slices.Contains(lines, forbidden) {
			t.Errorf("unexpected %s: blocks olivares_firstboot_t -> olivares_port_label_t domain transition", forbidden)
		}
	}
}

func TestConsoleBannerUsesTheLocalNameOfAQualifiedHost(t *testing.T) {
	banner := RenderConsoleBannerForPort("10.0.2.15", ConsoleNameSetupURLForPort("node.example.test", "", 9556), 9556)
	if !strings.Contains(banner, "https://node.local:9556/setup") ||
		!strings.Contains(banner, "https://10.0.2.15:9556/setup") || strings.Contains(banner, "example.test.local:") {
		t.Fatal("the banner must show the same first DNS label as the mDNS responder")
	}
	escaped := RenderConsoleBannerForPort("10.0.2.15", ConsoleNameSetupURLForPort(`node\e.example.test`, "", 9556), 9556)
	if strings.Contains(escaped, `node\e`) || !strings.Contains(escaped, "https://olivares.local:9556/setup") {
		t.Fatal("a hostname must not introduce a terminal escape")
	}
}

func TestConsolePortBannerTracksBothAddressesAndKeepsCockpit(t *testing.T) {
	h := &portHost{inUse: map[int]bool{9555: true}}
	step, record := portStep(t, h)
	trigger := step.Host.path("/run/agetty.reload")
	if err := os.MkdirAll(filepath.Dir(trigger), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trigger, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []struct {
		request string
		port    int
		refuse  bool
	}{
		{"9556\n", 9556, false}, {"9555\n", 9556, true}, {"8443\n", 8443, false},
	} {
		before := time.Unix(1, 0)
		if err := os.Chtimes(trigger, before, before); err != nil {
			t.Fatal(err)
		}
		save(t, step, scenario.request)
		port, _, _, err := step.Apply(context.Background())
		if port != scenario.port || (err != nil) != scenario.refuse {
			t.Fatalf("request %q: port=%d err=%v", scenario.request, port, err)
		}
		data, err := os.ReadFile(record)
		if err != nil || string(data) != fmt.Sprintf("OLIVARES_CONSOLE_IN_FORCE=%d\n", port) {
			t.Fatalf("applied record %q: %v", data, err)
		}
		banner, err := os.ReadFile(consoleBannerPath(step.Host))
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{`\4`, `\n.local`, "172.17.0.1"} {
			if strings.Contains(string(banner), bad) {
				t.Fatalf("banner contains forbidden token %q:\n%s", bad, banner)
			}
		}
		var setupURLs []string
		for _, word := range strings.Fields(string(banner)) {
			if strings.HasPrefix(word, "https://") && strings.HasSuffix(word, "/setup") {
				setupURLs = append(setupURLs, word)
			}
		}
		want := []string{fmt.Sprintf("https://10.0.2.15:%d/setup", port), fmt.Sprintf("https://node.local:%d/setup", port)}
		if !slices.Equal(setupURLs, want) {
			t.Fatalf("root record names %d, banner advertises %q, want %q", port, setupURLs, want)
		}
		info, err := os.Stat(trigger)
		if err != nil {
			t.Fatal(err)
		}
		atime := info.Sys().(*syscall.Stat_t).Atim
		if !time.Unix(int64(atime.Sec), int64(atime.Nsec)).Equal(before) {
			t.Fatal("refresh changed agetty's access timestamp")
		}
		if refreshed := info.ModTime().After(before); refreshed == scenario.refuse {
			t.Fatalf("port %d, refusal=%v: agetty refresh=%v", port, scenario.refuse, refreshed)
		}
		if !strings.Contains(string(banner), "https://10.0.2.15:9090") {
			t.Fatal("Cockpit's address changed")
		}
	}
}

func TestConsolePortPublishBannerPreservesCarrierAndPostSetupState(t *testing.T) {
	t.Run("pre-setup carrier-up no-DHCP", func(t *testing.T) {
		h := &portHost{}
		step, _ := portStep(t, h)
		step.Interfaces = func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{
				{Name: "enp0s1", Up: true, Running: true},
			}, nil
		}
		step.DefaultRouteInterfaces = func() ([]string, error) { return nil, nil }
		if err := step.publishBanner(9556); err != nil {
			t.Fatalf("publishBanner: %v", err)
		}
		banner, err := os.ReadFile(consoleBannerPath(step.Host))
		if err != nil {
			t.Fatal(err)
		}
		text := string(banner)
		for _, want := range []string{"Product console and first setup: unavailable", "port 9556", "Network link is up on enp0s1", "no DHCP server detected"} {
			if !strings.Contains(text, want) {
				t.Errorf("banner missing %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "https://:9556") {
			t.Errorf("banner contains broken empty-host URL:\n%s", text)
		}
	})

	t.Run("post-setup with IPv4", func(t *testing.T) {
		h := &portHost{}
		step, _ := portStep(t, h)
		closed := step.Host.path("/etc/olivares-appliance/host-admin.closed")
		if err := os.MkdirAll(filepath.Dir(closed), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(closed, []byte("closed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := step.publishBanner(9556); err != nil {
			t.Fatalf("publishBanner: %v", err)
		}
		banner, err := os.ReadFile(consoleBannerPath(step.Host))
		if err != nil {
			t.Fatal(err)
		}
		text := string(banner)
		if !strings.Contains(text, "Product console: https://10.0.2.15:9556") {
			t.Errorf("post-setup banner missing product console URL:\n%s", text)
		}
		if strings.Contains(text, "/setup") {
			t.Errorf("post-setup banner leaked /setup URL:\n%s", text)
		}
	})

	t.Run("post-setup carrier-up no-DHCP", func(t *testing.T) {
		h := &portHost{}
		step, _ := portStep(t, h)
		closed := step.Host.path("/etc/olivares-appliance/host-admin.closed")
		if err := os.MkdirAll(filepath.Dir(closed), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(closed, []byte("closed\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		step.Interfaces = func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{
				{Name: "enp0s1", Up: true, Running: true},
			}, nil
		}
		step.DefaultRouteInterfaces = func() ([]string, error) { return nil, nil }
		if err := step.publishBanner(9556); err != nil {
			t.Fatalf("publishBanner: %v", err)
		}
		banner, err := os.ReadFile(consoleBannerPath(step.Host))
		if err != nil {
			t.Fatal(err)
		}
		text := string(banner)
		for _, want := range []string{"Product console: unavailable", "port 9556", "Network link is up on enp0s1", "no DHCP server detected"} {
			if !strings.Contains(text, want) {
				t.Errorf("post-setup no-DHCP banner missing %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "Product console and first setup:") || strings.Contains(text, "/setup") {
			t.Errorf("post-setup no-DHCP banner reverted to pre-setup mode:\n%s", text)
		}
	})
}

func TestConsolePortListenerBelongsToTheEngineUnit(t *testing.T) {
	const group, uid, port = 598, 1001, 9556
	msg := make([]byte, inetDiagMessageSize+12)
	msg[0], msg[1] = 2, tcpListenState
	binary.BigEndian.PutUint16(msg[4:6], port)
	binary.NativeEndian.PutUint32(msg[64:68], uid)
	attr := msg[inetDiagMessageSize:]
	binary.NativeEndian.PutUint16(attr[:2], 12)
	binary.NativeEndian.PutUint16(attr[2:4], inetDiagCgroupID)
	binary.NativeEndian.PutUint64(attr[4:], group)
	ok, err := engineListener(msg, 2, group, uid, port)
	if err != nil || !ok {
		t.Fatalf("engine listener refused: %v", err)
	}
	if ok, err := engineListener(msg, 2, group, uid, 9557); ok || err != nil {
		t.Fatal("other port was not skipped")
	}
	if ok, err := engineListener(msg[:inetDiagMessageSize], 2, group, uid, port); ok || err == nil {
		t.Fatal("missing cgroup accepted")
	}
	if ok, err := engineListener(msg, 2, group+1, uid, port); ok || err == nil {
		t.Fatal("other unit's listener accepted")
	}
	if ok, err := engineListener(msg, 2, group, uid+1, port); ok || err == nil {
		t.Fatal("other account's listener accepted")
	}
	binary.NativeEndian.PutUint16(attr[:2], 16)
	if ok, err := engineListener(msg, 2, group, uid, port); ok || err == nil {
		t.Fatal("truncated cgroup accepted")
	}
}

func TestConsolePortWaitsForStartingFirewallOwner(t *testing.T) {
	noOwner := dbus.Error{
		Name: "org.freedesktop.DBus.Error.NameHasNoOwner",
		Body: []any{"The name does not have an owner"},
	}
	t.Run("owner appears during boot window across value and pointer dbus errors", func(t *testing.T) {
		attempts := 0
		owner, err := waitConsoleFirewallOwner(context.Background(), func(context.Context) (string, error) {
			attempts++
			if attempts == 1 {
				return "", noOwner
			}
			if attempts == 2 {
				return "", &noOwner
			}
			return ":1.42", nil
		}, 500*time.Millisecond, 5*time.Millisecond)
		if err != nil || owner != ":1.42" || attempts != 3 {
			t.Fatalf("owner=%q attempts=%d err=%v, want :1.42 after 3 attempts", owner, attempts, err)
		}
	})
	t.Run("non-owner error fails immediately without polling", func(t *testing.T) {
		attempts := 0
		denied := dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied", Body: []any{"denied"}}
		_, err := waitConsoleFirewallOwner(context.Background(), func(context.Context) (string, error) {
			attempts++
			return "", denied
		}, 500*time.Millisecond, 5*time.Millisecond)
		var got dbus.Error
		if !errors.As(err, &got) || got.Name != denied.Name || attempts != 1 {
			t.Fatalf("attempts=%d err=%v, want immediate AccessDenied on attempt 1", attempts, err)
		}
	})
	t.Run("stopped firewalld refuses once budget expires", func(t *testing.T) {
		attempts := 0
		_, err := waitConsoleFirewallOwner(context.Background(), func(context.Context) (string, error) {
			attempts++
			return "", noOwner
		}, 25*time.Millisecond, 5*time.Millisecond)
		if !isFirewallOwnerAbsent(err) || attempts < 2 {
			t.Fatalf("attempts=%d err=%v, want NameHasNoOwner after polling", attempts, err)
		}
	})
	t.Run("cancelled context returns promptly without waiting for budget", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		attempts := 0
		start := time.Now()
		_, err := waitConsoleFirewallOwner(ctx, func(context.Context) (string, error) {
			attempts++
			cancel()
			return "", noOwner
		}, 5*time.Second, 500*time.Millisecond)
		if !isFirewallOwnerAbsent(err) || attempts != 1 || time.Since(start) > 250*time.Millisecond {
			t.Fatalf("attempts=%d elapsed=%s err=%v, want prompt return after 1 attempt", attempts, time.Since(start), err)
		}
	})
}
