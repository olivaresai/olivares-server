// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

func covBuildInetDiagMsg(family, state byte, port int, uid uint32, attrs []byte) []byte {
	msg := make([]byte, inetDiagMessageSize+len(attrs))
	msg[0] = family
	msg[1] = state
	binary.BigEndian.PutUint16(msg[4:6], uint16(port))
	binary.NativeEndian.PutUint32(msg[64:68], uid)
	copy(msg[inetDiagMessageSize:], attrs)
	return msg
}

func covNetlinkAttr(attrType uint16, payload []byte) []byte {
	size := 4 + len(payload)
	aligned := (size + 3) &^ 3
	buf := make([]byte, aligned)
	binary.NativeEndian.PutUint16(buf[0:2], uint16(size))
	binary.NativeEndian.PutUint16(buf[2:4], attrType)
	copy(buf[4:], payload)
	return buf
}

func covCgroupAttr(group uint64) []byte {
	payload := make([]byte, 8)
	binary.NativeEndian.PutUint64(payload, group)
	return covNetlinkAttr(inetDiagCgroupID, payload)
}

type covZoneBinder struct {
	zone    map[string]string
	bindErr error
	zoneErr error
	bound   []string
}

func (b *covZoneBinder) Zone(_ context.Context, iface string) (string, error) {
	if b.zoneErr != nil {
		return "", b.zoneErr
	}
	return b.zone[iface], nil
}

func (b *covZoneBinder) Bind(_ context.Context, iface, zone string) error {
	b.bound = append(b.bound, iface+"="+zone)
	if b.bindErr != nil {
		return b.bindErr
	}
	if b.zone == nil {
		b.zone = map[string]string{}
	}
	b.zone[iface] = zone
	return nil
}

func TestNetworkBusHelpers_CoverageTable(t *testing.T) {
	t.Run("networkFamily extracts method, normalized addresses, and gateway", func(t *testing.T) {
		m, addrs, gw := networkFamily(nil)
		if m != "" || len(addrs) != 0 || gw != "" {
			t.Fatalf("nil map: got (%q, %v, %q)", m, addrs, gw)
		}

		settings := map[string]dbus.Variant{
			"method":  dbus.MakeVariant("manual"),
			"gateway": dbus.MakeVariant("2001:db8::1"),
			"address-data": dbus.MakeVariant([]map[string]dbus.Variant{
				{
					"address": dbus.MakeVariant("2001:0db8::0010"),
					"prefix":  dbus.MakeVariant(uint32(64)),
				},
				{
					"address": dbus.MakeVariant("not-an-ip"),
					"prefix":  dbus.MakeVariant(uint32(64)),
				},
				{
					"address": dbus.MakeVariant("192.0.2.5"),
					"prefix":  dbus.MakeVariant("wrong-type"),
				},
				{
					"address": dbus.MakeVariant(12345),
					"prefix":  dbus.MakeVariant(uint32(24)),
				},
				{
					"address": dbus.MakeVariant("192.0.2.10"),
					"prefix":  dbus.MakeVariant(uint32(24)),
				},
			}),
		}
		method, addresses, gateway := networkFamily(settings)
		if method != "manual" || gateway != "2001:db8::1" {
			t.Fatalf("method/gateway = (%q, %q), want (manual, 2001:db8::1)", method, gateway)
		}
		wantAddrs := []string{"2001:db8::10/64", "192.0.2.10/24"}
		if !slices.Equal(addresses, wantAddrs) {
			t.Fatalf("addresses = %v, want %v", addresses, wantAddrs)
		}
	})

	t.Run("appendSearch deduplicates case-insensitively preserving first occurrence", func(t *testing.T) {
		got := appendSearch(nil, "Corp.Example", "lab.example")
		got = appendSearch(got, "corp.example", "LAB.EXAMPLE", "ops.example")
		want := []string{"Corp.Example", "lab.example", "ops.example"}
		if !slices.Equal(got, want) {
			t.Fatalf("appendSearch = %v, want %v", got, want)
		}
	})
}

func TestEngineListener_CoverageNetlinkParsing(t *testing.T) {
	const (
		wantUID   = uint32(990)
		wantGroup = uint64(0x1122334455667788)
		wantPort  = 8443
	)

	// An unaligned 5-byte preceding attribute pads to 8 bytes before the cgroup attribute.
	paddedAttrs := append(covNetlinkAttr(99, []byte{0x42}), covCgroupAttr(wantGroup)...)
	badSizeCgroup := covNetlinkAttr(inetDiagCgroupID, []byte{1, 2, 3, 4})
	shortAttr := []byte{2, 0, 0, 0} // size < 4
	truncatedAttr := make([]byte, 4)
	binary.NativeEndian.PutUint16(truncatedAttr[0:2], 12) // claims 12 bytes, only 4 present

	for _, tc := range []struct {
		name    string
		msg     []byte
		family  byte
		group   uint64
		uid     uint32
		port    int
		wantOK  bool
		wantErr string
	}{
		{
			name:    "too short message refused",
			msg:     make([]byte, inetDiagMessageSize-1),
			family:  unix.AF_INET,
			group:   wantGroup,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "invalid TCP listener report",
		},
		{
			name:    "family mismatch refused",
			msg:     covBuildInetDiagMsg(unix.AF_INET6, tcpListenState, wantPort, wantUID, covCgroupAttr(wantGroup)),
			family:  unix.AF_INET,
			group:   wantGroup,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "invalid TCP listener report",
		},
		{
			name:   "non-listen state ignored",
			msg:    covBuildInetDiagMsg(unix.AF_INET, 1, wantPort, wantUID, covCgroupAttr(wantGroup)),
			family: unix.AF_INET,
			group:  wantGroup,
			uid:    wantUID,
			port:   wantPort,
			wantOK: false,
		},
		{
			name:   "different port ignored",
			msg:    covBuildInetDiagMsg(unix.AF_INET, tcpListenState, 9090, wantUID, covCgroupAttr(wantGroup)),
			family: unix.AF_INET,
			group:  wantGroup,
			uid:    wantUID,
			port:   wantPort,
			wantOK: false,
		},
		{
			name:    "wrong UID refused",
			msg:     covBuildInetDiagMsg(unix.AF_INET, tcpListenState, wantPort, wantUID+1, covCgroupAttr(wantGroup)),
			family:  unix.AF_INET,
			group:   wantGroup,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "outside the engine account",
		},
		{
			name:   "matches after skipping 4-byte aligned preceding attribute",
			msg:    covBuildInetDiagMsg(unix.AF_INET6, tcpListenState, wantPort, wantUID, paddedAttrs),
			family: unix.AF_INET6,
			group:  wantGroup,
			uid:    wantUID,
			port:   wantPort,
			wantOK: true,
		},
		{
			name:    "cgroup attribute with wrong size refused",
			msg:     covBuildInetDiagMsg(unix.AF_INET, tcpListenState, wantPort, wantUID, badSizeCgroup),
			family:  unix.AF_INET,
			group:   wantGroup,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "outside the engine service",
		},
		{
			name:    "zero expected group refused",
			msg:     covBuildInetDiagMsg(unix.AF_INET, tcpListenState, wantPort, wantUID, covCgroupAttr(0)),
			family:  unix.AF_INET,
			group:   0,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "outside the engine service",
		},
		{
			name:    "mismatched cgroup ID refused",
			msg:     covBuildInetDiagMsg(unix.AF_INET, tcpListenState, wantPort, wantUID, covCgroupAttr(wantGroup+1)),
			family:  unix.AF_INET,
			group:   wantGroup,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "outside the engine service",
		},
		{
			name:    "attribute size smaller than header refused",
			msg:     covBuildInetDiagMsg(unix.AF_INET, tcpListenState, wantPort, wantUID, shortAttr),
			family:  unix.AF_INET,
			group:   wantGroup,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "invalid TCP socket attribute",
		},
		{
			name:    "attribute extending past payload refused",
			msg:     covBuildInetDiagMsg(unix.AF_INET, tcpListenState, wantPort, wantUID, truncatedAttr),
			family:  unix.AF_INET,
			group:   wantGroup,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "invalid TCP socket attribute",
		},
		{
			name:    "missing cgroup attribute refused",
			msg:     covBuildInetDiagMsg(unix.AF_INET, tcpListenState, wantPort, wantUID, covNetlinkAttr(99, []byte{1, 2, 3, 4})),
			family:  unix.AF_INET,
			group:   wantGroup,
			uid:     wantUID,
			port:    wantPort,
			wantErr: "did not identify the listener's control group",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engineListener(tc.msg, tc.family, tc.group, tc.uid, tc.port)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("engineListener = (%v, %v), want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.wantOK {
				t.Fatalf("engineListener = (%v, %v), want (%v, nil)", got, err, tc.wantOK)
			}
		})
	}
}

func TestConsolePortManagedAndNotify_CoverageTable(t *testing.T) {
	t.Run("RunManaged rejects invalid INVOCATION_ID before touching host", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			id   string
		}{
			{"empty", ""},
			{"too short", "0123456789abcdef"},
			{"uppercase hex", "0123456789ABCDEF0123456789ABCDEF"},
			{"non-hex characters", "0123456789abcdef0123456789abcdeg"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("INVOCATION_ID", tc.id)
				cp := ConsolePort{Host: Host{Root: t.TempDir()}}
				if _, _, _, err := cp.RunManaged(context.Background()); err == nil || !strings.Contains(err.Error(), "invocation ID") {
					t.Fatalf("RunManaged with INVOCATION_ID=%q: got err=%v", tc.id, err)
				}
			})
		}
	})

	t.Run("consolePortNotify requires NOTIFY_SOCKET and delivers datagram", func(t *testing.T) {
		t.Setenv("NOTIFY_SOCKET", "")
		if err := consolePortNotify("READY=1"); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("missing NOTIFY_SOCKET: got %v", err)
		}

		// Keep the Unix domain socket path well below Linux's 108-byte sun_path limit.
		sockDir, err := os.MkdirTemp("", "cpn-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		sockPath := filepath.Join(sockDir, "n.sock")
		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

		t.Setenv("NOTIFY_SOCKET", sockPath)
		wantMsg := "READY=1\nSTATUS=ok"
		if err := consolePortNotify(wantMsg); err != nil {
			t.Fatalf("consolePortNotify failed: %v", err)
		}
		buf := make([]byte, 128)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("read datagram failed: %v", err)
		}
		if string(buf[:n]) != wantMsg {
			t.Fatalf("received %q, want %q", string(buf[:n]), wantMsg)
		}
	})
}

func TestFirewalld_CoverageHelpersAndRefusalPaths(t *testing.T) {
	if got := ManagementInterfaces(Answers{}); got != nil {
		t.Fatalf("empty ManagementInterfaces = %v, want nil", got)
	}
	orig := []string{"eth2", "eth0", "eth2", "eth1"}
	got := ManagementInterfaces(Answers{ManagementInterfaces: orig})
	if !slices.Equal(got, []string{"eth0", "eth1", "eth2"}) {
		t.Fatalf("ManagementInterfaces = %v, want [eth0 eth1 eth2]", got)
	}
	if !slices.Equal(orig, []string{"eth2", "eth0", "eth2", "eth1"}) {
		t.Fatalf("ManagementInterfaces mutated caller slice: %v", orig)
	}

	if quotedState("") != "unreadable" || quotedState("inactive") != `"inactive"` {
		t.Fatalf("quotedState returned unexpected results: %q %q", quotedState(""), quotedState("inactive"))
	}

	okRunner := func(states map[string]string) func(context.Context, string, ...string) ([]byte, error) {
		return func(_ context.Context, _ string, args ...string) ([]byte, error) {
			key := strings.Join(args, " ")
			return []byte(states[key] + "\n"), nil
		}
	}

	baseStates := func() map[string]string {
		return map[string]string{
			"is-enabled " + nftablesUnit:  "disabled",
			"is-active " + nftablesUnit:   "inactive",
			"is-enabled " + FirewalldUnit: "enabled",
			"is-active " + FirewalldUnit:  "active",
		}
	}

	t.Run("unit state refusals", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			key         string
			val         string
			wantContain string
		}{
			{"nftables unreadable enablement", "is-enabled " + nftablesUnit, "", "enablement of nftables.service could not be read"},
			{"nftables enabled", "is-enabled " + nftablesUnit, "enabled", "nftables.service is enabled"},
			{"nftables unreadable active", "is-active " + nftablesUnit, "", "whether nftables.service is running could not be read"},
			{"nftables active", "is-active " + nftablesUnit, "active", "nftables.service is running"},
			{"firewalld unreadable enablement", "is-enabled " + FirewalldUnit, "", "firewalld.service is unreadable"},
			{"firewalld disabled", "is-enabled " + FirewalldUnit, "disabled", `firewalld.service is "disabled"`},
			{"firewalld inactive", "is-active " + FirewalldUnit, "inactive", `firewalld.service is "inactive"`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				states := baseStates()
				states[tc.key] = tc.val
				fw := Firewalld{Run: okRunner(states)}
				var out *Outcome
				if _, err := fw.Apply(context.Background(), Input{}); !errors.As(err, &out) || out.State != Refused || !strings.Contains(out.Reason, tc.wantContain) {
					t.Fatalf("Apply = %v, want refused containing %q", err, tc.wantContain)
				}
			})
		}
	})

	t.Run("zone binder refusals and Verify drift detection", func(t *testing.T) {
		in := Input{Answers: Answers{ManagementInterfaces: []string{"ens4"}}}
		var out *Outcome

		fwNoBinder := Firewalld{Run: okRunner(baseStates())}
		if _, err := fwNoBinder.Apply(context.Background(), in); !errors.As(err, &out) || !strings.Contains(out.Reason, "no zone binder is installed") {
			t.Fatalf("missing Zones binder: got %v", err)
		}

		fwBindErr := Firewalld{Run: okRunner(baseStates()), Zones: &covZoneBinder{bindErr: errors.New("dbus down")}}
		if _, err := fwBindErr.Apply(context.Background(), in); !errors.As(err, &out) || !strings.Contains(out.Reason, "could not be bound") {
			t.Fatalf("Bind error: got %v", err)
		}

		fwZoneErr := Firewalld{Run: okRunner(baseStates()), Zones: &covZoneBinder{zoneErr: errors.New("no profile")}}
		if _, err := fwZoneErr.Apply(context.Background(), in); !errors.As(err, &out) || !strings.Contains(out.Reason, "cannot be read") {
			t.Fatalf("Zone error: got %v", err)
		}

		fwDefaultZone := Firewalld{Run: okRunner(baseStates()), Zones: &covZoneBinder{zone: map[string]string{"ens4": ""}}}
		if err := fwDefaultZone.Verify(context.Background(), in, "recorded"); !errors.As(err, &out) || !strings.Contains(out.Reason, "is in the default zone") {
			t.Fatalf("default zone verify: got %v", err)
		}

		fwOtherZone := Firewalld{Run: okRunner(baseStates()), Zones: &covZoneBinder{zone: map[string]string{"ens4": "public"}}}
		if err := fwOtherZone.Verify(context.Background(), in, "recorded"); !errors.As(err, &out) || !strings.Contains(out.Reason, "is in public, not "+ManagementZone) {
			t.Fatalf("wrong zone verify: got %v", err)
		}

		binder := &covZoneBinder{zone: map[string]string{"ens4": ManagementZone}}
		fw := Firewalld{Run: okRunner(baseStates()), Zones: binder}
		eff, err := fw.Apply(context.Background(), in)
		if err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
		if err := fw.Verify(context.Background(), in, eff); err != nil {
			t.Fatalf("Verify matching effect failed: %v", err)
		}
		if err := fw.Verify(context.Background(), in, eff+"-stale"); !errors.As(err, &out) || !strings.Contains(out.Reason, "not the one first boot recorded") {
			t.Fatalf("Verify mismatched effect: got %v", err)
		}
	})
}

func TestIdentity_CoverageTemplateFindingsTable(t *testing.T) {
	t.Run("clean template with uninitialized or empty machine-id has no findings", func(t *testing.T) {
		for _, machineID := range []string{"", "   \n", "uninitialized\n"} {
			root := t.TempDir()
			covStoreWriteFile(t, filepath.Join(root, "etc/machine-id"), []byte(machineID), 0o444)
			findings, err := TemplateFindings(root)
			if err != nil || len(findings) != 0 {
				t.Fatalf("machine-id=%q: TemplateFindings = (%v, %v), want empty", machineID, findings, err)
			}
		}
	})

	t.Run("detects product identities, SSH host keys, populated machine-id, and state record", func(t *testing.T) {
		root := t.TempDir()
		covStoreWriteFile(t, filepath.Join(root, ProductDataDir, "olivares.db"), []byte("db"), 0o600)
		covStoreWriteFile(t, filepath.Join(root, ProductDataDir, "install-id"), []byte("id"), 0o600)
		covStoreWriteFile(t, filepath.Join(root, "etc/ssh/ssh_host_ed25519_key"), []byte("key"), 0o600)
		covStoreWriteFile(t, filepath.Join(root, "etc/machine-id"), []byte("0123456789abcdef0123456789abcdef\n"), 0o444)
		covStoreWriteFile(t, filepath.Join(root, StateDir, recordFile), []byte("{}"), 0o600)

		ids, err := ProductIdentities(root)
		if err != nil || !slices.Equal(ids, []string{"olivares.db", "install-id"}) {
			t.Fatalf("ProductIdentities = (%v, %v)", ids, err)
		}

		findings, err := TemplateFindings(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"olivares.db", "install-id", "SSH host key ssh_host_ed25519_key", "machine-id", "first-boot record"} {
			if !slices.Contains(findings, want) {
				t.Errorf("TemplateFindings %v missing %q", findings, want)
			}
		}
	})

	t.Run("unreadable non-directory parent returns error", func(t *testing.T) {
		root := t.TempDir()
		// Place a regular file where etc/machine-id expects a file (a directory at etc/machine-id causes ReadFile error).
		if err := os.MkdirAll(filepath.Join(root, "etc/machine-id"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := TemplateFindings(root); err == nil {
			t.Fatal("directory at etc/machine-id did not return an error")
		}
	})
}
