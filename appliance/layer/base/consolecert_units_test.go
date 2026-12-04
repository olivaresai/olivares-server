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
)

const (
	consoleCertificateUnitPath = "appliance/layer/base/units/olivares-console-certificate.service"
	consoleCertificateDropIn   = "appliance/layer/base/units/olivares.service.d/50-console-certificate.conf"
)

// The product pulls the unit in at each start, so the certificate is made at first boot's start of the
// product and re-issued at every later start; the product never depends on it.
func TestConsoleCertificateUnit_RunsAtEachStartOfTheProductWithoutBlockingIt(t *testing.T) {
	drop, _ := readUnit(t, consoleCertificateDropIn)
	if got := drop["Wants"]; !slices.Equal(got, []string{"olivares-console-certificate.service"}) {
		t.Fatalf("the drop-in on olivares.service wants %q", got)
	}
	if len(drop["Requires"]) != 0 || len(drop["Before"]) != 0 || len(drop["After"]) != 0 {
		t.Fatalf("the drop-in orders or requires beyond Wants=: %v", drop)
	}
	unit, _ := readUnit(t, consoleCertificateUnitPath)
	if got := unit["After"]; !slices.Contains(got, "olivares.service") {
		t.Fatalf("After=%q: the engine's CA is made after the product starts", got)
	}
	if got := unit["Before"]; !slices.Equal(got, []string{"cockpit.service"}) {
		t.Fatalf("Before=%q: a Cockpit started with it must find its pair", got)
	}
	// Nothing enables it: the product's start pulls it in. A WantedBy= would run it before the product.
	if len(unit["WantedBy"]) != 0 || len(unit["Requires"]) != 0 {
		t.Fatalf("the unit is enabled or required by something: %v", unit)
	}
	if got, _ := unit.last("Type"); got != "oneshot" {
		t.Fatalf("Type=%q", got)
	}
	if got, _ := unit.last("ExecStart"); got != "/usr/bin/appliance-firstboot console-certificate" {
		t.Fatalf("ExecStart=%q", got)
	}
	// An active unit is not started again, so a kept RemainAfterExit= would never re-issue for a changed address.
	if got, ok := unit.last("RemainAfterExit"); ok && got != "no" {
		t.Fatalf("RemainAfterExit=%q: the unit would not run at the product's next start", got)
	}
	if got := unit["ConditionPathExists"]; !slices.Contains(got, ConsoleTLSDir) {
		t.Fatalf("ConditionPathExists=%q: a host without Cockpit's certificate directory skips the unit", got)
	}
}

// cockpit.service hands the pair to cockpit-tls when it starts, so a running Cockpit keeps serving the old pair until
// it restarts. The certificate unit pulls in the watch of the certificate and orders after it, so the watch is in place
// before the first write; the watch restarts a running Cockpit, and only when the certificate file changes.
func TestConsoleCertificateUnit_ReloadsARunningCockpitOnlyWhenThePairChanges(t *testing.T) {
	unit, _ := readUnit(t, consoleCertificateUnitPath)
	if !slices.Contains(unit["Wants"], "olivares-cockpit-reload.path") || !slices.Contains(unit["After"], "olivares-cockpit-reload.path") {
		t.Fatalf("Wants=%q After=%q: the certificate is written before Cockpit's reload watches it", unit["Wants"], unit["After"])
	}
	path, _ := readUnit(t, "appliance/layer/base/units/olivares-cockpit-reload.path")
	if got := path["PathChanged"]; !slices.Equal(got, []string{ConsoleTLSDir + "/" + ConsoleCertName}) {
		t.Fatalf("PathChanged=%q: the watch is not the certificate the product writes", got)
	}
	if got, _ := path.last("Unit"); got != "olivares-cockpit-reload.service" {
		t.Fatalf("Unit=%q", got)
	}
	// PathExists= or a watch of the directory would restart Cockpit at every product start, dropping its sessions.
	for _, key := range []string{"PathExists", "PathExistsGlob", "PathModified", "DirectoryNotEmpty", "WantedBy"} {
		if len(path[key]) != 0 {
			t.Fatalf("%s=%q: Cockpit would restart when the pair did not change", key, path[key])
		}
	}
	reload, _ := readUnit(t, "appliance/layer/base/units/olivares-cockpit-reload.service")
	if got, _ := reload.last("ExecStart"); got != "/usr/bin/systemctl try-restart cockpit.service" {
		t.Fatalf("ExecStart=%q: only a running Cockpit is restarted, and nothing is started", got)
	}
	if len(reload["WantedBy"]) != 0 || len(reload["SELinuxContext"]) != 0 {
		t.Fatalf("the reload is enabled or confined by the module: %v", reload)
	}
}

// The unit runs in the first-boot domain, the one whose rows read the CA key and write Cockpit's
// pair; a unit without the context would run in init's domain, where neither is granted.
func TestConsoleCertificateUnit_RunsInTheFirstBootDomainWithTheNarrowestWrite(t *testing.T) {
	unit, _ := readUnit(t, consoleCertificateUnitPath)
	if got, _ := unit.last("SELinuxContext"); got != "system_u:system_r:olivares_firstboot_t:s0" {
		t.Fatalf("SELinuxContext=%q", got)
	}
	if got, _ := unit.last("ReadWritePaths"); got != "-"+ConsoleTLSDir {
		t.Fatalf("ReadWritePaths=%q: Cockpit's certificate directory only", got)
	}
	// The host's addresses come over netlink (net.Interfaces); the unit connects to no peer.
	families, _ := unit.last("RestrictAddressFamilies")
	if families != "AF_NETLINK" {
		t.Fatalf("RestrictAddressFamilies=%q", families)
	}
	// FBOOT-104's reason names this unit and its families: the first-boot unit shares the domain and sets none.
	access, err := os.ReadFile(filepath.Join(repoRoot, "appliance/selinux/access.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	_, row, _ := strings.Cut(string(access), "\nFBOOT-104\t")
	row, _, _ = strings.Cut(row, "\n")
	if !strings.Contains(row, "olivares-console-certificate.service") || !strings.Contains(row, "RestrictAddressFamilies="+families+" ") {
		t.Fatalf("FBOOT-104's reason does not name this unit's RestrictAddressFamilies=%s: %q", families, row)
	}
	if got, _ := unit.last("IPAddressDeny"); got != "any" {
		t.Fatalf("IPAddressDeny=%q", got)
	}
	if got, _ := unit.last("PrivateNetwork"); got == "true" || got == "yes" {
		t.Fatal("PrivateNetwork hides the LAN addresses the certificate names")
	}
	caps, _ := unit.last("CapabilityBoundingSet")
	if !slices.Equal(strings.Fields(caps), []string{"CAP_DAC_READ_SEARCH", "CAP_DAC_OVERRIDE"}) {
		t.Fatalf("CapabilityBoundingSet=%q: it reads one account's 0600 key and writes root's directory, and chowns nothing", caps)
	}
	// The command's own deadline is 4 minutes; systemd's ends after it.
	if got, _ := unit.last("TimeoutStartSec"); got != "5min" {
		t.Fatalf("TimeoutStartSec=%q", got)
	}
}

func TestConsoleCertificateUnit_CarriesTheProductHardeningByLastValueOrStatesWhy(t *testing.T) {
	keys, product := hardening(t)
	unit, text := readUnit(t, consoleCertificateUnitPath)
	for _, key := range keys {
		justified := strings.Contains(text, "\n# "+key+": ")
		if key == "SystemCallFilter" {
			if !slices.Equal(unit[key], product[key]) && !justified {
				t.Fatalf("SystemCallFilter %q, the product's %q, and no stated reason", unit[key], product[key])
			}
			continue
		}
		got, present := unit.last(key)
		want, _ := product.last(key)
		if (!present || got != want) && !justified {
			t.Fatalf("%s=%q (present %v), the product's %q, and no stated reason", key, got, present, want)
		}
	}
}

// The step writes the authority's fingerprint into the console's runtime directory, which PID 1 makes private and
// keeps for agetty, as for the setup token's unit.
func TestConsoleCertificateUnit_HasTheConsolesRuntimeDirectory(t *testing.T) {
	unit, _ := readUnit(t, consoleCertificateUnitPath)
	for key, want := range map[string]string{
		"RuntimeDirectory":         strings.TrimPrefix(ConsoleIssueDir, "/run/"),
		"RuntimeDirectoryMode":     "0700",
		"RuntimeDirectoryPreserve": "yes",
	} {
		if got, _ := unit.last(key); got != want {
			t.Errorf("%s=%q, want %q", key, got, want)
		}
	}
}
