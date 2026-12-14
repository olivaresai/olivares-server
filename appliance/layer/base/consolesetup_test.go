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

const consoleTestToken = "olv_setup_ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

// seedlessPasswd is the account file of a first-booted machine: no account has wheel (gid 10) as its primary group.
const seedlessPasswd = "root:x:0:0:root:/root:/bin/bash\nolivares:x:990:990::/var/lib/olivares:/sbin/nologin\n"

// seedlessHost is a first-booted machine whose setup token is delivered and unused, with the group file given.
func seedlessHost(t *testing.T, group string) Host {
	t.Helper()
	return seedlessHostWith(t, group, seedlessPasswd)
}

// seedlessHostWith is seedlessHost with the account file given too.
func seedlessHostWith(t *testing.T, group, passwd string) Host {
	t.Helper()
	host := Host{Root: t.TempDir()}
	for path, content := range map[string]string{
		filepath.Join(ProductDataDir, "setup.token"):    "record\n",
		filepath.Join(StateDir, setupTokenDeliveryFile): consoleTestToken + "\n",
		"/etc/group":  group,
		"/etc/passwd": passwd,
	} {
		if err := os.MkdirAll(filepath.Dir(host.path(path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(host.path(path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(host.path(ConsoleIssueDir), 0o700); err != nil {
		t.Fatal(err)
	}
	return host
}

func consoleIssue(host Host) (string, bool) {
	data, err := os.ReadFile(filepath.Join(host.path(ConsoleIssueDir), ConsoleIssueFile))
	return string(data), err == nil
}

// A seedless disk image has no account to sign in with, so the token is on the login screen, with the
// console's address, until the product consumes it.
func TestConsoleSetup_ShowsTheTokenWhileNoAdministratorExists(t *testing.T) {
	host := seedlessHost(t, "root:x:0:\nwheel:x:10:\nolivares:x:990:\n")
	shown, err := ConsoleSetup{
		Host:     host,
		Hostname: func() (string, error) { return "olivares", nil },
		Interfaces: func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"10.0.2.15"}},
			}, nil
		},
		DefaultRouteInterfaces: func() ([]string, error) { return []string{"enp0s1"}, nil },
	}.Show()
	if err != nil || !shown {
		t.Fatalf("shown=%v: %v", shown, err)
	}
	text, ok := consoleIssue(host)
	if !ok || !strings.Contains(text, "setup token: "+consoleTestToken+"\n") ||
		!strings.Contains(text, "https://10.0.2.15:8443/setup") ||
		!strings.Contains(text, "https://10.0.2.15:9090") ||
		strings.Contains(text, `\4`) || strings.Contains(text, "172.17.0.1") {
		t.Fatalf("the console does not show the token and the LAN address:\n%s", text)
	}
	info, err := os.Stat(filepath.Join(host.path(ConsoleIssueDir), ConsoleIssueFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the issue file is %v (%v), not root's alone: agetty runs as root", info, err)
	}
}

func TestConsoleSetup_RemovesTheTokenOnceAnAdministratorOrTheFirstRunExists(t *testing.T) {
	for name, tc := range map[string]struct {
		group  string
		passwd string
		remove string
	}{
		"a wheel member signs in and reads the file": {group: "wheel:x:10:admin\n"},
		// An account whose primary group is wheel is an administrator too, although wheel's member list is empty.
		"an account with wheel as its primary group": {group: "root:x:0:\nwheel:x:10:\n", passwd: seedlessPasswd + "alice:x:1000:10::/home/alice:/bin/bash\n"},
		"the product consumed the token":             {group: "wheel:x:10:\n", remove: filepath.Join(ProductDataDir, "setup.token")},
		"no delivered token":                         {group: "wheel:x:10:\n", remove: filepath.Join(StateDir, setupTokenDeliveryFile)},
	} {
		t.Run(name, func(t *testing.T) {
			passwd := tc.passwd
			if passwd == "" {
				passwd = seedlessPasswd
			}
			host := seedlessHostWith(t, tc.group, passwd)
			if err := os.WriteFile(filepath.Join(host.path(ConsoleIssueDir), ConsoleIssueFile), []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.remove != "" {
				if err := os.Remove(host.path(tc.remove)); err != nil {
					t.Fatal(err)
				}
			}
			shown, err := ConsoleSetup{Host: host}.Show()
			if err != nil || shown {
				t.Fatalf("shown=%v: %v", shown, err)
			}
			if text, ok := consoleIssue(host); ok {
				t.Fatalf("the token is still on the console:\n%s", text)
			}
		})
	}
}

func TestConsoleSetup_WritesOnlyIntoItsPrivateDirectory(t *testing.T) {
	host := seedlessHost(t, "wheel:x:10:\n")
	if err := os.Chmod(host.path(ConsoleIssueDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if shown, err := (ConsoleSetup{Host: host}).Show(); err == nil || shown {
		t.Fatalf("a directory others can read took the token: shown=%v, %v", shown, err)
	}
	if _, ok := consoleIssue(host); ok {
		t.Fatal("the token was written")
	}
}

func TestConsoleSetup_RefusesATokenAgettyWouldRewrite(t *testing.T) {
	for _, token := range []string{`olv\4`, "two words", ""} {
		if consoleSafe(token) {
			t.Errorf("%q passes as printable unchanged", token)
		}
	}
	if !consoleSafe(consoleTestToken) {
		t.Errorf("%q is refused", consoleTestToken)
	}
}

// tty1's agetty alone reads the file this step writes, after /etc/issue.d (the banner, which says the token is shown
// below it on tty1): agetty reads /etc/issue.d on every console, the serial ones included, and the token is never
// shown on a serial console.
func TestConsoleSetup_Tty1sGettyAloneReadsTheFileItWrites(t *testing.T) {
	const dropIn = "/usr/lib/systemd/system/getty@tty1.service.d/50-olivares-setup-token.conf"
	file := ConsoleIssueDir + "/" + ConsoleIssueFile
	var src string
	for _, c := range readManifest(t).Contents {
		if strings.HasPrefix(c.Dst, "/etc/issue.d/") && (c.Src == file || strings.Contains(c.Dst, "setup")) {
			t.Fatalf("%s gives every console, the serial ones included, the token's screen", c.Dst)
		}
		if c.Dst == dropIn {
			src = c.Src
		}
	}
	if src == "" {
		t.Fatal("the package ships no " + dropIn)
	}
	unit, _ := readUnit(t, src)
	if got := unit["ExecStart"]; len(got) != 2 || got[0] != "" ||
		!strings.Contains(got[1], " --issue-file /etc/issue:/etc/issue.d:"+file+" ") || strings.Contains(got[1], "--noclear") {
		t.Fatalf("ExecStart=%q: want the unit's command reset, then agetty reading %s after /etc/issue.d and "+
			"clearing the screen when its issue changes (no --noclear)", got, file)
	}
}

// agetty prints issue.d only when it starts, before either console step writes its file on a first boot: each step then
// asks the running gettys to show the screen again, with nothing else run outside its sandbox (measured on the seedless
// disk image: the token reached the console only once agetty restarted).
func TestConsoleSteps_AskTheGettysToShowTheScreenAgain(t *testing.T) {
	for _, path := range []string{
		"appliance/layer/base/units/olivares-console-banner.service",
		"appliance/layer/base/units/olivares-console-setup.service",
		consoleCertificateUnitPath,
	} {
		unit, _ := readUnit(t, path)
		if got := unit["ExecStartPost"]; !slices.Equal(got, []string{"+/usr/sbin/agetty --reload"}) {
			t.Errorf("%s: ExecStartPost=%q, want the one agetty reload", path, got)
		}
		for _, key := range []string{"ExecStart", "ExecStartPre", "ExecStop", "ExecStopPost", "ExecReload", "ExecCondition"} {
			for _, line := range unit[key] {
				if strings.HasPrefix(line, "+") {
					t.Errorf("%s: %s=%q runs outside the sandbox", path, key, line)
				}
			}
		}
	}
}

// The step runs at every boot after first boot (first boot wants it, also when it skips itself), in the domain that
// reads the delivered token, with a private runtime directory PID 1 keeps for agetty; nothing enables it.
func TestConsoleSetupUnit_RunsAfterFirstBootAtEveryBootInItsDomain(t *testing.T) {
	unit, _ := readUnit(t, "appliance/layer/base/units/olivares-console-setup.service")
	firstBoot, _ := readUnit(t, firstBootUnitPath)
	if !slices.Contains(firstBoot["Wants"], "olivares-console-setup.service") {
		t.Fatalf("first boot wants %q: the step would never run", firstBoot["Wants"])
	}
	if !slices.Equal(unit["After"], []string{"olivares-appliance-firstboot.service"}) || len(unit["WantedBy"]) != 0 || len(unit["Before"]) != 0 {
		t.Fatalf("After=%q WantedBy=%q Before=%q", unit["After"], unit["WantedBy"], unit["Before"])
	}
	for key, want := range map[string]string{
		"ExecStart":                "/usr/bin/appliance-firstboot console-setup",
		"SELinuxContext":           "system_u:system_r:olivares_firstboot_t:s0",
		"RuntimeDirectory":         strings.TrimPrefix(ConsoleIssueDir, "/run/"),
		"RuntimeDirectoryMode":     "0700",
		"RuntimeDirectoryPreserve": "yes",
		"ProtectSystem":            "strict",
		"RestrictAddressFamilies":  "AF_NETLINK",
		"IPAddressDeny":            "any",
		"CapabilityBoundingSet":    "CAP_DAC_READ_SEARCH",
		"Type":                     "oneshot",
	} {
		if got, _ := unit.last(key); got != want {
			t.Errorf("%s=%q, want %q", key, got, want)
		}
	}
	if got, _ := unit.last("PrivateNetwork"); got == "true" || got == "yes" {
		t.Errorf("PrivateNetwork=%q hides the host's LAN interfaces", got)
	}
}

// Without the account file nobody can say that no administrator exists, so the token is not shown.
func TestConsoleSetup_ShowsNoTokenWithoutTheAccountFile(t *testing.T) {
	host := seedlessHost(t, "root:x:0:\nwheel:x:10:\n")
	if err := os.Remove(host.path("/etc/passwd")); err != nil {
		t.Fatal(err)
	}
	if shown, err := (ConsoleSetup{Host: host}).Show(); err == nil || shown {
		t.Fatalf("shown=%v, %v: the token was shown without reading /etc/passwd", shown, err)
	}
	if _, ok := consoleIssue(host); ok {
		t.Fatal("the token is on the console without reading /etc/passwd")
	}
}

func TestConsoleSetup_RemovesSpentSetupTokenAndRefreshesBannerAfterSetup(t *testing.T) {
	host := seedlessHost(t, "root:x:0:\nwheel:x:10:alice\n")
	// Simulate completed setup: product store exists, setup.token consumed/removed,
	// while root's delivered setup-token file is still on disk.
	if err := os.Remove(host.path(filepath.Join(ProductDataDir, "setup.token"))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(host.path(filepath.Join(ProductDataDir, "olivares.db")), []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	delivered := host.path(filepath.Join(StateDir, setupTokenDeliveryFile))
	if _, err := os.Stat(delivered); err != nil {
		t.Fatalf("delivered setup-token should exist before cleanup: %v", err)
	}
	shown, err := (ConsoleSetup{
		Host:     host,
		Hostname: func() (string, error) { return "olivares", nil },
		Interfaces: func() ([]NetInterfaceInfo, error) {
			return []NetInterfaceInfo{{Name: "enp0s2", Up: true, Running: true, IPv4: []string{"198.51.100.10"}}}, nil
		},
		DefaultRouteInterfaces: func() ([]string, error) { return []string{"enp0s2"}, nil },
	}).Show()
	if err != nil || shown {
		t.Fatalf("shown=%v err=%v, want false, nil", shown, err)
	}
	if _, err := os.Stat(delivered); !os.IsNotExist(err) {
		t.Fatalf("delivered setup-token still exists after setup completed: err=%v", err)
	}
	bannerBytes, err := os.ReadFile(consoleBannerPath(host))
	if err != nil {
		t.Fatal(err)
	}
	banner := string(bannerBytes)
	if strings.Contains(banner, "/setup") || strings.Contains(banner, "setup-token") {
		t.Errorf("post-setup banner still shows first-setup instructions:\n%s", banner)
	}
	if !strings.Contains(banner, "Product console: https://198.51.100.10:8443\n") ||
		!strings.Contains(banner, "On this network, also by name: https://olivares.local:8443\n") {
		t.Errorf("post-setup banner missing console addresses:\n%s", banner)
	}
}
