// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDesktopSetup_AddressForShortFQDNAndDeclared(t *testing.T) {
	cases := []struct {
		name      string
		hostname  string
		publicURL string
		want      string
	}{
		{"short default hostname", "olivares", "", "https://olivares.local:8443/setup"},
		{"short custom hostname", "workstation", "", "https://workstation.local:8443/setup"},
		{"fqdn hostname never appends .local", "olivares-r5.lan", "", "https://olivares-r5.lan:8443/setup"},
		{"multi-label fqdn", "server.corp.example", "", "https://server.corp.example:8443/setup"},
		{"already .local hostname", "olivares.local", "", "https://olivares.local:8443/setup"},
		{"fqdn trailing dot trimmed", "server.corp.example.", "", "https://server.corp.example:8443/setup"},
		{"declared public url wins over short host", "olivares", "https://portal.corp.example:8443", "https://portal.corp.example:8443/setup"},
		{"declared public url with trailing slash", "olivares", "https://portal.corp.example:8443/", "https://portal.corp.example:8443/setup"},
		{"empty hostname falls back to olivares.local", "", "", "https://olivares.local:8443/setup"},
		{"localhost falls back to olivares.local", "localhost", "", "https://olivares.local:8443/setup"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SetupAddressForHost(tc.hostname, tc.publicURL)
			if got != tc.want {
				t.Fatalf("SetupAddressForHost(%q, %q) = %q, want %q", tc.hostname, tc.publicURL, got, tc.want)
			}
			if strings.Contains(got, ".lan.local") || strings.Contains(got, ".example.local") || strings.Contains(got, ".local.local") {
				t.Fatalf("SetupAddressForHost produced an unreachable .local suffix: %q", got)
			}
		})
	}
}

func TestDesktopSetup_SelectLANIPv4SkipsDockerAndUnlinked(t *testing.T) {
	cases := []struct {
		name   string
		ifaces []NetInterfaceInfo
		want   string
	}{
		{
			name: "no link with docker0 up returns empty",
			ifaces: []NetInterfaceInfo{
				{Name: "lo", Up: true, Running: true, IPv4: []string{"127.0.0.1"}},
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "enp0s1", Up: true, Running: false, IPv4: []string{"10.0.2.15"}},
			},
			want: "",
		},
		{
			name: "link up alongside docker0 returns LAN address",
			ifaces: []NetInterfaceInfo{
				{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				{Name: "br-9a1b2c3d", Up: true, Running: true, IPv4: []string{"172.18.0.1"}},
				{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"10.0.2.15"}},
			},
			want: "10.0.2.15",
		},
		{
			name: "skips link-local and container bridges",
			ifaces: []NetInterfaceInfo{
				{Name: "podman0", Up: true, Running: true, IPv4: []string{"10.88.0.1"}},
				{Name: "virbr0", Up: true, Running: true, IPv4: []string{"192.168.122.1"}},
				{Name: "eth0", Up: true, Running: true, IPv4: []string{"169.254.1.2", "192.168.1.40"}},
			},
			want: "192.168.1.40",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SelectLANIPv4(tc.ifaces); got != tc.want {
				t.Fatalf("SelectLANIPv4 = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDesktopSetup_ShowsBannerWhilePendingAndClearsWhenComplete(t *testing.T) {
	setupHost := func(t *testing.T, hostname, publicURL string, tokenPresent, readyPresent bool) Host {
		t.Helper()
		host := Host{Root: t.TempDir()}
		// The kernel's host name, as PID 1 set it at boot: what agetty's \n on tty1 and avahi's <host>.local give.
		files := map[string]string{
			"/proc/sys/kernel/hostname": hostname + "\n",
		}
		if publicURL != "" {
			files[productDropIn] = productDropInContent(publicURL)
		}
		if tokenPresent {
			files[filepath.Join(ProductDataDir, "setup.token")] = "record\n"
		}
		if readyPresent {
			files[filepath.Join(StateDir, readyFile)] = "ready\n"
		}
		for path, content := range files {
			if err := os.MkdirAll(filepath.Dir(host.path(path)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(host.path(path), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(host.path(DesktopRunDir), 0o755); err != nil {
			t.Fatal(err)
		}
		return host
	}

	// First boot's domain reads the kernel host name (FBOOT-25) and holds nothing on /etc/hostname (hostname_etc_t):
	// reading that file was refused and audited on every GNOME first boot. The kernel's name is the one tty1 and mDNS
	// give, so a stale static file never decides the address.
	t.Run("the host name is the kernel's, never /etc/hostname", func(t *testing.T) {
		host := setupHost(t, "larkspur-gnome", "", true, true)
		if err := os.MkdirAll(filepath.Dir(host.path("/etc/hostname")), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(host.path("/etc/hostname"), []byte("stale-static\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		shown, err := DesktopSetup{Host: host, Interfaces: func() ([]NetInterfaceInfo, error) { return nil, nil }}.Sync()
		if err != nil || !shown {
			t.Fatalf("Sync() = (%v, %v), want (true, nil)", shown, err)
		}
		notice, err := os.ReadFile(filepath.Join(host.path(DesktopRunDir), DesktopAddressFile))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(notice), "https://larkspur-gnome.local:8443/setup") || strings.Contains(string(notice), "stale-static") {
			t.Errorf("the notice does not name the kernel's host name:\n%s", notice)
		}
	})

	t.Run("short hostname with LAN link shows banner and desktop notice", func(t *testing.T) {
		host := setupHost(t, "olivares", "", true, true)
		shown, err := DesktopSetup{
			Host: host,
			Interfaces: func() ([]NetInterfaceInfo, error) {
				return []NetInterfaceInfo{
					{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
					{Name: "enp0s1", Up: true, Running: true, IPv4: []string{"10.0.2.15"}},
				}, nil
			},
		}.Sync()
		if err != nil || !shown {
			t.Fatalf("Sync() = (%v, %v), want (true, nil)", shown, err)
		}
		banner, err := os.ReadFile(filepath.Join(host.path(DesktopRunDir), DesktopBannerFile))
		if err != nil {
			t.Fatal(err)
		}
		text := string(banner)
		for _, want := range []string{
			"[org/gnome/login-screen]",
			"banner-message-enable=true",
			"banner-message-text='",
			"https://olivares.local:8443/setup",
			"https://10.0.2.15:8443/setup",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("banner lacks %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "172.17.0.1") {
			t.Errorf("banner must not include docker0:\n%s", text)
		}
		notice, err := os.ReadFile(filepath.Join(host.path(DesktopRunDir), DesktopAddressFile))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(notice), "https://olivares.local:8443/setup") {
			t.Errorf("desktop notice lacks setup URL:\n%s", notice)
		}
	})

	t.Run("fqdn hostname with only docker0 never prints .local or docker0", func(t *testing.T) {
		host := setupHost(t, "olivares-r5.lan", "https://olivares-r5.lan:8443", true, true)
		shown, err := DesktopSetup{
			Host: host,
			Interfaces: func() ([]NetInterfaceInfo, error) {
				return []NetInterfaceInfo{
					{Name: "docker0", Up: true, Running: true, IPv4: []string{"172.17.0.1"}},
				}, nil
			},
		}.Sync()
		if err != nil || !shown {
			t.Fatalf("Sync() = (%v, %v), want (true, nil)", shown, err)
		}
		banner, err := os.ReadFile(filepath.Join(host.path(DesktopRunDir), DesktopBannerFile))
		if err != nil {
			t.Fatal(err)
		}
		text := string(banner)
		if !strings.Contains(text, "https://olivares-r5.lan:8443/setup") {
			t.Errorf("banner lacks FQDN setup URL:\n%s", text)
		}
		if strings.Contains(text, "olivares-r5.lan.local") || strings.Contains(text, "172.17.0.1") {
			t.Errorf("banner contains unreachable address:\n%s", text)
		}
	})

	t.Run("first setup complete disables gdm banner and removes desktop notice", func(t *testing.T) {
		host := setupHost(t, "olivares", "", false, true)
		addrPath := filepath.Join(host.path(DesktopRunDir), DesktopAddressFile)
		if err := os.WriteFile(addrPath, []byte("stale\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		shown, err := DesktopSetup{
			Host:       host,
			Interfaces: func() ([]NetInterfaceInfo, error) { return nil, nil },
		}.Sync()
		if err != nil || shown {
			t.Fatalf("Sync() = (%v, %v), want (false, nil)", shown, err)
		}
		banner, err := os.ReadFile(filepath.Join(host.path(DesktopRunDir), DesktopBannerFile))
		if err != nil {
			t.Fatal(err)
		}
		text := string(banner)
		if !strings.Contains(text, "banner-message-enable=false") || strings.Contains(text, "banner-message-enable=true") {
			t.Errorf("completed setup did not disable banner:\n%s", text)
		}
		if _, err := os.Stat(addrPath); !os.IsNotExist(err) {
			t.Errorf("desktop notice file still exists after setup completed: %v", err)
		}
	})
}

func TestDesktopSetup_NoticeScriptShowsWhilePendingAndSkipsWhenComplete(t *testing.T) {
	script := filepath.Join(repoRoot, "appliance/layer/base/desktop/desktop-setup-notice.sh")
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	calls := filepath.Join(tmp, "gdbus.calls")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + calls + "\nprintf '(uint32 1,)\\n'\n"
	if err := os.WriteFile(filepath.Join(bin, "gdbus"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	addr := filepath.Join(tmp, "setup-address")
	if err := os.WriteFile(addr, []byte("Olivares AI Server first setup: https://olivares.local:8443/setup\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script)
	cmd.Env = []string{
		"PATH=" + bin + ":/usr/bin:/bin",
		"OLIVARES_DESKTOP_ADDRESS_FILE=" + addr,
		"OLIVARES_DESKTOP_NOTIFY_ATTEMPTS=1",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("notice script failed when setup pending: %v\n%s", err, out)
	}
	logged, err := os.ReadFile(calls)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "org.freedesktop.Notifications.Notify") ||
		!strings.Contains(string(logged), "https://olivares.local:8443/setup") {
		t.Fatalf("gdbus did not receive setup notification:\n%s", logged)
	}

	// Once first setup is complete (address file removed), login shows nothing.
	if err := os.Remove(addr); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(calls); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command("sh", script)
	cmd.Env = []string{
		"PATH=" + bin + ":/usr/bin:/bin",
		"OLIVARES_DESKTOP_ADDRESS_FILE=" + addr,
		"OLIVARES_DESKTOP_NOTIFY_ATTEMPTS=1",
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("notice script failed when setup complete: %v\n%s", err, out)
	}
	if _, err := os.Stat(calls); !os.IsNotExist(err) {
		t.Fatalf("notice script sent a notification after setup completed")
	}
}

func TestDesktopSetupUnit_AndPackageWireTheLoginBannerAndFirstLoginNotice(t *testing.T) {
	firstBoot, _ := readUnit(t, firstBootUnitPath)
	if !slices.Contains(firstBoot["Wants"], "olivares-desktop-setup.service") {
		t.Fatalf("first boot wants %q, lacks olivares-desktop-setup.service", firstBoot["Wants"])
	}
	svc, _ := readUnit(t, "appliance/layer/base/units/olivares-desktop-setup.service")
	if got, _ := svc.last("ExecStart"); got != "/usr/bin/appliance-firstboot desktop-setup" {
		t.Fatalf("ExecStart=%q", got)
	}
	if got, _ := svc.last("ConditionPathExists"); got != DesktopDconfProfile {
		t.Fatalf("ConditionPathExists=%q, want %q", got, DesktopDconfProfile)
	}
	if !slices.Contains(svc["Wants"], "olivares-desktop-setup.path") {
		t.Fatalf("desktop setup service does not pull in its completion watch path")
	}
	watch, _ := readUnit(t, "appliance/layer/base/units/olivares-desktop-setup.path")
	if got, _ := watch.last("PathChanged"); got != SetupCompleteMarker {
		t.Fatalf("PathChanged=%q, want %q", got, SetupCompleteMarker)
	}
	manifest := readManifest(t)
	installed := map[string]nfpmContent{}
	for _, c := range manifest.Contents {
		installed[c.Dst] = c
	}
	for _, dst := range []string{
		"/usr/lib/systemd/system/olivares-desktop-setup.service",
		"/usr/lib/systemd/system/olivares-desktop-setup.path",
		"/usr/libexec/olivares/desktop-dconf-sync",
		"/usr/libexec/olivares/desktop-setup-notice",
		"/etc/xdg/autostart/olivares-first-setup.desktop",
	} {
		if _, ok := installed[dst]; !ok {
			t.Errorf("olivares-appliance-base manifest lacks %s", dst)
		}
	}
}
