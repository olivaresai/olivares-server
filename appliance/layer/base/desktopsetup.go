// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Desktop setup runtime paths and gdm dconf locations.
const (
	DesktopRunDir       = "/run/olivares-desktop"
	DesktopAddressFile  = "setup-address"
	DesktopBannerFile   = "01-olivares-setup-banner"
	DesktopDconfProfile = "/etc/dconf/profile/gdm"
	SetupCompleteMarker = "/var/lib/olivares/public/setup.complete"
)

// NetInterfaceInfo is the network-interface subset DesktopSetup inspects when selecting a LAN IPv4 address.
type NetInterfaceInfo struct {
	Name    string
	Up      bool
	Running bool
	IPv4    []string
}

// SetupAddressForHost returns the HTTPS first-setup URL people open for this machine:
// the declared public console URL when present, else https://<fqdn>:8443/setup for a dotted host name
// (never <fqdn>.local, which mDNS does not publish), else https://<host>.local:8443/setup for a short host name.
func SetupAddressForHost(hostname, publicURL string) string {
	if trimmed := strings.TrimSpace(publicURL); trimmed != "" {
		return strings.TrimRight(trimmed, "/") + "/setup"
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if host == "" || host == "localhost" || host == "localhost.localdomain" || strings.ContainsAny(host, " \t/:[]") {
		host = "olivares"
	}
	if strings.Contains(host, ".") {
		return fmt.Sprintf("https://%s:%s/setup", host, productConsolePort)
	}
	return fmt.Sprintf("https://%s.local:%s/setup", host, productConsolePort)
}

// isContainerOrVirtualInterface reports whether name belongs to a loopback, container engine, or hypervisor bridge
// that must never be offered as a machine's LAN setup address.
func isContainerOrVirtualInterface(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	for _, prefix := range []string{"docker", "br-", "veth", "podman", "cni", "virbr", "flannel", "cali", "cilium", "lxc", "wg", "tailscale"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// SelectLANIPv4 returns the first reachable non-loopback, non-link-local IPv4 address on an up, carrier-active,
// non-container interface, or "" when no such interface has a link.
func SelectLANIPv4(ifaces []NetInterfaceInfo) string {
	sorted := slices.Clone(ifaces)
	slices.SortFunc(sorted, func(a, b NetInterfaceInfo) int { return strings.Compare(a.Name, b.Name) })
	for _, iface := range sorted {
		if !iface.Up || !iface.Running || isContainerOrVirtualInterface(iface.Name) {
			continue
		}
		var addrs []netip.Addr
		for _, raw := range iface.IPv4 {
			ip, err := netip.ParseAddr(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			ip = ip.Unmap().WithZone("")
			if !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				continue
			}
			addrs = append(addrs, ip)
		}
		if len(addrs) > 0 {
			slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
			return addrs[0].String()
		}
	}
	return ""
}

// readHostInterfaces lists host interfaces and IPv4 addresses via rtnetlink (net.Interfaces).
func readHostInterfaces() ([]NetInterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []NetInterfaceInfo
	for _, iface := range ifaces {
		info := NetInterfaceInfo{
			Name:    iface.Name,
			Up:      iface.Flags&net.FlagUp != 0,
			Running: iface.Flags&net.FlagRunning != 0,
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipnet.IP.To4(); v4 != nil {
				info.IPv4 = append(info.IPv4, v4.String())
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// RenderDesktopBannerText formats the human-readable setup address guidance shared by gdm and first desktop login.
func RenderDesktopBannerText(setupURL, lanIP string) string {
	var lines []string
	lines = append(lines, "Olivares AI Server first setup: "+setupURL)
	if lanIP != "" && !strings.Contains(setupURL, "://"+lanIP+":") {
		lines = append(lines, fmt.Sprintf("On this network, also by address: https://%s:%s/setup", lanIP, productConsolePort))
	}
	if setupURL != "" {
		trustURL := strings.TrimSuffix(setupURL, "/setup") + "/trust"
		lines = append(lines, "Trust this server's CA certificate: "+trustURL)
	}
	lines = append(lines, "Sign in and run: sudo cat /var/lib/olivares-appliance/setup-token")
	return strings.Join(lines, "\n")
}

// escapeGVariantSingleQuoted escapes text for a single-quoted GVariant string in a dconf keyfile.
func escapeGVariantSingleQuoted(text string) string {
	var b strings.Builder
	for _, r := range text {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\'':
			b.WriteString(`\'`)
		case '\n':
			b.WriteString(`\n`)
		default:
			if r >= ' ' && r <= '~' {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// RenderGDMDconfBanner renders the dconf keyfile for [org/gnome/login-screen].
func RenderGDMDconfBanner(pending bool, setupURL, lanIP string) string {
	if !pending {
		return "[org/gnome/login-screen]\nbanner-message-enable=false\nbanner-message-text=''\n"
	}
	text := RenderDesktopBannerText(setupURL, lanIP)
	return fmt.Sprintf("[org/gnome/login-screen]\nbanner-message-enable=true\nbanner-message-text='%s'\n",
		escapeGVariantSingleQuoted(text))
}

// DesktopSetup writes the runtime gdm banner keyfile and first-login desktop address file while first setup
// is pending, and disables/removes them once first setup is complete.
type DesktopSetup struct {
	Host       Host
	Interfaces func() ([]NetInterfaceInfo, error)
}

// Sync updates DesktopRunDir with the current banner and address state, reporting whether setup is still pending.
func (d DesktopSetup) Sync() (bool, error) {
	dir := d.Host.path(DesktopRunDir)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o022 != 0 || !ownedByThisAccount(info) {
		return false, errors.New(DesktopRunDir + " is not a root-owned non-group-writable directory; its unit creates it")
	}

	pending, err := d.setupPending()
	if err != nil {
		return false, err
	}
	addrPath := filepath.Join(dir, DesktopAddressFile)
	if !pending {
		if err := writeAtomic(dir, DesktopBannerFile, []byte(RenderGDMDconfBanner(false, "", "")), 0o644); err != nil {
			return false, err
		}
		if err := os.Remove(addrPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		return false, nil
	}

	hostname := d.readHostname()
	publicURL := d.readDeclaredPublicURL()
	setupURL := SetupAddressForHost(hostname, publicURL)

	ifaceReader := d.Interfaces
	if ifaceReader == nil {
		ifaceReader = readHostInterfaces
	}
	var lanIP string
	if ifaces, err := ifaceReader(); err == nil {
		lanIP = SelectLANIPv4(ifaces)
	}

	banner := RenderGDMDconfBanner(true, setupURL, lanIP)
	if err := writeAtomic(dir, DesktopBannerFile, []byte(banner), 0o644); err != nil {
		return false, err
	}
	notice := RenderDesktopBannerText(setupURL, lanIP) + "\n"
	if err := writeAtomic(dir, DesktopAddressFile, []byte(notice), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// setupPending reports whether first setup still awaits completion: true while setup.token exists or before
// first boot has recorded readiness; false once first boot is ready and setup.token has been consumed.
func (d DesktopSetup) setupPending() (bool, error) {
	if _, err := os.Lstat(d.Host.path(filepath.Join(ProductDataDir, "setup.token"))); err == nil {
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if _, err := os.Lstat(d.Host.path(filepath.Join(StateDir, readyFile))); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, nil
}

// readHostname is the kernel's host name, as PID 1 set it at boot: the name agetty's \n shows on tty1 and avahi
// publishes as <host>.local. First boot's domain reads it (FBOOT-25) and holds nothing on /etc/hostname
// (hostname_etc_t). An unreadable name is "", which SetupAddressForHost answers with olivares.local.
func (d DesktopSetup) readHostname() string {
	data, err := os.ReadFile(d.Host.path(kernelHostnameFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (d DesktopSetup) readDeclaredPublicURL() string {
	data, err := os.ReadFile(d.Host.path(productDropIn))
	if err != nil {
		return ""
	}
	lines := bufio.NewScanner(bytes.NewReader(data))
	prefix := "Environment=" + publicURLKey + "="
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}
