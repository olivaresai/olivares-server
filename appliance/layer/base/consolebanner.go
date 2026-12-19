// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/olivaresai/olivares/appliance/answers"
	"github.com/olivaresai/olivares/appliance/answers/carriers"
)

// ConsoleBannerIssueFile is the rendered tty1/serial login-screen banner in ConsoleIssueDir.
// agetty reads it through /etc/issue.d/olivares-banner.issue, which sorts right after the static
// header (olivares-appliance.issue) and before the CA fingerprint (olivares-ca.issue) and setup
// token (olivares-setup.issue).
const ConsoleBannerIssueFile = "banner.issue"

const maxConsoleAnswersBytes = 64 * 1024

// ConsoleBanner renders the login screen's reachable LAN IPv4 address and console name URL into
// /run/olivares-console/banner.issue without relying on agetty's \4 (which picks docker0 when no
// LAN link is up) or \n.local (which prints <fqdn>.local, a name avahi never publishes).
type ConsoleBanner struct {
	Host Host
	// Port overrides the console port printed on the login screen; 0 reads the applied port record
	// (defaulting to DeploymentConsolePort when none is recorded).
	Port int
	// Hostname overrides os.Hostname for deterministic tests; nil reads the kernel host name via
	// os.Hostname (uname, no /etc/hostname read).
	Hostname func() (string, error)
	// Interfaces overrides host interface enumeration for deterministic tests; nil uses net.Interfaces.
	Interfaces func() ([]NetInterfaceInfo, error)
	// DefaultRouteInterfaces overrides rtnetlink IPv4 default-route lookup; nil uses readDefaultRouteInterfaces.
	DefaultRouteInterfaces func() ([]string, error)
	// ManagementInterfaces overrides reading configured management interfaces from state.json / answers.json.
	ManagementInterfaces func() []string
}

// EffectivePort returns the console port in force on this host (8443 unless a saved port was applied).
func (b ConsoleBanner) EffectivePort() int {
	if validRecordedPort(b.Port) {
		return b.Port
	}
	return (ConsolePort{Host: b.Host}).effectivePort()
}

// validHostLabel reports whether label is a single lowercase RFC 1035/1123 DNS host label
// matching ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ and is not localhost.
func validHostLabel(label string) bool {
	if len(label) < 1 || len(label) > 63 || label == "localhost" {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// consoleAddress is the declared console address in the answers' canonical form (answers.ConsoleURL, the rule the
// answers' public console URL is validated by), printable on the login screen, or false: a URL with credentials, a
// query, a fragment or another host than its first one is never shown.
func consoleAddress(raw string) (string, bool) {
	canonical, ok := answers.ConsoleURL(strings.TrimSpace(raw))
	return canonical, ok && consoleSafe(canonical)
}

// ConsoleNameSetupURL returns the named first-setup URL people open for this machine:
// the validated declared console address when the answers or product drop-in give one (for example
// https://host-01.lan:8443/setup), else https://<first label>.local:8443/setup, which is the
// mDNS name avahi publishes (never <fqdn>.local).
func ConsoleNameSetupURL(hostname, publicURL string) string {
	return ConsoleNameSetupURLForPort(hostname, publicURL, DeploymentConsolePort)
}

// ConsoleNameSetupURLForPort returns the named first-setup URL for the given active console port.
func ConsoleNameSetupURLForPort(hostname, publicURL string, port int) string {
	if !validRecordedPort(port) {
		port = DeploymentConsolePort
	}
	if canonical, ok := consoleAddress(publicURL); ok {
		if port != DeploymentConsolePort && strings.HasSuffix(canonical, ":"+productConsolePort) {
			canonical = strings.TrimSuffix(canonical, ":"+productConsolePort) + fmt.Sprintf(":%d", port)
		}
		return canonical + "/setup"
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	label, _, _ := strings.Cut(host, ".")
	if !validHostLabel(label) {
		label = "olivares"
	}
	return fmt.Sprintf("https://%s.local:%d/setup", label, port)
}

// isDockerCustomBridge reports whether name is a Docker user-defined bridge (br-<12 hex digits>).
func isDockerCustomBridge(name string) bool {
	if len(name) != 15 || !strings.HasPrefix(name, "br-") {
		return false
	}
	for _, r := range name[3:] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
}

// isContainerEngineBridge reports whether name is loopback or a container/hypervisor virtual interface
// that must never be offered as a machine's LAN or management address, even if listed.
func isContainerEngineBridge(name string) bool {
	if name == "" || name == "lo" || isDockerCustomBridge(name) {
		return true
	}
	for _, prefix := range []string{"docker", "veth", "podman", "cni", "virbr", "flannel", "cali", "cilium", "lxc"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// firstUsableIPv4 returns the lowest-sorted non-loopback, non-link-local, non-multicast IPv4 address
// on an up, carrier-active interface, or "" when none exists.
func firstUsableIPv4(iface NetInterfaceInfo) string {
	if !iface.Up || !iface.Running {
		return ""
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
	if len(addrs) == 0 {
		return ""
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	return addrs[0].String()
}

// SelectConsoleLANIPv4 chooses the single LAN IPv4 address for the login screen and console setup
// notice, preferring:
//  1. a configured management interface (excluding container engine bridges),
//  2. an IPv4 default-route interface in metric order (excluding container and virtual interfaces),
//  3. any remaining up, carrier-active non-container LAN interface (for LAN-only hosts with no default route).
//
// It returns "" when no such interface has a link and a usable IPv4 address.
func SelectConsoleLANIPv4(ifaces []NetInterfaceInfo, managementIfaces, defaultRouteIfaces []string) string {
	byName := make(map[string]NetInterfaceInfo, len(ifaces))
	for _, iface := range ifaces {
		if iface.Name != "" {
			byName[iface.Name] = iface
		}
	}
	for _, name := range managementIfaces {
		if isContainerEngineBridge(name) {
			continue
		}
		if iface, ok := byName[name]; ok {
			if ip := firstUsableIPv4(iface); ip != "" {
				return ip
			}
		}
	}
	for _, name := range defaultRouteIfaces {
		if isContainerOrVirtualInterface(name) {
			continue
		}
		if iface, ok := byName[name]; ok {
			if ip := firstUsableIPv4(iface); ip != "" {
				return ip
			}
		}
	}
	sorted := slices.Clone(ifaces)
	slices.SortFunc(sorted, func(a, b NetInterfaceInfo) int { return strings.Compare(a.Name, b.Name) })
	for _, iface := range sorted {
		if isContainerOrVirtualInterface(iface.Name) {
			continue
		}
		if ip := firstUsableIPv4(iface); ip != "" {
			return ip
		}
	}
	return ""
}

// consoleHostAddress validates raw as a usable unicast IPv4 or IPv6 host address
// and formats it for inclusion in an HTTPS URL authority (bracketing IPv6 addresses).
// It returns "" for empty, invalid, loopback, unspecified, link-local, or multicast inputs.
func consoleHostAddress(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	ip, err := netip.ParseAddr(trimmed)
	if err != nil {
		return ""
	}
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return ""
	}
	if ip.Is6() {
		return "[" + ip.String() + "]"
	}
	if ip.Is4() {
		return ip.String()
	}
	return ""
}

// selectCarrierUpInterface returns the name of the first up, carrier-active non-virtual
// interface (preferring configured management interfaces, then sorted LAN interfaces),
// or "" when no such interface has carrier.
func selectCarrierUpInterface(ifaces []NetInterfaceInfo, managementIfaces []string) string {
	byName := make(map[string]NetInterfaceInfo, len(ifaces))
	for _, iface := range ifaces {
		if iface.Name != "" {
			byName[iface.Name] = iface
		}
	}
	for _, name := range managementIfaces {
		if isContainerEngineBridge(name) {
			continue
		}
		if iface, ok := byName[name]; ok && iface.Up && iface.Running && consoleSafe(iface.Name) {
			return iface.Name
		}
	}
	sorted := slices.Clone(ifaces)
	slices.SortFunc(sorted, func(a, b NetInterfaceInfo) int { return strings.Compare(a.Name, b.Name) })
	for _, iface := range sorted {
		if isContainerOrVirtualInterface(iface.Name) {
			continue
		}
		if iface.Up && iface.Running && consoleSafe(iface.Name) {
			return iface.Name
		}
	}
	return ""
}

// RenderConsoleBanner formats the dynamic login-screen banner body printed after tty1-banner.txt.
// When lanIP is empty or unusable, no broken URL is printed and recovery guidance is shown instead.
// The output contains no backslash escapes so agetty prints it verbatim.
func RenderConsoleBanner(lanIP, nameURL string) string {
	return RenderConsoleBannerForPort(lanIP, nameURL, DeploymentConsolePort)
}

// RenderConsoleBannerForPort formats the dynamic login-screen banner body for the given console port.
func RenderConsoleBannerForPort(lanIP, nameURL string, port int) string {
	return RenderConsoleBannerWithCarrierForPort(lanIP, "", nameURL, port)
}

// RenderConsoleBannerWithCarrierForPort formats the dynamic login-screen banner body for the given
// console port, distinguishing a missing Ethernet link from a carrier-up interface with no IPv4 address.
func RenderConsoleBannerWithCarrierForPort(lanIP, carrierIface, nameURL string, port int) string {
	if !validRecordedPort(port) {
		port = DeploymentConsolePort
	}
	hostAddr := consoleHostAddress(lanIP)
	safeName := ConsoleNameSetupURLForPort("", "", port)
	if trimmed := strings.TrimSpace(nameURL); strings.HasSuffix(trimmed, "/setup") {
		if canonical, ok := consoleAddress(strings.TrimSuffix(trimmed, "/setup")); ok {
			safeName = canonical + "/setup"
		}
	}
	const tokenGuidance = "Setup asks for a one-time token. An administrator signs in below and runs\n" +
		"`sudo cat /var/lib/olivares-appliance/setup-token`; on a machine with no administrator yet, the token is shown on its\n" +
		"own screen (tty1), below this text, and never on a serial console. If it is not there yet, it appears there by\n" +
		"itself once first setup has made it.\n"
	if hostAddr != "" {
		return fmt.Sprintf(
			"Product console and first setup: https://%s:%d/setup\n"+
				"On this network, also by name: %s\n"+
				"After a network change, sign in and run `sudo systemctl start olivares-console-banner.service` to refresh this screen.\n"+
				tokenGuidance+
				"Host administration (Cockpit): https://%s:9090, from a network bound to the olivares-management firewall zone.\n",
			hostAddr, port, safeName, hostAddr,
		)
	}
	carrier := strings.TrimSpace(carrierIface)
	if !consoleSafe(carrier) {
		carrier = ""
	}
	var networkGuidance string
	if carrier != "" {
		networkGuidance = fmt.Sprintf(
			"Network link is up on %s, but no IPv4 address was assigned (no DHCP server detected).\n"+
				"Use the pre-setup static network prompt on tty1 to configure a static IPv4 address (no account required),\n"+
				"or attach a NoCloud seed with host.network.mode set to static and restart (Ctrl+Alt+Del).\n",
			carrier,
		)
	} else {
		networkGuidance = "No network link detected. Connect an Ethernet cable and press Ctrl+Alt+Del to restart so first setup and this\n" +
			"screen pick up an address. On networks without DHCP, attach a NoCloud seed with host.network.mode set to static.\n" +
			"After a later network change, sign in and run `sudo systemctl start olivares-console-banner.service` to refresh this screen.\n"
	}
	return fmt.Sprintf(
		"Product console and first setup: unavailable (no IPv4 address assigned yet; port %d, path /setup)\n"+
			"On this network, also by name: %s\n"+
			"%s"+
			tokenGuidance+
			"Host administration (Cockpit): unavailable until a network address is assigned (port 9090, from a network bound to the olivares-management firewall zone).\n",
		port, safeName, networkGuidance,
	)
}

type consoleBannerState struct {
	lanIP        string
	nameURL      string
	carrierIface string
}

func (b ConsoleBanner) resolveState() consoleBannerState {
	hostnameFn := b.Hostname
	if hostnameFn == nil {
		hostnameFn = os.Hostname
	}
	var hostname string
	if name, err := hostnameFn(); err == nil {
		hostname = strings.TrimSpace(name)
	}
	publicURL := readConsolePublicURL(b.Host)
	nameURL := ConsoleNameSetupURLForPort(hostname, publicURL, b.EffectivePort())

	ifaceFn := b.Interfaces
	if ifaceFn == nil {
		ifaceFn = readHostInterfaces
	}
	ifaces, err := ifaceFn()
	if err != nil {
		return consoleBannerState{nameURL: nameURL}
	}
	var mgmt []string
	if b.ManagementInterfaces != nil {
		mgmt = b.ManagementInterfaces()
	} else {
		mgmt = readConsoleManagementInterfaces(b.Host)
	}
	var defaultRoutes []string
	routeFn := b.DefaultRouteInterfaces
	if routeFn == nil {
		routeFn = readDefaultRouteInterfaces
	}
	if routes, err := routeFn(); err == nil {
		defaultRoutes = routes
	}
	lanIP := SelectConsoleLANIPv4(ifaces, mgmt, defaultRoutes)
	var carrierIface string
	if lanIP == "" {
		carrierIface = selectCarrierUpInterface(ifaces, mgmt)
	}
	return consoleBannerState{
		lanIP:        lanIP,
		nameURL:      nameURL,
		carrierIface: carrierIface,
	}
}

// Resolve computes the current LAN IPv4 address and named console URL for this host.
func (b ConsoleBanner) Resolve() (lanIP, nameURL string) {
	state := b.resolveState()
	return state.lanIP, state.nameURL
}

// RenderPostSetupBannerForPort formats the login-screen banner once first setup is complete:
// no /setup path and no setup-token instructions remain on tty1.
func RenderPostSetupBannerForPort(lanIP, nameURL string, port int) string {
	return RenderPostSetupBannerWithCarrierForPort(lanIP, "", nameURL, port)
}

// RenderPostSetupBannerWithCarrierForPort formats the post-setup login-screen banner for the given
// console port, omitting broken URLs and reporting carrier/DHCP status when no address is assigned.
func RenderPostSetupBannerWithCarrierForPort(lanIP, carrierIface, nameURL string, port int) string {
	if !validRecordedPort(port) {
		port = DeploymentConsolePort
	}
	hostAddr := consoleHostAddress(lanIP)
	consoleName := strings.TrimSuffix(ConsoleNameSetupURLForPort("", "", port), "/setup")
	if trimmed := strings.TrimSpace(nameURL); strings.HasSuffix(trimmed, "/setup") {
		if canonical, ok := consoleAddress(strings.TrimSuffix(trimmed, "/setup")); ok {
			consoleName = canonical
		}
	}
	if hostAddr != "" {
		return fmt.Sprintf(
			"Product console: https://%s:%d\n"+
				"On this network, also by name: %s\n"+
				"Host administration (Cockpit): https://%s:9090, over an SSH tunnel or from a network bound to the olivares-management firewall zone.\n",
			hostAddr, port, consoleName, hostAddr,
		)
	}
	carrier := strings.TrimSpace(carrierIface)
	if !consoleSafe(carrier) {
		carrier = ""
	}
	var networkGuidance string
	if carrier != "" {
		networkGuidance = fmt.Sprintf(
			"Network link is up on %s, but no IPv4 address was assigned (no DHCP server detected).\n"+
				"Sign in, configure a static IPv4 address, and run `sudo systemctl start olivares-console-banner.service` to refresh this screen.\n",
			carrier,
		)
	} else {
		networkGuidance = "No network link detected. Connect an Ethernet cable and press Ctrl+Alt+Del to restart, or sign in and run `sudo systemctl start olivares-console-banner.service` after configuring the network.\n"
	}
	return fmt.Sprintf(
		"Product console: unavailable (no IPv4 address assigned yet; port %d)\n"+
			"On this network, also by name: %s\n"+
			"%s"+
			"Host administration (Cockpit): unavailable until a network address is assigned (port 9090, over an SSH tunnel or from a network bound to the olivares-management firewall zone).\n",
		port, consoleName, networkGuidance,
	)
}

// setupCompleted reports whether first setup has finished on host: the product has initialized
// its store (or the host-admin step closed) and removed its pending setup token record.
func setupCompleted(host Host) bool {
	if _, err := os.Lstat(host.path(filepath.Join(ProductDataDir, "setup.token"))); err == nil || !errors.Is(err, os.ErrNotExist) {
		return false
	}
	for _, marker := range []string{
		filepath.Join(ProductDataDir, "olivares.db"),
		"/etc/olivares-appliance/host-admin.closed",
	} {
		if _, err := os.Lstat(host.path(marker)); err == nil {
			return true
		}
	}
	return false
}

func (b ConsoleBanner) writeState() (consoleBannerState, error) {
	dir := b.Host.path(ConsoleIssueDir)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 || !ownedByThisAccount(info) {
		return consoleBannerState{}, fmt.Errorf("%s is not a directory private to this account; its unit creates it", ConsoleIssueDir)
	}
	state := b.resolveState()
	var text string
	if setupCompleted(b.Host) {
		text = RenderPostSetupBannerWithCarrierForPort(state.lanIP, state.carrierIface, state.nameURL, b.EffectivePort())
	} else {
		text = RenderConsoleBannerWithCarrierForPort(state.lanIP, state.carrierIface, state.nameURL, b.EffectivePort())
	}
	if err := writeAtomic(dir, ConsoleBannerIssueFile, []byte(text), 0o600); err != nil {
		return consoleBannerState{}, err
	}
	return state, nil
}

// Write renders and atomically publishes /run/olivares-console/banner.issue (0600) in the unit's
// root-private runtime directory, returning the resolved LAN IPv4 address and named console URL.
func (b ConsoleBanner) Write() (lanIP, nameURL string, err error) {
	state, err := b.writeState()
	if err != nil {
		return "", "", err
	}
	return state.lanIP, state.nameURL, nil
}

// readConsolePublicURL reads the declared console address from the product unit drop-in first,
// falling back to /etc/olivares-appliance/answers.json before first boot has written the drop-in.
func readConsolePublicURL(host Host) string {
	if data, err := os.ReadFile(host.path(productDropIn)); err == nil {
		lines := bufio.NewScanner(bytes.NewReader(data))
		prefix := "Environment=" + publicURLKey + "="
		for lines.Scan() {
			line := strings.TrimSpace(lines.Text())
			if strings.HasPrefix(line, prefix) {
				if val := strings.TrimSpace(strings.TrimPrefix(line, prefix)); val != "" {
					return val
				}
			}
		}
	}
	ans := readConsoleAnswersHint(host)
	return strings.TrimSpace(ans.Product.PublicConsoleURL)
}

// readConsoleManagementInterfaces reads the management interfaces recorded by first boot's firewall
// stage in state.json, falling back to /etc/olivares-appliance/answers.json before first boot finishes.
func readConsoleManagementInterfaces(host Host) []string {
	if rec, found, err := (Store{Dir: host.path(StateDir)}).Load(); err == nil && found {
		if eff, ok := effectOf(rec, StageFirewall); ok {
			marker := ManagementZone + ": "
			if _, after, has := strings.Cut(string(eff), marker); has {
				if fields := strings.Fields(after); len(fields) > 0 {
					return fields
				}
			}
		}
	}
	ans := readConsoleAnswersHint(host)
	return managementSelection(ans.Portal, ans.Host.ManagementInterfaces)
}

type consoleAnswersHint struct {
	Host struct {
		ManagementInterfaces []string `json:"management_interfaces"`
	} `json:"host"`
	Product struct {
		PublicConsoleURL string `json:"public_console_url"`
	} `json:"product"`
	Portal *legacyPortal `json:"portal"`
}

func readConsoleAnswersHint(host Host) consoleAnswersHint {
	for _, rel := range []string{carriers.FilePath, carriers.NoCloudPath} {
		data, ok, err := carriers.ReadProtected(host.path(rel), maxConsoleAnswersBytes)
		if err != nil || !ok {
			continue
		}
		var hint consoleAnswersHint
		if err := json.Unmarshal(data, &hint); err == nil {
			return hint
		}
	}
	return consoleAnswersHint{}
}

// consoleBannerPath returns the path to banner.issue under host.
func consoleBannerPath(host Host) string {
	return filepath.Join(host.path(ConsoleIssueDir), ConsoleBannerIssueFile)
}
