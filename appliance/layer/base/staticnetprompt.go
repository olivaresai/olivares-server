// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/olivaresai/olivares/appliance/answers"
)

const (
	// NMConnectionsDir is the persistent NetworkManager keyfile directory.
	NMConnectionsDir = "/etc/NetworkManager/system-connections"
	// staticNetConnectionPrefix prefixes NetworkManager connection IDs and keyfile names
	// created by the pre-setup static-network prompt.
	staticNetConnectionPrefix = "olivares-static-"
	// staticNetTTYPath is the only terminal permitted to run the pre-setup static-network prompt.
	staticNetTTYPath = "/dev/tty1"
	// maxStaticNetPromptAttempts bounds invalid-input retries before exiting safely.
	maxStaticNetPromptAttempts = 3

	// NetworkManager NMActiveConnectionState values from org.freedesktop.NetworkManager.Connection.Active.State.
	nmActiveStateUnknown      uint32 = 0
	nmActiveStateActivating   uint32 = 1
	nmActiveStateActivated    uint32 = 2
	nmActiveStateDeactivating uint32 = 3
	nmActiveStateDeactivated  uint32 = 4

	staticNMActivationTimeout      = 15 * time.Second
	staticNMActivationPollInterval = 250 * time.Millisecond
	staticNMRollbackTimeout        = 5 * time.Second
)

var (
	// ErrStaticNetSetupComplete is returned when first setup has finished or host-admin has closed.
	ErrStaticNetSetupComplete = errors.New("first setup is already complete; static-net-prompt is pre-setup only")
	// ErrStaticNetAdminExists is returned when a wheel administrator already exists on the host.
	ErrStaticNetAdminExists = errors.New("an administrator already exists; sign in to configure networking")
	// ErrStaticNetTokenMissing is returned when the product's pending setup.token record is absent.
	ErrStaticNetTokenMissing = errors.New("no pending setup token is present; static-net-prompt is pre-setup only")
	// ErrStaticNetNotTTY1 is returned when invoked outside /dev/tty1 (such as a serial console).
	ErrStaticNetNotTTY1 = errors.New("static-net-prompt is only permitted on /dev/tty1")
	// ErrStaticNetAlreadyAssigned is returned when the host already has a usable LAN IPv4 address.
	ErrStaticNetAlreadyAssigned = errors.New("a LAN IPv4 address is already assigned")
	// ErrStaticNetNoCarrier is returned when no non-virtual carrier-active interface is detected.
	ErrStaticNetNoCarrier = errors.New("no carrier-active network interface detected")
	// ErrStaticNetCancelled is returned when the operator cancels the prompt or closes stdin.
	ErrStaticNetCancelled = errors.New("static network configuration canceled")
)

// StaticNetPrompt runs the narrow, pre-setup-only interactive static IPv4 network prompt on tty1
// when a seedless server boots on a network without DHCP. It never spawns a shell, never unlocks
// root, and refuses to run once setup is complete or an administrator exists.
type StaticNetPrompt struct {
	Host                   Host
	Hostname               func() (string, error)
	Interfaces             func() ([]NetInterfaceInfo, error)
	DefaultRouteInterfaces func() ([]string, error)
	ManagementInterfaces   func() []string
	// TTYPath reports the controlling terminal path for stdin; nil reads /proc/self/fd/0.
	TTYPath func() (string, error)
	// Refresh refreshes the login-screen banner and setup-token display after NetworkManager
	// activates the static profile; nil triggers olivares-console-banner.service and
	// olivares-console-setup.service through Host.Run.
	Refresh func(context.Context) error
}

func defaultTTYPath() (string, error) {
	return os.Readlink("/proc/self/fd/0")
}

// CheckEligibility enforces every pre-setup-only invariant before prompting or writing:
//   - stdin is /dev/tty1 (never a serial console or pseudo-terminal),
//   - first setup has not completed and host-admin is not closed,
//   - the product's pending setup.token exists,
//   - no administrator account exists in the wheel group,
//   - no usable LAN IPv4 address is already assigned.
func (p StaticNetPrompt) CheckEligibility() error {
	ttyFn := p.TTYPath
	if ttyFn == nil {
		ttyFn = defaultTTYPath
	}
	tty, err := ttyFn()
	if err != nil || tty != staticNetTTYPath {
		return ErrStaticNetNotTTY1
	}
	if _, err := os.Lstat(p.Host.path("/etc/olivares-appliance/host-admin.closed")); err == nil || !errors.Is(err, os.ErrNotExist) {
		return ErrStaticNetSetupComplete
	}
	if setupCompleted(p.Host) {
		return ErrStaticNetSetupComplete
	}
	if _, err := os.Lstat(p.Host.path(filepath.Join(ProductDataDir, "setup.token"))); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrStaticNetTokenMissing
		}
		return fmt.Errorf("cannot verify pending setup token: %w", err)
	}
	hasAdmin, err := wheelMembers(p.Host)
	if err != nil {
		return fmt.Errorf("cannot verify host administrators: %w", err)
	}
	if hasAdmin {
		return ErrStaticNetAdminExists
	}
	ifaceFn := p.Interfaces
	if ifaceFn == nil {
		ifaceFn = readHostInterfaces
	}
	ifaces, err := ifaceFn()
	if err != nil {
		return fmt.Errorf("cannot inspect host network interfaces: %w", err)
	}
	banner := ConsoleBanner{
		Host:                   p.Host,
		Hostname:               p.Hostname,
		Interfaces:             func() ([]NetInterfaceInfo, error) { return ifaces, nil },
		DefaultRouteInterfaces: p.DefaultRouteInterfaces,
		ManagementInterfaces:   p.ManagementInterfaces,
	}
	if lanIP, _ := banner.Resolve(); lanIP != "" {
		return ErrStaticNetAlreadyAssigned
	}
	return nil
}

// carrierUpInterfaces returns sorted non-virtual, up, carrier-active interface names.
func (p StaticNetPrompt) carrierUpInterfaces() ([]string, error) {
	ifaceFn := p.Interfaces
	if ifaceFn == nil {
		ifaceFn = readHostInterfaces
	}
	ifaces, err := ifaceFn()
	if err != nil {
		return nil, err
	}
	var names []string
	seen := make(map[string]bool, len(ifaces))
	for _, iface := range ifaces {
		if isContainerOrVirtualInterface(iface.Name) || !iface.Up || !iface.Running || !consoleSafe(iface.Name) {
			continue
		}
		if !seen[iface.Name] {
			seen[iface.Name] = true
			names = append(names, iface.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// BuildStaticNetworkConfig constructs and validates a single-interface static IPv4
// answers.Network using answers.ValidateNetwork.
func BuildStaticNetworkConfig(iface, cidr, gateway, dnsRaw string) (answers.Network, error) {
	iface = strings.TrimSpace(iface)
	cidr = strings.TrimSpace(cidr)
	gateway = strings.TrimSpace(gateway)
	dnsRaw = strings.TrimSpace(dnsRaw)

	fam := &answers.AddressFamily{
		Addresses: []string{cidr},
	}
	if gateway != "" {
		gw := gateway
		fam.Gateway = &gw
	}
	cfg := answers.Network{
		Mode: "static",
		Interfaces: []answers.NetworkInterface{
			{
				Name: iface,
				IPv4: fam,
			},
		},
	}
	if dnsRaw != "" {
		fields := strings.FieldsFunc(dnsRaw, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t'
		})
		if len(fields) > 0 {
			cfg.DNS = &answers.DNS{Servers: fields}
		}
	}
	if err := answers.ValidateNetwork(&cfg); err != nil {
		return answers.Network{}, err
	}
	return cfg, nil
}

// RenderStaticNMKeyfile validates cfg through answers.ValidateNetwork and renders a
// NetworkManager keyfile (.nmconnection) for the static IPv4 interface.
func RenderStaticNMKeyfile(cfg answers.Network) (connID, filename, content string, err error) {
	if err := answers.ValidateNetwork(&cfg); err != nil {
		return "", "", "", err
	}
	if cfg.Mode != "static" || len(cfg.Interfaces) != 1 || cfg.Interfaces[0].IPv4 == nil || len(cfg.Interfaces[0].IPv4.Addresses) != 1 {
		return "", "", "", errors.New("expected a single static IPv4 interface configuration")
	}
	iface := cfg.Interfaces[0]
	connID = staticNetConnectionPrefix + iface.Name
	filename = connID + ".nmconnection"
	uuid := deterministicConnectionUUID(connID)

	var b strings.Builder
	b.WriteString("[connection]\n")
	fmt.Fprintf(&b, "id=%s\n", connID)
	fmt.Fprintf(&b, "uuid=%s\n", uuid)
	b.WriteString("type=ethernet\n")
	fmt.Fprintf(&b, "interface-name=%s\n", iface.Name)
	b.WriteString("autoconnect=true\n")
	b.WriteString("autoconnect-priority=100\n\n")

	b.WriteString("[ipv4]\n")
	b.WriteString("method=manual\n")
	addrLine := iface.IPv4.Addresses[0]
	if iface.IPv4.Gateway != nil && *iface.IPv4.Gateway != "" {
		addrLine += "," + *iface.IPv4.Gateway
	}
	fmt.Fprintf(&b, "address1=%s\n", addrLine)

	var dns4, dns6 []string
	if cfg.DNS != nil {
		for _, s := range cfg.DNS.Servers {
			ip, parseErr := netip.ParseAddr(s)
			if parseErr != nil {
				return "", "", "", parseErr
			}
			ip = ip.Unmap()
			if ip.Is4() {
				dns4 = append(dns4, ip.String())
			} else if ip.Is6() {
				dns6 = append(dns6, ip.String())
			}
		}
	}
	if len(dns4) > 0 {
		fmt.Fprintf(&b, "dns=%s;\n", strings.Join(dns4, ";"))
		b.WriteString("ignore-auto-dns=true\n")
	}

	b.WriteString("\n[ipv6]\n")
	b.WriteString("method=auto\n")
	if len(dns6) > 0 {
		fmt.Fprintf(&b, "dns=%s;\n", strings.Join(dns6, ";"))
		b.WriteString("ignore-auto-dns=true\n")
	}

	return connID, filename, b.String(), nil
}

func deterministicConnectionUUID(connID string) string {
	sum := sha256.Sum256([]byte("olivares-appliance-static-net:" + connID))
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50 // RFC 4122 version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// ApplyStaticNetwork re-verifies pre-setup eligibility, atomically writes the 0600
// NetworkManager keyfile, reloads and activates it over the NetworkManager system D-Bus
// (or via Host.Run in tests), and refreshes the console banner and setup-token display.
// It returns the configured IPv4 address (without prefix).
func (p StaticNetPrompt) ApplyStaticNetwork(ctx context.Context, cfg answers.Network) (string, error) {
	if err := p.CheckEligibility(); err != nil {
		return "", err
	}
	connID, filename, content, err := RenderStaticNMKeyfile(cfg)
	if err != nil {
		return "", err
	}
	dir := p.Host.path(NMConnectionsDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("prepare NetworkManager connections directory: %w", err)
	}
	keyfilePath := filepath.Join(dir, filename)
	if err := writeAtomic(dir, filename, []byte(content), 0o600); err != nil {
		return "", fmt.Errorf("write NetworkManager keyfile: %w", err)
	}
	if p.Host.Run != nil {
		if out, err := p.Host.Run(ctx, "nmcli", "connection", "reload"); err != nil {
			_ = os.Remove(keyfilePath)
			return "", fmt.Errorf("reload NetworkManager: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if out, err := p.Host.Run(ctx, "nmcli", "connection", "up", connID); err != nil {
			_ = os.Remove(keyfilePath)
			_, _ = p.Host.Run(ctx, "nmcli", "connection", "reload")
			return "", fmt.Errorf("activate NetworkManager connection %s: %w (%s)", connID, err, strings.TrimSpace(string(out)))
		}
	} else {
		if err := activateStaticNMOverDBus(ctx, cfg.Interfaces[0].Name, deterministicConnectionUUID(connID), keyfilePath, nil, staticNMActivationTimeout, staticNMActivationPollInterval); err != nil {
			return "", err
		}
	}
	if p.Refresh != nil {
		if err := p.Refresh(ctx); err != nil {
			return "", fmt.Errorf("refresh console display: %w", err)
		}
	} else if p.Host.Run != nil {
		if out, err := p.Host.Run(ctx, "systemctl", "start", "olivares-console-banner.service", "olivares-console-setup.service"); err != nil {
			return "", fmt.Errorf("refresh console banner and setup token: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	} else {
		setup := ConsoleSetup{
			Host:                   p.Host,
			Hostname:               p.Hostname,
			Interfaces:             p.Interfaces,
			DefaultRouteInterfaces: p.DefaultRouteInterfaces,
			ManagementInterfaces:   p.ManagementInterfaces,
		}
		if _, err := setup.Show(); err != nil {
			return "", fmt.Errorf("refresh console banner and setup token: %w", err)
		}
	}
	prefix, err := netip.ParsePrefix(cfg.Interfaces[0].IPv4.Addresses[0])
	if err != nil {
		return "", err
	}
	return prefix.Addr().String(), nil
}

type staticNMClient interface {
	ReloadConnections(ctx context.Context) (bool, error)
	GetConnectionByUUID(ctx context.Context, uuid string) (dbus.ObjectPath, error)
	GetDeviceByIPIface(ctx context.Context, iface string) (dbus.ObjectPath, error)
	ActivateConnection(ctx context.Context, connPath, devPath dbus.ObjectPath) (dbus.ObjectPath, error)
	ActiveConnectionState(ctx context.Context, activePath dbus.ObjectPath) (uint32, error)
	Close() error
}

type dbusStaticNMClient struct {
	s *nmSession
}

func openDBusStaticNMClient(ctx context.Context) (staticNMClient, error) {
	s, err := openNetworkManager(ctx)
	if err != nil {
		return nil, err
	}
	return &dbusStaticNMClient{s: s}, nil
}

func (c *dbusStaticNMClient) callWithContext(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	return c.s.conn.Object(c.s.owner, path).CallWithContext(ctx, method, dbus.FlagNoAutoStart, args...)
}

func (c *dbusStaticNMClient) ReloadConnections(ctx context.Context) (bool, error) {
	var reloaded bool
	if err := c.callWithContext(ctx, "/org/freedesktop/NetworkManager/Settings", "org.freedesktop.NetworkManager.Settings.ReloadConnections").Store(&reloaded); err != nil {
		return false, err
	}
	return reloaded, nil
}

func (c *dbusStaticNMClient) GetConnectionByUUID(ctx context.Context, uuid string) (dbus.ObjectPath, error) {
	var connPath dbus.ObjectPath
	if err := c.callWithContext(ctx, "/org/freedesktop/NetworkManager/Settings", "org.freedesktop.NetworkManager.Settings.GetConnectionByUuid", uuid).Store(&connPath); err != nil {
		return "", err
	}
	return connPath, nil
}

func (c *dbusStaticNMClient) GetDeviceByIPIface(ctx context.Context, iface string) (dbus.ObjectPath, error) {
	var devPath dbus.ObjectPath
	if err := c.callWithContext(ctx, "/org/freedesktop/NetworkManager", "org.freedesktop.NetworkManager.GetDeviceByIpIface", iface).Store(&devPath); err != nil {
		return "", err
	}
	return devPath, nil
}

func (c *dbusStaticNMClient) ActivateConnection(ctx context.Context, connPath, devPath dbus.ObjectPath) (dbus.ObjectPath, error) {
	var activePath dbus.ObjectPath
	if err := c.callWithContext(ctx, "/org/freedesktop/NetworkManager", "org.freedesktop.NetworkManager.ActivateConnection", connPath, devPath, dbus.ObjectPath("/")).Store(&activePath); err != nil {
		return "", err
	}
	return activePath, nil
}

func (c *dbusStaticNMClient) ActiveConnectionState(ctx context.Context, activePath dbus.ObjectPath) (uint32, error) {
	var v dbus.Variant
	if err := c.callWithContext(ctx, activePath, "org.freedesktop.DBus.Properties.Get", "org.freedesktop.NetworkManager.Connection.Active", "State").Store(&v); err != nil {
		return 0, err
	}
	state, ok := v.Value().(uint32)
	if !ok {
		return 0, fmt.Errorf("unexpected ActiveConnection.State type %T", v.Value())
	}
	return state, nil
}

func (c *dbusStaticNMClient) Close() error {
	return c.s.conn.Close()
}

// activateStaticNMOverDBus reloads NetworkManager keyfiles, activates the written profile over
// the system D-Bus (already permitted for olivares_firstboot_t without executing generic bin_t
// binaries such as nmcli), and waits for the active connection to reach ACTIVATED. On any failure
// or timeout it removes the written keyfile and asks NetworkManager to reload again using a
// bounded non-canceled context so no broken profile remains on disk.
func activateStaticNMOverDBus(
	ctx context.Context,
	iface, uuid, keyfilePath string,
	openClient func(context.Context) (staticNMClient, error),
	activationTimeout, pollInterval time.Duration,
) error {
	if openClient == nil {
		openClient = openDBusStaticNMClient
	}
	if activationTimeout <= 0 {
		activationTimeout = staticNMActivationTimeout
	}
	if pollInterval <= 0 {
		pollInterval = staticNMActivationPollInterval
	}
	client, err := openClient(ctx)
	if err != nil {
		_ = os.Remove(keyfilePath)
		return fmt.Errorf("connect to NetworkManager over D-Bus: %w", err)
	}
	defer client.Close()

	rollback := func() {
		_ = os.Remove(keyfilePath)
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), staticNMRollbackTimeout)
		defer cancel()
		if _, rerr := client.ReloadConnections(rctx); rerr != nil && ctx.Err() != nil {
			if fresh, ferr := openClient(rctx); ferr == nil {
				defer fresh.Close()
				_, _ = fresh.ReloadConnections(rctx)
			}
		}
	}

	reloaded, err := client.ReloadConnections(ctx)
	if err != nil {
		rollback()
		return fmt.Errorf("reload NetworkManager connections: %w", err)
	}
	if !reloaded {
		rollback()
		return errors.New("reload NetworkManager connections: NetworkManager reported false")
	}
	connPath, err := client.GetConnectionByUUID(ctx, uuid)
	if err != nil {
		rollback()
		return fmt.Errorf("locate NetworkManager connection %s: %w", uuid, err)
	}
	devPath, err := client.GetDeviceByIPIface(ctx, iface)
	if err != nil {
		rollback()
		return fmt.Errorf("locate NetworkManager device %s: %w", iface, err)
	}
	activePath, err := client.ActivateConnection(ctx, connPath, devPath)
	if err != nil {
		rollback()
		return fmt.Errorf("activate NetworkManager connection on %s: %w", iface, err)
	}
	if activePath == "" || activePath == "/" {
		rollback()
		return fmt.Errorf("activate NetworkManager connection on %s: empty active connection path", iface)
	}

	waitCtx, waitCancel := context.WithTimeout(ctx, activationTimeout)
	defer waitCancel()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		state, err := client.ActiveConnectionState(waitCtx, activePath)
		if err != nil {
			rollback()
			return fmt.Errorf("check NetworkManager activation state on %s: %w", iface, err)
		}
		switch state {
		case nmActiveStateActivated:
			return nil
		case nmActiveStateDeactivating, nmActiveStateDeactivated:
			rollback()
			return fmt.Errorf("NetworkManager connection on %s failed to activate (state %d)", iface, state)
		}
		select {
		case <-waitCtx.Done():
			rollback()
			return fmt.Errorf("timed out waiting for NetworkManager connection on %s to activate: %w", iface, waitCtx.Err())
		case <-ticker.C:
		}
	}
}

// Run executes the pre-setup-only interactive prompt on stdin/stdout, validates inputs through
// answers.Network, writes the 0600 NetworkManager keyfile, activates it, and refreshes tty1.
func (p StaticNetPrompt) Run(ctx context.Context, stdin io.Reader, stdout io.Writer) error {
	// Always clear the path-unit trigger marker on exit so olivares-static-net-prompt.path
	// does not immediately re-trigger the prompt after success, cancellation, timeout, or refusal.
	defer func() {
		_ = os.Remove(filepath.Join(p.Host.path(ConsoleIssueDir), ConsoleNeedStaticNetFile))
	}()

	if err := p.CheckEligibility(); err != nil {
		return err
	}
	ifaces, err := p.carrierUpInterfaces()
	if err != nil {
		return err
	}
	if len(ifaces) == 0 {
		_, _ = fmt.Fprintln(stdout, "No carrier-active network interface detected. Connect an Ethernet cable and try again.")
		return ErrStaticNetNoCarrier
	}

	_, _ = fmt.Fprintln(stdout, "Olivares AI pre-setup static IPv4 network configuration (tty1)")
	_, _ = fmt.Fprintln(stdout, "Type 'cancel' at any prompt to exit without making changes.")
	_, _ = fmt.Fprintf(stdout, "Detected carrier-active interfaces: %s\n", strings.Join(ifaces, ", "))

	type scanResult struct {
		line string
		err  error
	}
	stop := make(chan struct{})
	defer close(stop)
	lines := make(chan scanResult)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(stdin)
		scanner.Buffer(make([]byte, 0, 1024), 4096)
		for scanner.Scan() {
			select {
			case lines <- scanResult{line: scanner.Text()}:
			case <-ctx.Done():
				return
			case <-stop:
				return
			}
		}
		if scanErr := scanner.Err(); scanErr != nil {
			select {
			case lines <- scanResult{err: scanErr}:
			case <-ctx.Done():
			case <-stop:
			}
		}
	}()

	readLine := func(prompt string) (string, error) {
		if ctx.Err() != nil {
			return "", ErrStaticNetCancelled
		}
		_, _ = fmt.Fprint(stdout, prompt)
		select {
		case <-ctx.Done():
			return "", ErrStaticNetCancelled
		case res, open := <-lines:
			if !open {
				return "", ErrStaticNetCancelled
			}
			if res.err != nil {
				return "", res.err
			}
			line := strings.TrimSpace(res.line)
			if strings.EqualFold(line, "cancel") || strings.EqualFold(line, "quit") || strings.EqualFold(line, "q") {
				return "", ErrStaticNetCancelled
			}
			return line, nil
		}
	}

	var cfg answers.Network
	var lastErr error
	for attempt := 1; attempt <= maxStaticNetPromptAttempts; attempt++ {
		selected, err := readLine(fmt.Sprintf("Interface [%s]: ", ifaces[0]))
		if err != nil {
			return err
		}
		if selected == "" {
			selected = ifaces[0]
		}
		if !slices.Contains(ifaces, selected) {
			lastErr = fmt.Errorf("interface %q is not among detected carrier-active interfaces (%s)", selected, strings.Join(ifaces, ", "))
			_, _ = fmt.Fprintf(stdout, "Invalid interface: %v\n", lastErr)
			continue
		}
		cidr, err := readLine("IPv4 address with prefix (e.g. 192.0.2.10/24): ")
		if err != nil {
			return err
		}
		gateway, err := readLine("IPv4 gateway (optional, press Enter to skip): ")
		if err != nil {
			return err
		}
		dnsRaw, err := readLine("DNS servers (optional, comma-separated, press Enter to skip): ")
		if err != nil {
			return err
		}
		cfg, lastErr = BuildStaticNetworkConfig(selected, cidr, gateway, dnsRaw)
		if lastErr != nil {
			_, _ = fmt.Fprintf(stdout, "Invalid network settings: %v\n", lastErr)
			continue
		}
		break
	}
	if lastErr != nil {
		return lastErr
	}

	ip, err := p.ApplyStaticNetwork(ctx, cfg)
	if err != nil {
		return err
	}
	port := (ConsoleBanner{Host: p.Host}).EffectivePort()
	_, _ = fmt.Fprintf(stdout, "Static IPv4 %s configured on %s. Open https://%s:%d/setup to complete setup.\n",
		cfg.Interfaces[0].IPv4.Addresses[0], cfg.Interfaces[0].Name, ip, port)
	return nil
}
