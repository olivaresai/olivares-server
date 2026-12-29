// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only

package base

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/olivaresai/olivares/core/serverhandover"
)

// The Server image applies an administrator's requested console port when the
// engine starts. The root service labels and opens the new port, confirms the
// engine is listening, then moves the HTTPS forward and releases the old port.
// It publishes the effective record and the console banner after those steps.
// A failed or interrupted change restores the last working port (initially 8443).
const (
	// ConsolePortType is the one SELinux port type the step adds or removes ports of.
	ConsolePortType = "olivares_console_port_t"
	// DeploymentConsolePort is the console port the package labels and opens.
	DeploymentConsolePort = 8443
	consolePortStateDir   = "/var/lib/olivares-console-port"
	// consolePortRecord, under the private port state directory: the port the step last made the console's (root, 0600).
	consolePortRecord = "console-port"
)

var errPortRecovery = errors.New("recover previous console port")

func (c ConsolePort) effectivePort() int {
	if port, err := c.recorded(); err == nil && validRecordedPort(port) {
		return port
	}
	return DeploymentConsolePort
}

func (c ConsolePort) publishBanner(port int) error {
	dir := c.Host.path(ConsoleIssueDir)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 || !ownedByThisAccount(info) {
		return fmt.Errorf("%s is not a directory private to this account; its unit creates it", ConsoleIssueDir)
	}
	current, currentErr := os.ReadFile(consoleBannerPath(c.Host))
	banner := ConsoleBanner{
		Host:                   c.Host,
		Port:                   port,
		Hostname:               c.Hostname,
		Interfaces:             c.Interfaces,
		DefaultRouteInterfaces: c.DefaultRouteInterfaces,
		ManagementInterfaces:   c.ManagementInterfaces,
	}
	state := banner.resolveState()
	var rendered string
	if setupCompleted(c.Host) {
		rendered = RenderPostSetupBannerWithCarrierForPort(state.lanIP, state.carrierIface, state.nameURL, port)
	} else {
		rendered = RenderConsoleBannerWithCarrierForPort(state.lanIP, state.carrierIface, state.nameURL, port)
	}
	if currentErr == nil && string(current) == rendered {
		return nil
	}
	if err := writeAtomic(dir, ConsoleBannerIssueFile, []byte(rendered), 0o600); err != nil {
		return err
	}
	// agetty watches this trigger while waiting for a login. An agetty
	// that starts later reads the published issue file when it draws tty1.
	// Set the root-owned trigger's modification time explicitly. A nil time
	// asks the kernel for write access to agetty's file.
	times := []unix.Timespec{{Nsec: unix.UTIME_OMIT}, unix.NsecToTimespec(time.Now().UnixNano())}
	err := unix.UtimesNanoAt(unix.AT_FDCWD, c.Host.path("/run/agetty.reload"), times, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func (c ConsolePort) commitPort(port int) error {
	if err := writeAtomic(c.Host.path(consolePortStateDir), consolePortRecord, []byte(fmt.Sprintf("OLIVARES_CONSOLE_IN_FORCE=%d\n", port)), 0o600); err != nil {
		return err
	}
	return c.publishBanner(port)
}

// The step's tools by their absolute paths: the product unit's environment does not put /usr/sbin on PATH, so a bare
// name is not found there (measured on an enforcing image).
const semanageBinary = "/usr/libexec/olivares/olivares-console-port-label"

// ConsolePort reads the engine's port record and reconciles its SELinux label and firewall rules.
type ConsolePort struct {
	Host                   Host
	Hostname               func() (string, error)
	Interfaces             func() ([]NetInterfaceInfo, error)
	DefaultRouteInterfaces func() ([]string, error)
	ManagementInterfaces   func() []string
	firewallChange         func(context.Context, string, string, int, bool) error
	confirmBinding         func(context.Context, int, int) error
}

// Apply reconciles one request. The root journal is durable before the first
// change. A restart before the final record restores the previous port.
func (c ConsolePort) Apply(ctx context.Context) (port int, changed bool, note string, err error) {
	current, err := c.recorded()
	if err != nil {
		return DeploymentConsolePort, false, "", err
	}
	dir := c.Host.path(consolePortStateDir)
	journal := filepath.Join(dir, consolePortRecord+".transaction")
	data, err := os.ReadFile(journal)
	if err == nil {
		fields := strings.Fields(string(data))
		if len(fields) != 2 {
			return current, false, "", Refuse("invalid root console port journal")
		}
		from, fromErr := strconv.Atoi(fields[0])
		to, toErr := strconv.Atoi(fields[1])
		if fromErr != nil || toErr != nil || !validRecordedPort(from) || !validRecordedPort(to) ||
			from == to || (current != from && current != to) {
			return current, false, "", Refuse("invalid root console port journal")
		}
		if err := c.reconcile(ctx, to, from, nil); err != nil {
			return from, false, "", errors.Join(errPortRecovery, err)
		}
		if err := c.commitPort(from); err != nil {
			return from, false, "", errors.Join(errPortRecovery, err)
		}
		if err := os.Remove(journal); err != nil {
			return from, false, "", errors.Join(errPortRecovery, err)
		}
		return from, false, fmt.Sprintf("the port change was interrupted; the console keeps %d", from), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return current, false, "", err
	}
	if err := c.publishBanner(current); err != nil {
		return current, false, "", errors.Join(errPortRecovery, err)
	}
	target, note := c.saved(current)
	if target == current {
		return current, false, note, nil
	}
	if err := c.admissible(ctx, target); err != nil {
		return current, false, note, err
	}
	if err := writeAtomic(dir, filepath.Base(journal), []byte(fmt.Sprintf("%d %d\n", current, target)), 0o600); err != nil {
		return current, false, "", err
	}
	changeErr := c.reconcile(ctx, current, target, c.confirmBinding)
	if changeErr == nil {
		changeErr = c.commitPort(target)
	}
	if changeErr == nil {
		changeErr = os.Remove(journal)
	}
	if changeErr != nil {
		// A failed rollback leaves the journal for the next start.
		rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		if err := c.reconcile(rollback, target, current, nil); err != nil {
			return current, false, "", errors.Join(errPortRecovery, changeErr, err)
		}
		if err := c.commitPort(current); err != nil {
			return current, false, "", errors.Join(errPortRecovery, changeErr, err)
		}
		if err := os.Remove(journal); err != nil {
			return current, false, "", errors.Join(errPortRecovery, changeErr, err)
		}
		return current, false, "", changeErr
	}
	return target, true, "", nil
}

func validRecordedPort(port int) bool {
	return port >= 1024 && port <= 65535 && port != 8444 && port != 9090
}

func (c ConsolePort) reconcile(ctx context.Context, previous, target int, confirm func(context.Context, int, int) error) error {
	if target != DeploymentConsolePort {
		if err := c.label(ctx, "-a", target); err != nil {
			return err
		}
		if err := c.firewall(ctx, "service", "olivares", target, true); err != nil {
			return err
		}
	}
	if confirm != nil {
		if err := c.firewall(ctx, "reload", "", 0, false); err != nil {
			return err
		}
		if err := confirm(ctx, previous, target); err != nil {
			return err
		}
	}
	for _, zone := range []string{"olivares", "olivares-management"} {
		if err := c.firewall(ctx, "zone", zone, target, true); err != nil {
			return err
		}
		if err := c.firewall(ctx, "zone", zone, previous, false); err != nil {
			return err
		}
	}
	if err := c.firewall(ctx, "reload", "", 0, false); err != nil {
		return err
	}
	if previous == DeploymentConsolePort {
		return nil
	}
	if err := c.firewall(ctx, "service", "olivares", previous, false); err != nil {
		return err
	}
	if err := c.label(ctx, "-d", previous); err != nil {
		return err
	}
	return c.firewall(ctx, "reload", "", 0, false)
}

// savedPortFile is the engine's record of the saved console port in its data directory (cmd/olivares
// writeSavedConsolePort): digits and a newline, absent when none is saved. The engine writes it, so the step reads it
// as hostile input and never opens the engine's store.
const savedPortFile = ProductDataDir + "/console-port"

// saved returns the requested port. An absent or unreadable request leaves the current port in force.
func (c ConsolePort) saved(current int) (int, string) {
	path := c.Host.path(savedPortFile)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if current == DeploymentConsolePort {
			return current, ""
		}
		return current, fmt.Sprintf("the port request is missing; the console keeps %d", current)
	}
	none := func(why string) (int, string) {
		return current, "no saved console port: " + savedPortFile + " " + why + "; the console keeps " + strconv.Itoa(current)
	}
	if err != nil {
		return none("cannot be inspected")
	}
	if !info.Mode().IsRegular() {
		return none("is not a regular file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return none("cannot be opened without following links")
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return none("changed while it was read")
	}
	if opened.Size() > 6 {
		return none("is longer than a port")
	}
	uid, _, ok := c.Host.accountIDs(productAccount)
	if !ok {
		return none("cannot be matched to the product's account")
	}
	if !ownedByUID(opened, uid) || opened.Mode().Perm()&0o022 != 0 {
		return none("is not the product's account's alone")
	}
	data := make([]byte, 7)
	n, err := io.ReadFull(f, data)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return none("cannot be read")
	}
	if !savedPortRecord.Match(data[:n]) {
		return none("is not a port's digits and a newline")
	}
	port, _ := strconv.Atoi(strings.TrimSuffix(string(data[:n]), "\n"))
	if port < 1 || port > 65535 {
		return none("is not a port (1 to 65535)")
	}
	return port, ""
}

var savedPortRecord = regexp.MustCompile(`^[0-9]{1,5}\n$`)

// recorded is the port the step last made the console's (DeploymentConsolePort when it never made one).
func (c ConsolePort) recorded() (int, error) {
	data, err := os.ReadFile(filepath.Join(c.Host.path(consolePortStateDir), consolePortRecord))
	if errors.Is(err, os.ErrNotExist) {
		return DeploymentConsolePort, nil
	}
	if err != nil {
		return 0, Refuse("the console port's record cannot be read: " + err.Error())
	}
	port, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(string(data)), "OLIVARES_CONSOLE_IN_FORCE="))
	if err != nil || !validRecordedPort(port) {
		return 0, Refuse("the console port's record is not a port")
	}
	return port, nil
}

// admissible refuses a port the console may not take: a reserved one, one below 1024 (the confined engine holds no
// capability to bind it, and none is added: 443 reaches the console through the zones' forward), one another program
// listens on, and one SELinux already gives another type.
func (c ConsolePort) admissible(ctx context.Context, port int) error {
	if err := serverhandover.CheckImageConsolePort(c.Host.path("/proc/self/net"), port); err != nil {
		return Refuse(err.Error())
	}
	if port == DeploymentConsolePort {
		return nil
	}
	kind, err := c.labelOf(ctx, port)
	if err != nil {
		return err
	}
	if kind != "" && kind != ConsolePortType {
		return Refuse(fmt.Sprintf("port %d is already SELinux's %s; the console takes a port no other service is labeled for", port, kind))
	}
	return nil
}

// labelOf is the SELinux port type tcp PORT has in the loaded policy, or "".
func (c ConsolePort) labelOf(ctx context.Context, port int) (string, error) {
	out, err := c.Host.Run(ctx, semanageBinary, "port", "-l")
	if err != nil {
		return "", Refuse(fmt.Sprintf("the SELinux port labels cannot be read (semanage: %v)", err))
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.ReplaceAll(line, ",", " "))
		// Unreserved ports cover almost the whole user range, including more
		// specific service labels. Only that generic fallback admits a new label.
		if len(fields) < 3 || fields[1] != "tcp" || fields[0] == "unreserved_port_t" {
			continue
		}
		for _, item := range fields[2:] {
			low, high, ok := strings.Cut(item, "-")
			a, errA := strconv.Atoi(low)
			b := a
			var errB error
			if ok {
				b, errB = strconv.Atoi(high)
			}
			if errA == nil && errB == nil && a <= port && port <= b {
				return fields[0], nil
			}
		}
	}
	return "", nil
}

// label adds (-a) or deletes (-d) tcp PORT as ConsolePortType, and nothing else: semanage can change any port's type,
// and the policy cannot bound it to one, so the step does. A port that already is (-a) or is not (-d) the console's
// is left as it is, so the step can run again after an interruption.
func (c ConsolePort) label(ctx context.Context, op string, port int) error {
	if op != "-a" && op != "-d" {
		return Refuse("the console port step adds or deletes its own port type's ports only")
	}
	kind, err := c.labelOf(ctx, port)
	if err != nil {
		return err
	}
	if op == "-a" && kind != "" && kind != ConsolePortType {
		return Refuse(fmt.Sprintf("port %d is already SELinux's %s", port, kind))
	}
	if (op == "-a" && kind == ConsolePortType) || (op == "-d" && kind != ConsolePortType) {
		return nil
	}
	if _, err := c.Host.Run(ctx, semanageBinary, "port", op, "-t", ConsolePortType, "-p", "tcp", strconv.Itoa(port)); err != nil {
		return Refuse(fmt.Sprintf("SELinux could not %s port %d for the console (semanage: %v)", map[string]string{"-a": "label", "-d": "release"}[op], port, err))
	}
	return nil
}

// firewall reconciles only the console service's TCP port and the two zones'
// HTTPS forwards. The system bus provides the peer identity and SELinux domain.
func (c ConsolePort) firewall(ctx context.Context, kind, name string, port int, enable bool) error {
	change := c.firewallChange
	if change == nil {
		change = changeConsoleFirewall
	}
	if err := change(ctx, kind, name, port, enable); err != nil {
		return Refuse(fmt.Sprintf("the firewall refused the console %s change: %v", kind, err))
	}
	return nil
}

func isFirewallOwnerAbsent(err error) bool {
	var derr dbus.Error
	if errors.As(err, &derr) {
		return derr.Name == "org.freedesktop.DBus.Error.NameHasNoOwner"
	}
	var perr *dbus.Error
	if errors.As(err, &perr) && perr != nil {
		return perr.Name == "org.freedesktop.DBus.Error.NameHasNoOwner"
	}
	return err != nil && strings.Contains(err.Error(), "The name does not have an owner")
}

func waitConsoleFirewallOwner(ctx context.Context, lookup func(context.Context) (string, error), budget, poll time.Duration) (string, error) {
	deadline := time.Now().Add(budget)
	for {
		owner, err := lookup(ctx)
		if err == nil {
			return owner, nil
		}
		if !isFirewallOwnerAbsent(err) || !time.Now().Before(deadline) {
			return "", err
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", err
		case <-timer.C:
		}
	}
}

func changeConsoleFirewall(ctx context.Context, kind, name string, port int, enable bool) error {
	const service = "org.fedoraproject.FirewallD1"
	const root = "/org/fedoraproject/FirewallD1"
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return err
	}
	defer conn.Close()
	// At boot, transitioning back to DeploymentConsolePort skips the multi-second SELinux policy rebuild and can
	// query the system bus while firewalld is still initializing and acquiring org.fedoraproject.FirewallD1. Poll
	// briefly with FlagNoAutoStart (so a genuinely disabled firewalld is never auto-started) before failing.
	owner, err := waitConsoleFirewallOwner(ctx, func(callCtx context.Context) (string, error) {
		var out string
		callErr := conn.BusObject().CallWithContext(callCtx, "org.freedesktop.DBus.GetNameOwner", dbus.FlagNoAutoStart, service).Store(&out)
		return out, callErr
	}, 15*time.Second, 200*time.Millisecond)
	if err != nil {
		return err
	}
	if kind == "reload" {
		return conn.Object(owner, root).CallWithContext(ctx, service+".reload", dbus.FlagNoAutoStart).Err
	}
	config := conn.Object(owner, root+"/config")
	var path dbus.ObjectPath
	var args []any
	var method string
	portText := strconv.Itoa(port)
	switch {
	case kind == "service" && name == "olivares":
		method = "Port"
		args = []any{portText, "tcp"}
		err = config.CallWithContext(ctx, service+".config.getServiceByName", dbus.FlagNoAutoStart, name).Store(&path)
	case kind == "zone" && (name == "olivares" || name == "olivares-management"):
		method = "ForwardPort"
		args = []any{"443", "tcp", portText, ""}
		err = config.CallWithContext(ctx, service+".config.getZoneByName", dbus.FlagNoAutoStart, name).Store(&path)
	default:
		return errors.New("unknown console firewall object")
	}
	if err != nil {
		return err
	}
	obj := conn.Object(owner, path)
	prefix := service + ".config." + kind + "."
	var present bool
	if err := obj.CallWithContext(ctx, prefix+"query"+method, dbus.FlagNoAutoStart, args...).Store(&present); err != nil {
		return err
	}
	if present == enable {
		return nil
	}
	verb := "remove"
	if enable {
		verb = "add"
	}
	return obj.CallWithContext(ctx, prefix+verb+method, dbus.FlagNoAutoStart, args...).Err
}
