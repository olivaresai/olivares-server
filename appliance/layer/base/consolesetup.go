// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// The console's runtime directory and the issue file in it. tty1's agetty alone reads it, after /etc/issue.d (the
// static banner, olivares-appliance.issue), through the --issue-file list of the drop-in the base package ships
// (getty@tty1.service.d/50-olivares-setup-token.conf): agetty reads /etc/issue.d on every console, the serial ones
// included, and the token is never shown on a serial console. It is in /run, so a token shown there never outlives
// the boot it was shown in.
const (
	ConsoleIssueDir          = "/run/olivares-console"
	ConsoleIssueFile         = "setup.issue"
	ConsoleNeedStaticNetFile = "need-static-net"
)

// ConsoleSetup refreshes the login screen's LAN address banner (banner.issue) and puts the one-time setup token
// on the machine's own login screen while nobody can read it any other way: the product has not consumed the token,
// and no account is in the wheel group, so nobody can sign in and read the root-only delivery file (a seedless disk
// image, whose default answers defer the administrator). The person at the console then makes the first administrator
// in the product console's first run. In every other state it removes setup.issue while keeping banner.issue current.
// It never prints the token anywhere else, and it changes nothing outside /run/olivares-console.
type ConsoleSetup struct {
	Host                   Host
	Hostname               func() (string, error)
	Interfaces             func() ([]NetInterfaceInfo, error)
	DefaultRouteInterfaces func() ([]string, error)
	ManagementInterfaces   func() []string
}

// Show refreshes banner.issue, writes or removes setup.issue, manages the pre-setup no-DHCP
// static-net-prompt trigger marker, and reports whether it shows the token.
func (c ConsoleSetup) Show() (bool, error) {
	banner := ConsoleBanner{
		Host:                   c.Host,
		Hostname:               c.Hostname,
		Interfaces:             c.Interfaces,
		DefaultRouteInterfaces: c.DefaultRouteInterfaces,
		ManagementInterfaces:   c.ManagementInterfaces,
	}
	state, err := banner.writeState()
	if err != nil {
		return false, err
	}
	lanIP := state.lanIP
	dir := c.Host.path(ConsoleIssueDir)
	issue := filepath.Join(dir, ConsoleIssueFile)
	needStaticNet := filepath.Join(dir, ConsoleNeedStaticNetFile)
	removeStaticNet := func() error {
		if err := os.Remove(needStaticNet); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	remove := func() (bool, error) {
		if err := removeStaticNet(); err != nil {
			return false, err
		}
		if err := os.Remove(issue); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		return false, nil
	}
	// The product removes its record when the first administrator uses the token: from then on it grants nothing.
	// Remove the spent delivery copy beside the console issue file so it does not linger on disk after setup.
	if _, err := os.Lstat(c.Host.path(filepath.Join(ProductDataDir, "setup.token"))); errors.Is(err, os.ErrNotExist) {
		delivered := c.Host.path(filepath.Join(StateDir, setupTokenDeliveryFile))
		if rerr := os.Remove(delivered); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return false, rerr
		}
		return remove()
	} else if err != nil {
		return false, err
	}
	administrators, err := wheelMembers(c.Host)
	if err != nil {
		return false, err
	}
	if administrators {
		// An administrator signs in and reads the root-only file; the banner says how.
		return remove()
	}
	token, err := readDeliveredSetupToken(c.Host)
	if errors.Is(err, os.ErrNotExist) {
		return remove()
	} else if err != nil {
		return false, err
	}
	shown := strings.TrimSuffix(string(token), "\n")
	if !consoleSafe(shown) {
		return false, errors.New("the delivered setup token is not a token agetty can print unchanged")
	}
	text := renderConsoleSetupIssue(lanIP, banner.EffectivePort(), shown)
	if err := writeAtomic(dir, ConsoleIssueFile, []byte(text), 0o600); err != nil {
		return false, err
	}
	_, closedErr := os.Lstat(c.Host.path("/etc/olivares-appliance/host-admin.closed"))
	if errors.Is(closedErr, os.ErrNotExist) && lanIP == "" && state.carrierIface != "" {
		if err := writeAtomic(dir, ConsoleNeedStaticNetFile, []byte(state.carrierIface+"\n"), 0o600); err != nil {
			return false, err
		}
	} else if err := removeStaticNet(); err != nil {
		return false, err
	}
	return true, nil
}

// renderConsoleSetupIssue formats /run/olivares-console/setup.issue for tty1, omitting broken
// empty-host URLs when no usable IP address is assigned yet.
func renderConsoleSetupIssue(lanIP string, port int, token string) string {
	if !validRecordedPort(port) {
		port = DeploymentConsolePort
	}
	if hostAddr := consoleHostAddress(lanIP); hostAddr != "" {
		return fmt.Sprintf("No administrator exists on this machine yet. Make the first one in the product console's first run:\n"+
			"open https://%s:%d/setup and enter this one-time setup token: %s\n"+
			"The first run then makes your host account, for Cockpit (https://%s:9090) and SSH.\n"+
			"The token stops working once that account exists.\n", hostAddr, port, token, hostAddr)
	}
	return fmt.Sprintf("No administrator exists on this machine yet. Once this machine has an IPv4 address,\n"+
		"open https://<address>:%d/setup and enter this one-time setup token: %s\n"+
		"The first run then makes your host account, for Cockpit (port 9090) and SSH.\n"+
		"The token stops working once that account exists.\n", port, token)
}

// wheelMembers reports whether an account is in the wheel group, the administrators of the AlmaLinux images:
// named in wheel's member list in /etc/group, or with wheel's gid as its primary group in /etc/passwd.
// Both files must be readable; an error means nobody can say that no administrator exists.
func wheelMembers(h Host) (bool, error) {
	var gid string
	named := false
	if err := scanColonFile(h.path("/etc/group"), func(fields []string) bool {
		if len(fields) != 4 || fields[0] != "wheel" {
			return false
		}
		gid = fields[2]
		for _, member := range strings.Split(fields[3], ",") {
			if strings.TrimSpace(member) != "" {
				named = true
			}
		}
		return true
	}); err != nil || named {
		return named, err
	}
	primary := false
	err := scanColonFile(h.path("/etc/passwd"), func(fields []string) bool {
		primary = gid != "" && len(fields) == 7 && fields[3] == gid
		return primary
	})
	return primary, err
}

// scanColonFile calls line for each line of a colon-separated file (at most 1 MiB) until it returns true.
func scanColonFile(path string, line func([]string) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for scanner.Scan() {
		if line(strings.Split(scanner.Text(), ":")) {
			return nil
		}
	}
	return scanner.Err()
}

// consoleSafe admits a token agetty prints as it is: no backslash (agetty's escape) and nothing but printable ASCII.
func consoleSafe(token string) bool {
	if token == "" || len(token) > 256 {
		return false
	}
	return !strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' })
}
