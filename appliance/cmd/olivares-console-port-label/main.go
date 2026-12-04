// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// The console port helper runs in its own SELinux domain, olivares_port_label_t, entered only
// through this file. It answers the subset of semanage's port command the root console-port step
// uses, natively: no interpreter runs and the distribution's policy manager domain is never entered.
//
//	port -l                                             lists the TCP port records as semanage does
//	port -a|-d -t olivares_console_port_t -p tcp PORT   labels or releases one console port
//
// A label is a portcon statement in one CIL module of the helper's own, installed with the
// native semodule at the local customization priority. The module carries the console type and
// nothing else: the policy language cannot bound a module store write to one port type, so this
// program does, and refuses every other type, protocol and port.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	semodule = "/usr/sbin/semodule"
	// workDir is where the helper extracts and writes modules: private to the root step's unit.
	workDir = "/run/olivares-console-port-label"
)

const (
	consoleType = "olivares_console_port_t"
	// module is the CIL module that holds the console's custom ports.
	module = "olivares_console_port"
	// priority is the policy store's priority for local customizations, above the distribution's
	// 100 and the product package's module.
	priority = "400"
	// store is the active policy store of the targeted policy; ports.local holds the records
	// semanage port -a/-m wrote, the package's among them.
	store = "/var/lib/selinux/targeted/active"
)

// reserved are the ports the product or the host takes for another service.
var reserved = map[int]bool{8443: true, 8444: true, 9090: true}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// operation is one request the helper accepts.
type operation struct {
	list bool
	add  bool
	port int
}

// parse accepts exactly the two command forms the root step uses.
func parse(args []string) (operation, error) {
	if len(args) == 2 && args[0] == "port" && args[1] == "-l" {
		return operation{list: true}, nil
	}
	if len(args) != 7 || args[0] != "port" || (args[1] != "-a" && args[1] != "-d") ||
		args[2] != "-t" || args[3] != consoleType || args[4] != "-p" || args[5] != "tcp" {
		return operation{}, errors.New("expected a console TCP port operation")
	}
	port, err := strconv.Atoi(args[6])
	if err != nil || strconv.Itoa(port) != args[6] || port < 1024 || port > 65535 || reserved[port] {
		return operation{}, errors.New("invalid custom console port")
	}
	return operation{add: args[1] == "-a", port: port}, nil
}

func run(args []string, out io.Writer) error {
	op, err := parse(args)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return err
	}
	if op.list {
		records, err := listRecords()
		if err != nil {
			return err
		}
		return writeListing(out, records)
	}
	ports, present, err := modulePorts()
	if err != nil {
		return err
	}
	if op.add {
		ports[op.port] = true
	} else {
		delete(ports, op.port)
	}
	return installModule(ports, present)
}

// record is one port record: a type, and the TCP range it labels.
type record struct {
	kind     string
	low, top int
}

var (
	// cilPortcon matches a CIL port context: (portcon tcp 9556 (system_u object_r T ...)) or
	// (portcon tcp (1024 32767) (...)) or a named context (portcon tcp 80 T_context).
	cilPortcon = regexp.MustCompile(`\(portcon tcp (?:(\d+)|\((\d+) (\d+)\)) \(?(?:[a-z_]+ [a-z_]+ )?([a-z0-9_]+)`)
	// localPortcon matches a line of ports.local: portcon tcp 8443 system_u:object_r:T:s0
	// or portcon tcp 1024-1030 system_u:object_r:T:s0.
	localPortcon = regexp.MustCompile(`^portcon tcp (\d+)(?:-(\d+))? [a-z_]+:[a-z_]+:([a-z0-9_]+):`)
)

// listRecords reads every TCP port record: the base module's, the local customizations' and this
// helper's module, as semanage port -l lists them.
func listRecords() ([]record, error) {
	var records []record
	base, err := extract("base", "")
	if err != nil {
		return nil, err
	}
	records = append(records, parseCIL(base)...)
	present, err := installed()
	if err != nil {
		return nil, err
	}
	if present {
		own, err := extract(module, priority)
		if err != nil {
			return nil, err
		}
		records = append(records, parseCIL(own)...)
	}
	local, err := os.ReadFile(filepath.Join(store, "ports.local"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	sc := bufio.NewScanner(strings.NewReader(string(local)))
	for sc.Scan() {
		m := localPortcon.FindStringSubmatch(strings.TrimSpace(sc.Text()))
		if m == nil {
			continue
		}
		low, _ := strconv.Atoi(m[1])
		top := low
		if m[2] != "" {
			top, _ = strconv.Atoi(m[2])
		}
		records = append(records, record{kind: m[3], low: low, top: top})
	}
	return records, nil
}

func parseCIL(text string) []record {
	var records []record
	for _, m := range cilPortcon.FindAllStringSubmatch(text, -1) {
		r := record{kind: m[4]}
		if m[1] != "" {
			r.low, _ = strconv.Atoi(m[1])
			r.top = r.low
		} else {
			r.low, _ = strconv.Atoi(m[2])
			r.top, _ = strconv.Atoi(m[3])
		}
		records = append(records, r)
	}
	return records
}

// writeListing prints one line per type, «type tcp p1, p2-p3», as semanage port -l does.
func writeListing(out io.Writer, records []record) error {
	byType := map[string][]string{}
	var kinds []string
	for _, r := range records {
		if _, ok := byType[r.kind]; !ok {
			kinds = append(kinds, r.kind)
		}
		item := strconv.Itoa(r.low)
		if r.top != r.low {
			item += "-" + strconv.Itoa(r.top)
		}
		byType[r.kind] = append(byType[r.kind], item)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		if _, err := fmt.Fprintf(out, "%-28s tcp      %s\n", k, strings.Join(byType[k], ", ")); err != nil {
			return err
		}
	}
	return nil
}

// modulePorts reads the console ports this helper's module labels now, and whether the module is
// in the store. Absence is the store's listing saying so; a listing or an extract that fails is an
// error, never taken for an empty module: the change is refused and every label stays as it was.
func modulePorts() (map[int]bool, bool, error) {
	ports := map[int]bool{}
	present, err := installed()
	if err != nil || !present {
		return ports, false, err
	}
	text, err := extract(module, priority)
	if err != nil {
		return nil, false, err
	}
	for _, r := range parseCIL(text) {
		if r.kind != consoleType || r.low != r.top {
			return nil, false, fmt.Errorf("the module %s holds a record this helper does not write", module)
		}
		ports[r.low] = true
	}
	return ports, true, nil
}

// installed reports whether the helper's module is in the policy store at its priority, from
// semodule's full listing («400 olivares_console_port cil»).
func installed() (bool, error) {
	cmd := exec.Command(semodule, "-lfull")
	cmd.Dir = workDir
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C"}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return false, fmt.Errorf("semodule could not list the policy modules: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == priority && f[1] == module {
			return true, nil
		}
	}
	return false, nil
}

// extract returns a module's CIL text from the policy store.
func extract(name, prio string) (string, error) {
	args := []string{"--cil", "--extract=" + name}
	if prio != "" {
		args = append([]string{"-X", prio}, args...)
	}
	// semodule refuses to extract over an existing file, and an extract killed part way (the root
	// step interrupted) leaves one here, which systemd keeps while it restarts the unit.
	file := filepath.Join(workDir, name+".cil")
	if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	defer os.Remove(file)
	cmd := exec.Command(semodule, args...)
	cmd.Dir = workDir
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C"}
	if msg, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("semodule could not extract %s: %v: %s", name, err, strings.TrimSpace(string(msg)))
	}
	text, err := os.ReadFile(file)
	return string(text), err
}

// moduleText is the module's CIL: one console port context per port, and nothing else.
func moduleText(ports map[int]bool) string {
	var list []int
	for p := range ports {
		list = append(list, p)
	}
	sort.Ints(list)
	var b strings.Builder
	for _, p := range list {
		fmt.Fprintf(&b, "(portcon tcp %d (system_u object_r %s ((s0) (s0))))\n", p, consoleType)
	}
	return b.String()
}

// installModule writes the module with exactly ports and installs it, or removes it when
// ports is empty and it is present. Every statement it writes is a console port context.
func installModule(ports map[int]bool, present bool) error {
	cmdArgs := []string{"-X", priority, "-r", module}
	if len(ports) > 0 {
		file := filepath.Join(workDir, module+".cil")
		if err := os.WriteFile(file, []byte(moduleText(ports)), 0o600); err != nil {
			return err
		}
		defer os.Remove(file)
		cmdArgs = []string{"-X", priority, "-i", file}
	} else if !present {
		return nil // nothing labeled, nothing to remove
	}
	cmd := exec.Command(semodule, cmdArgs...)
	cmd.Dir = workDir
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C"}
	if msg, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("semodule refused the console port module: %v: %s", err, strings.TrimSpace(string(msg)))
	}
	return nil
}
