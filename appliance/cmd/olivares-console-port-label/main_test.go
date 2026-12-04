// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The helper takes the listing and the console type's add and delete, for one custom TCP port,
// and refuses every other form: another type, protocol or operation, a reserved, privileged,
// out-of-range or non-canonical port.
func TestTheHelperAcceptsOnlyTheConsolePortOperations(t *testing.T) {
	for _, ok := range [][]string{
		{"port", "-l"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "9556"},
		{"port", "-d", "-t", consoleType, "-p", "tcp", "9556"},
	} {
		if _, err := parse(ok); err != nil {
			t.Errorf("parse(%q) = %v, want accepted", ok, err)
		}
	}
	for _, bad := range [][]string{
		{},
		{"port", "-l", "-C"},
		{"port", "-m", "-t", consoleType, "-p", "tcp", "9556"},
		{"port", "-a", "-t", "http_port_t", "-p", "tcp", "9556"},
		{"port", "-a", "-t", "unreserved_port_t", "-p", "tcp", "9556"},
		{"port", "-a", "-t", consoleType, "-p", "udp", "9556"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "9556-9560"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "09556"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "443"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "22"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "8443"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "8444"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "9090"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "65536"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "x"},
		{"module", "-i", "/tmp/any.cil"},
	} {
		if _, err := parse(bad); err == nil {
			t.Errorf("parse(%q) accepted, want refused", bad)
		}
	}
}

// The module the helper installs holds console port contexts and nothing else, one per port.
func TestTheModuleHoldsOnlyConsolePortContexts(t *testing.T) {
	text := moduleText(map[int]bool{9556: true, 9443: true})
	want := "(portcon tcp 9443 (system_u object_r olivares_console_port_t ((s0) (s0))))\n" +
		"(portcon tcp 9556 (system_u object_r olivares_console_port_t ((s0) (s0))))\n"
	if text != want {
		t.Fatalf("module text:\n%s\nwant:\n%s", text, want)
	}
	for _, r := range parseCIL(text) {
		if r.kind != consoleType || r.low != r.top {
			t.Fatalf("the module text reads back as %+v", r)
		}
	}
	if moduleText(map[int]bool{}) != "" {
		t.Fatal("an empty port set writes statements")
	}
}

// The listing reads the base module's single ports and ranges and the local records, in
// semanage's «type tcp p1, p2-p3» form, which the root step parses.
func TestTheListingReadsBaseAndLocalRecords(t *testing.T) {
	base := `(portcon tcp 9443 (system_u object_r pki_ca_port_t ((s0) (s0))))
(portcon tcp (1024 32767) (system_u object_r unreserved_port_t ((s0) (s0))))
(portcon udp 53 (system_u object_r dns_port_t ((s0) (s0))))
(portcon tcp 80 http_port_context)`
	records := parseCIL(base)
	var out bytes.Buffer
	if err := writeListing(&out, records); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"pki_ca_port_t", "tcp      9443", "unreserved_port_t", "1024-32767"} {
		if !strings.Contains(got, want) {
			t.Errorf("listing lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "dns_port_t") {
		t.Errorf("a UDP record is listed as TCP:\n%s", got)
	}
	m := localPortcon.FindStringSubmatch("portcon tcp 8443 system_u:object_r:olivares_console_port_t:s0")
	if m == nil || m[1] != "8443" || m[3] != consoleType {
		t.Fatalf("local record parse = %q", m)
	}
}

// An extract killed part way (the root step interrupted while it lists the labels) leaves its
// file in the helper's directory, which systemd keeps while it restarts the unit, and semodule
// refuses to extract over an existing file («base is already extracted with extension cil»,
// measured on the Server image). The next listing still reads the store.
func TestAListingAfterAnInterruptedExtractReadsTheStore(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(t.TempDir(), "semodule")
	// The distribution's semodule as measured: it writes NAME.cil in its working directory and
	// refuses when that file exists.
	script := `#!/bin/sh
for a; do case $a in --extract=*) name=${a#--extract=};; esac; done
if [ -e "$name.cil" ]; then echo "semodule: $name is already extracted with extension cil." >&2; exit 1; fi
echo '(portcon tcp 9443 (system_u object_r pki_ca_port_t ((s0) (s0))))' > "$name.cil"
`
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "base.cil"), []byte("(portcon tcp 94"), 0o600); err != nil {
		t.Fatal(err)
	}
	savedSemodule, savedDir := semodule, workDir
	semodule, workDir = fake, dir
	defer func() { semodule, workDir = savedSemodule, savedDir }()
	text, err := extract("base", "")
	if err != nil {
		t.Fatalf("a leftover of an interrupted extract refuses the listing: %v", err)
	}
	if !strings.Contains(text, "pki_ca_port_t") {
		t.Fatalf("the extract read %q, not the store's module", text)
	}
	if _, err := os.Stat(filepath.Join(dir, "base.cil")); !os.IsNotExist(err) {
		t.Fatalf("the extract left its file behind: %v", err)
	}
}

// fakeStore is a policy store behind a fake semodule: the helper's module is the file module (its
// CIL), absent when there is no such file; fail-list and fail-extract make those calls fail as a
// transient libsemanage error does; calls records every call.
type fakeStore struct{ dir string }

func newFakeStore(t *testing.T, ports ...int) fakeStore {
	t.Helper()
	s := fakeStore{dir: t.TempDir()}
	script := `#!/bin/sh
S=` + s.dir + `
echo "$*" >> "$S/calls"
case "$*" in
*-lfull*)
  if [ -e "$S/fail-list" ]; then echo "libsemanage: could not read the store" >&2; exit 1; fi
  echo "100 base                          pp"
  if [ -e "$S/module" ]; then echo "400 olivares_console_port          cil"; fi ;;
*--extract=*)
  if [ -e "$S/fail-extract" ]; then echo "libsemanage: transient failure" >&2; exit 1; fi
  for a; do case $a in --extract=*) name=${a#--extract=};; esac; done
  if [ "$name" = olivares_console_port ]; then cp "$S/module" "$name.cil" || exit 1
  else echo '(portcon tcp 9443 (system_u object_r pki_ca_port_t ((s0) (s0))))' > "$name.cil"; fi ;;
*" -i "*) for a; do f=$a; done; cp "$f" "$S/module" ;;
*" -r "*) rm "$S/module" ;;
esac
`
	if err := os.WriteFile(filepath.Join(s.dir, "semodule"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if len(ports) > 0 {
		set := map[int]bool{}
		for _, p := range ports {
			set[p] = true
		}
		s.write(t, moduleText(set))
	}
	work := t.TempDir()
	savedSemodule, savedDir := semodule, workDir
	semodule, workDir = filepath.Join(s.dir, "semodule"), work
	t.Cleanup(func() { semodule, workDir = savedSemodule, savedDir })
	return s
}

func (s fakeStore) write(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "module"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s fakeStore) set(t *testing.T, flag string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, flag), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s fakeStore) module() string {
	b, err := os.ReadFile(filepath.Join(s.dir, "module"))
	if err != nil {
		return ""
	}
	return string(b)
}

func (s fakeStore) changed() bool {
	b, _ := os.ReadFile(filepath.Join(s.dir, "calls"))
	return strings.Contains(string(b), " -i ") || strings.Contains(string(b), " -r ")
}

func consoleOp(op string, port string) []string {
	return []string{"port", op, "-t", consoleType, "-p", "tcp", port}
}

// A store the helper cannot read is never taken for one without the console's labels: a transient
// extract or listing failure refuses the change, -d included, and every console label stays.
// Taking it for an empty module made «port -a NEW» install a module of NEW alone, dropping the
// label of the port in force mid-change, and «port -d» report a release that never happened.
func TestAStoreThatCannotBeReadRefusesTheChangeAndKeepsEveryLabel(t *testing.T) {
	for _, fail := range []string{"fail-extract", "fail-list"} {
		for _, args := range [][]string{consoleOp("-a", "9700"), consoleOp("-d", "9556"), {"port", "-l"}} {
			t.Run(fail+" "+strings.Join(args, " "), func(t *testing.T) {
				s := newFakeStore(t, 9556, 9600)
				before := s.module()
				s.set(t, fail)
				var out bytes.Buffer
				if err := run(args, &out); err == nil {
					t.Fatalf("%v answered success over a store it could not read: %q", args, out.String())
				}
				if s.changed() || s.module() != before {
					t.Fatalf("a refused change touched the console labels: %q, was %q", s.module(), before)
				}
			})
		}
	}
}

// Absence is the store's listing saying so: the first label installs the module, the last release
// removes it, and a release of a port never labeled changes nothing.
func TestAnAbsentModuleIsNoConsoleLabel(t *testing.T) {
	s := newFakeStore(t)
	if err := run(consoleOp("-d", "9701"), io.Discard); err != nil || s.changed() {
		t.Fatalf("releasing a port never labeled: %v, store changed %v", err, s.changed())
	}
	if err := run(consoleOp("-a", "9700"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := s.module(); got != moduleText(map[int]bool{9700: true}) {
		t.Fatalf("module after the first label = %q", got)
	}
	if err := run(consoleOp("-a", "9556"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := s.module(); got != moduleText(map[int]bool{9556: true, 9700: true}) {
		t.Fatalf("a second label dropped the first: %q", got)
	}
	for _, p := range []string{"9556", "9700"} {
		if err := run(consoleOp("-d", p), io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(s.dir, "module")); !os.IsNotExist(err) {
		t.Fatalf("the last release left the module: %q", s.module())
	}
}
