// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type p31FailWriter struct{}

func (p31FailWriter) Write(_ []byte) (int, error) {
	return 0, errors.New("write failed")
}

func p31InstallFakeSemodule(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "semodule")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake semodule: %v", err)
	}
	work := t.TempDir()
	savedSemodule, savedWork := semodule, workDir
	semodule, workDir = bin, work
	t.Cleanup(func() { semodule, workDir = savedSemodule, savedWork })
	return work
}

func TestParseBoundaryPortsAndOperationsP31(t *testing.T) {
	op, err := parse([]string{"port", "-l"})
	if err != nil || !op.list || op.add || op.port != 0 {
		t.Fatalf("parse(port -l) = %+v, %v", op, err)
	}

	for _, tc := range []struct {
		flag string
		port string
		want operation
	}{
		{"-a", "1024", operation{add: true, port: 1024}},
		{"-d", "65535", operation{add: false, port: 65535}},
	} {
		got, err := parse([]string{"port", tc.flag, "-t", consoleType, "-p", "tcp", tc.port})
		if err != nil || got != tc.want {
			t.Errorf("parse(%s %s) = %+v, %v; want %+v", tc.flag, tc.port, got, err, tc.want)
		}
	}

	for _, bad := range [][]string{
		{"port", "-a", "-t", consoleType, "-p", "tcp", "1023"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "0"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "-1"},
		{"port", "-a", "-t", consoleType, "-p", "tcp", "+9556"},
		{"port", "-a", "-x", consoleType, "-p", "tcp", "9556"},
		{"port", "-a", "-t", consoleType, "-q", "tcp", "9556"},
	} {
		if _, err := parse(bad); err == nil {
			t.Errorf("parse(%q) succeeded, want error", bad)
		}
	}
}

func TestParseCILAndWriteListingGroupingAndSortingP31(t *testing.T) {
	text := `
(portcon tcp 9556 (system_u object_r olivares_console_port_t ((s0) (s0))))
(portcon tcp (9600 9602) (system_u object_r olivares_console_port_t ((s0) (s0))))
(portcon tcp 80 http_port_t)
`
	recs := parseCIL(text)
	if len(recs) != 3 {
		t.Fatalf("parseCIL returned %d records, want 3: %+v", len(recs), recs)
	}

	var out bytes.Buffer
	if err := writeListing(&out, recs); err != nil {
		t.Fatalf("writeListing: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("writeListing produced %d lines, want 2:\n%s", len(lines), out.String())
	}
	if !strings.HasPrefix(lines[0], "http_port_t") || !strings.Contains(lines[0], "80") {
		t.Errorf("first sorted line = %q, want http_port_t 80", lines[0])
	}
	if !strings.HasPrefix(lines[1], consoleType) || !strings.Contains(lines[1], "9556, 9600-9602") {
		t.Errorf("second sorted line = %q, want %s with 9556, 9600-9602", lines[1], consoleType)
	}

	if err := writeListing(p31FailWriter{}, recs); err == nil {
		t.Fatal("writeListing with failing writer returned nil, want error")
	}
}

func TestModulePortsRejectsForeignOrRangeRecordsP31(t *testing.T) {
	cases := []struct {
		name string
		cil  string
	}{
		{"foreign type", "(portcon tcp 9556 (system_u object_r http_port_t ((s0) (s0))))"},
		{"port range", "(portcon tcp (9500 9505) (system_u object_r olivares_console_port_t ((s0) (s0))))"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			script := "#!/bin/sh\n" +
				"case \"$*\" in\n" +
				"*-lfull*) echo '400 olivares_console_port cil' ;;\n" +
				"*--extract=*) echo '" + tc.cil + "' > olivares_console_port.cil ;;\n" +
				"esac\n"
			p31InstallFakeSemodule(t, script)

			if _, _, err := modulePorts(); err == nil || !strings.Contains(err.Error(), "holds a record this helper does not write") {
				t.Fatalf("modulePorts() err = %v, want refusal for %s", err, tc.name)
			}
		})
	}
}

func TestInstallModuleFailurePropagatesErrorP31(t *testing.T) {
	work := p31InstallFakeSemodule(t, "#!/bin/sh\necho 'policy store locked' >&2\nexit 1\n")

	err := installModule(map[int]bool{9556: true}, false)
	if err == nil || !strings.Contains(err.Error(), "semodule refused the console port module") || !strings.Contains(err.Error(), "policy store locked") {
		t.Fatalf("installModule(add) err = %v, want semodule refusal", err)
	}
	if _, statErr := os.Stat(filepath.Join(work, module+".cil")); !os.IsNotExist(statErr) {
		t.Fatalf("temporary cil file was left behind: %v", statErr)
	}

	err = installModule(map[int]bool{}, true)
	if err == nil || !strings.Contains(err.Error(), "semodule refused the console port module") {
		t.Fatalf("installModule(remove) err = %v, want semodule refusal", err)
	}
}

func TestRunListIncludesBaseAndOwnModuleP31(t *testing.T) {
	script := `#!/bin/sh
case "$*" in
*-lfull*)
  echo "100 base pp"
  echo "400 olivares_console_port cil" ;;
*--extract=base*)
  echo '(portcon tcp 9443 (system_u object_r pki_ca_port_t ((s0) (s0))))' > base.cil ;;
*--extract=olivares_console_port*)
  echo '(portcon tcp 9556 (system_u object_r olivares_console_port_t ((s0) (s0))))' > olivares_console_port.cil ;;
esac
`
	p31InstallFakeSemodule(t, script)

	var out bytes.Buffer
	if err := run([]string{"port", "-l"}, &out); err != nil {
		t.Fatalf("run(port -l): %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "pki_ca_port_t") || !strings.Contains(got, "9443") {
		t.Errorf("listing missing base record:\n%s", got)
	}
	if !strings.Contains(got, consoleType) || !strings.Contains(got, "9556") {
		t.Errorf("listing missing own module record:\n%s", got)
	}
}
