// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func p31RegisterProgram(t *testing.T, scriptBody string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-tool")
	if err := os.WriteFile(path, []byte(scriptBody), 0o700); err != nil {
		t.Fatalf("write fake tool: %v", err)
	}
	programs[path] = true
	t.Cleanup(func() { delete(programs, path) })
	return path
}

func TestProgramsClosedAllowlistP31(t *testing.T) {
	want := []string{"/usr/sbin/useradd", "/usr/sbin/chpasswd", "/usr/sbin/userdel"}
	if len(programs) != len(want) {
		t.Fatalf("programs has %d entries, want %d", len(programs), len(want))
	}
	for _, p := range want {
		if !programs[p] {
			t.Errorf("expected %q in programs allowlist", p)
		}
	}
	for _, disallowed := range []string{"/bin/sh", "/usr/bin/passwd", "/usr/sbin/usermod", ""} {
		if programs[disallowed] {
			t.Errorf("unexpected %q in programs allowlist", disallowed)
		}
	}
}

func TestRunRejectsDisallowedProgramsP31(t *testing.T) {
	for _, path := range []string{"/bin/sh", "/usr/bin/env", "/usr/sbin/usermod", ""} {
		err := run(context.Background(), path, []string{"--version"}, nil)
		if err == nil {
			t.Fatalf("run(%q) succeeded, want refusal", path)
		}
		if !strings.Contains(err.Error(), "not on the helper's list") {
			t.Fatalf("run(%q) error = %q, want allowlist refusal", path, err.Error())
		}
	}
}

func TestRunWithStdinWithholdsStderrOnFailureP31(t *testing.T) {
	sentinel := "TOP-SECRET-HASH-LEAK-P31"
	tool := p31RegisterProgram(t, "#!/bin/sh\necho '"+sentinel+"' >&2\nexit 1\n")

	err := run(context.Background(), tool, nil, []byte("admin:$6$fakehash\n"))
	if err == nil {
		t.Fatal("expected error from failing tool")
	}
	if strings.Contains(err.Error(), sentinel) {
		t.Fatalf("stderr leaked into error when stdin was supplied: %q", err.Error())
	}
}

func TestRunWithoutStdinIncludesAndTruncatesStderrP31(t *testing.T) {
	longText := strings.Repeat("x", 600)
	tool := p31RegisterProgram(t, "#!/bin/sh\nprintf '%s\\377tail\\n' '"+longText+"' >&2\nexit 1\n")

	err := run(context.Background(), tool, []string{"-m", "admin"}, nil)
	if err == nil {
		t.Fatal("expected error from failing tool")
	}
	msg := err.Error()
	if !utf8.ValidString(msg) {
		t.Fatalf("error string is not valid UTF-8: %q", msg)
	}
	if !strings.Contains(msg, strings.Repeat("x", 100)) {
		t.Fatalf("expected stderr excerpt in error: %q", msg)
	}
	if strings.Contains(msg, "tail") {
		t.Fatalf("expected stderr to be truncated at 512 bytes, got: %q", msg)
	}
}

func TestRunSucceedsWithFixedEnvironmentP31(t *testing.T) {
	tool := p31RegisterProgram(t, "#!/bin/sh\n[ \"$LC_ALL\" = \"C\" ] && [ \"$PATH\" = \"/usr/sbin:/usr/bin\" ]\n")

	if err := run(context.Background(), tool, []string{"arg1"}, nil); err != nil {
		t.Fatalf("run failed for allowed tool with fixed env: %v", err)
	}
}
