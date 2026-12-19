// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/base"
)

func TestProgramsAllowlistIsClosed(t *testing.T) {
	want := []string{"/usr/sbin/useradd", "/usr/sbin/chpasswd", "/usr/sbin/userdel"}
	if len(programs) != len(want) {
		t.Fatalf("programs has %d entries (%v), want exactly %d", len(programs), programs, len(want))
	}
	for _, path := range want {
		if !programs[path] {
			t.Errorf("programs missing %q", path)
		}
	}
}

func TestRunRefusesDisallowedPrograms(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{name: "empty path", path: ""},
		{name: "bare useradd", path: "useradd"},
		{name: "bare chpasswd", path: "chpasswd"},
		{name: "bare userdel", path: "userdel"},
		{name: "shell binary", path: "/bin/sh"},
		{name: "non-allowlisted account tool", path: "/usr/sbin/usermod"},
		{name: "usr bin passwd", path: "/usr/bin/passwd"},
		{name: "dot-dot traversal from usr sbin", path: "/usr/sbin/../bin/sh"},
		{name: "dot segment in allowlisted path", path: "/usr/sbin/./useradd"},
		{name: "relative traversal", path: "../usr/sbin/useradd"},
		{name: "tmp shadow binary", path: "/tmp/useradd"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := run(context.Background(), tc.path, []string{"--help"}, nil)
			if err == nil {
				t.Fatalf("run(%q) = nil, want refusal", tc.path)
			}
			if !strings.Contains(err.Error(), "is not on the helper's list") {
				t.Fatalf("run(%q) error = %q, want allowlist refusal", tc.path, err.Error())
			}
		})
	}
}

func allowTempProgram(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	programs[path] = true
	t.Cleanup(func() { delete(programs, path) })
	return path
}

func TestRunExecutesWithFixedEnvironmentAndStdin(t *testing.T) {
	t.Setenv("OLIVARES_TEST_SECRET", "must-not-leak")
	outFile := filepath.Join(t.TempDir(), "captured")
	script := fmt.Sprintf(`#!/bin/sh
{
  printf 'PATH=%%s\n' "$PATH"
  printf 'LC_ALL=%%s\n' "$LC_ALL"
  printf 'SECRET=%%s\n' "${OLIVARES_TEST_SECRET:-}"
  printf 'ARGS=%%s\n' "$*"
  printf 'STDIN=%%s\n' "$(cat)"
} > %q
`, outFile)
	tool := allowTempProgram(t, script)

	if err := run(context.Background(), tool, []string{"--encrypted"}, []byte("admin:$6$hash\n")); err != nil {
		t.Fatalf("run() = %v, want nil", err)
	}
	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	for _, want := range []string{
		"PATH=/usr/sbin:/usr/bin\n",
		"LC_ALL=C\n",
		"SECRET=\n",
		"ARGS=--encrypted\n",
		"STDIN=admin:$6$hash\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("captured output missing %q:\n%s", want, got)
		}
	}
}

func TestRunErrorHandlingAndSecretRedaction(t *testing.T) {
	t.Run("withholds stderr when stdin is provided", func(t *testing.T) {
		tool := allowTempProgram(t, "#!/bin/sh\necho 'admin:$6$supersecrethash: bad line' >&2\nexit 1\n")
		err := run(context.Background(), tool, []string{"--encrypted"}, []byte("admin:$6$supersecrethash\n"))
		if err == nil {
			t.Fatal("run() = nil, want error")
		}
		if strings.Contains(err.Error(), "supersecrethash") || strings.Contains(err.Error(), "bad line") {
			t.Fatalf("error leaked stderr when stdin was supplied: %q", err.Error())
		}
	})

	t.Run("includes trimmed and bounded valid UTF-8 stderr when stdin is nil", func(t *testing.T) {
		// Emit invalid UTF-8 bytes and >512 bytes of stderr.
		tool := allowTempProgram(t, "#!/bin/sh\n{ printf '  err-prefix-\\377-'; printf '%600s' '' | tr ' ' 'x'; printf '  \\n'; } >&2\nexit 1\n")
		err := run(context.Background(), tool, nil, nil)
		if err == nil {
			t.Fatal("run() = nil, want error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "err-prefix-?-") {
			t.Fatalf("error did not sanitize invalid UTF-8 in stderr: %q", msg)
		}
		_, after, ok := strings.Cut(msg, ": ")
		if !ok {
			t.Fatalf("expected wrapped stderr in %q", msg)
		}
		if len(after) > 512 {
			t.Fatalf("stderr detail length = %d, want <= 512", len(after))
		}
	})

	t.Run("canceled context fails before execution", func(t *testing.T) {
		tool := allowTempProgram(t, "#!/bin/sh\nexit 0\n")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := run(ctx, tool, nil, nil); err == nil {
			t.Fatal("run(canceled) = nil, want error")
		}
	})
}

func TestExecuteExitCodeAndOutputContracts(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		applyErr   error
		wantCode   int
		wantStderr string
		wantCalled bool
	}{
		{
			name:       "extra argument prints usage and exits 1",
			args:       []string{"--help"},
			wantCode:   1,
			wantStderr: "usage: olivares-host-admin\n",
			wantCalled: false,
		},
		{
			name:       "multiple extra arguments print usage and exit 1",
			args:       []string{"admin", "extra"},
			wantCode:   1,
			wantStderr: "usage: olivares-host-admin\n",
			wantCalled: false,
		},
		{
			name:       "success exits 0 with empty stderr",
			args:       nil,
			applyErr:   nil,
			wantCode:   0,
			wantStderr: "",
			wantCalled: true,
		},
		{
			name:       "refusal exits 2 with empty stderr",
			args:       nil,
			applyErr:   fmt.Errorf("%w: wheel already occupied", base.ErrHostAdminRefused),
			wantCode:   2,
			wantStderr: "",
			wantCalled: true,
		},
		{
			name:       "unexpected failure prints prefixed error and exits 1",
			args:       nil,
			applyErr:   errors.New("useradd: exit status 9"),
			wantCode:   1,
			wantStderr: "olivares-host-admin: useradd: exit status 9\n",
			wantCalled: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			var stderr bytes.Buffer
			code := execute(context.Background(), tc.args, func(context.Context) error {
				called = true
				return tc.applyErr
			}, &stderr)
			if code != tc.wantCode {
				t.Fatalf("execute() = %d, want %d", code, tc.wantCode)
			}
			if called != tc.wantCalled {
				t.Fatalf("apply called = %t, want %t", called, tc.wantCalled)
			}
			if stderr.String() != tc.wantStderr {
				t.Fatalf("stderr = %q, want %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestExecuteWithHostAdminNoRequestRefusesCleanly(t *testing.T) {
	var out, stderr bytes.Buffer
	code := execute(context.Background(), nil, func(ctx context.Context) error {
		return base.HostAdmin{
			Host: base.Host{Root: t.TempDir()},
			Run:  run,
			Out:  &out,
		}.Apply(ctx)
	}, &stderr)
	if code != 2 {
		t.Fatalf("execute() with empty root = %d, want 2 (out: %q, stderr: %q)", code, out.String(), stderr.String())
	}
	if !strings.Contains(out.String(), "olivares-host-admin: refused: no request") {
		t.Fatalf("stdout = %q, want no-request refusal line", out.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q, want empty on refusal", stderr.String())
	}
}
