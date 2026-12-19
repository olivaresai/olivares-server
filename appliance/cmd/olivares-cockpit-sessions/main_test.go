// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"
	"github.com/olivaresai/olivares/appliance/layer/helpers/invocation"
	"github.com/olivaresai/olivares/appliance/layer/hostsessions"
)

type fakeKernel struct {
	pid        int
	uid        uint32
	account    string
	cgroup     string
	stat       string
	peerErr    error
	pidfdErr   error
	pidOf      int
	pidOfErr   error
	cgroupErr  error
	statErr    error
	accountErr error
	aliveErr   error
}

func engineKernel() fakeKernel {
	return fakeKernel{
		pid:     4200,
		uid:     985,
		account: "olivares",
		cgroup:  "0::/system.slice/olivares.service\n",
		stat:    "4200 (olivares) S 1 4200 4200 0 -1",
		pidOf:   4200,
	}
}

func (k fakeKernel) PeerCred(int) (int, uint32, error) {
	if k.peerErr != nil {
		return 0, 0, k.peerErr
	}
	return k.pid, k.uid, nil
}

func (k fakeKernel) PeerPidfd(int) (int, error) {
	if k.pidfdErr != nil {
		return -1, k.pidfdErr
	}
	return 99, nil
}

func (k fakeKernel) PidOf(int) (int, error) {
	if k.pidOfErr != nil {
		return 0, k.pidOfErr
	}
	return k.pidOf, nil
}

func (k fakeKernel) Cgroup(int) (string, error) {
	if k.cgroupErr != nil {
		return "", k.cgroupErr
	}
	return k.cgroup, nil
}

func (k fakeKernel) Stat(int) (string, error) {
	if k.statErr != nil {
		return "", k.statErr
	}
	return k.stat, nil
}

func (k fakeKernel) AccountOf(uint32) (string, error) {
	if k.accountErr != nil {
		return "", k.accountErr
	}
	return k.account, nil
}

func (k fakeKernel) Alive(int) error { return k.aliveErr }
func (k fakeKernel) Close(int)       {}

func testCursor(seq int) string {
	return fmt.Sprintf("s=0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e;i=%x;b=9f8e7d6c5b4a39281706f5e4d3c2b1a0;m=1a2b3c;t=63f1a2b3c4d5e;x=5e4d3c2b1a09f8e7", seq)
}

func testCockpitEntry(seq int, auditType, typeName, op, acct, addr string) string {
	const grantors = "grantors=pam_selinux,pam_loginuid,pam_unix,pam_systemd"
	msg := fmt.Sprintf("op=%s %s acct=%q exe=%q hostname=%s addr=%s terminal=? res=success",
		op, grantors, acct, hostsessions.CockpitSession, addr, addr)
	line, _ := json.Marshal(map[string]string{
		"__CURSOR":              testCursor(seq),
		"__REALTIME_TIMESTAMP":  "1763112345678901",
		"__MONOTONIC_TIMESTAMP": "1715004",
		"_BOOT_ID":              "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
		"_TRANSPORT":            "audit",
		"_AUDIT_TYPE":           auditType,
		"MESSAGE":               typeName + " pid=2345 uid=0 auid=1000 ses=4 subj=system_u:system_r:cockpit_session_t:s0 msg='" + msg + "'",
	})
	return string(line)
}

func TestHelperCLIArgs(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{
			name:     "help flag prints usage and exits done",
			args:     []string{"--help"},
			wantCode: invocation.ExitDone,
			wantOut:  helperschema.Usage,
		},
		{
			name:     "short help flag refused as unsupported argument",
			args:     []string{"-h"},
			wantCode: invocation.ExitFailure,
		},
		{
			name:     "positional subcommand refused",
			args:     []string{"read"},
			wantCode: invocation.ExitFailure,
		},
		{
			name:     "unknown flag refused",
			args:     []string{"--after", testCursor(1)},
			wantCode: invocation.ExitFailure,
		},
		{
			name:     "path traversal argument refused",
			args:     []string{"../etc/shadow"},
			wantCode: invocation.ExitFailure,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			cmd := func(context.Context, []string) (io.ReadCloser, func() error, error) {
				called = true
				return nil, nil, errors.New("unexpected command call")
			}
			var out, logBuf bytes.Buffer
			code := invocation.Serve(context.Background(), helper(cmd), engineKernel(), tc.args, 0, strings.NewReader(`{"op":"read"}`), &out, &logBuf)
			if code != tc.wantCode {
				t.Fatalf("Serve(%q) = %d, want %d (log: %q)", tc.args, code, tc.wantCode, logBuf.String())
			}
			if called {
				t.Fatalf("Serve(%q) invoked journalctl command unexpectedly", tc.args)
			}
			if tc.wantOut != "" && out.String() != tc.wantOut {
				t.Fatalf("stdout = %q, want %q", out.String(), tc.wantOut)
			}
		})
	}
}

func TestHelperAdmissionBoundary(t *testing.T) {
	tests := []struct {
		name     string
		kernel   fakeKernel
		wantCode int
		wantRes  string
		wantErrC string
	}{
		{
			name: "stdin not a socket fails closed",
			kernel: func() fakeKernel {
				k := engineKernel()
				k.peerErr = errors.New("not a socket")
				return k
			}(),
			wantCode: invocation.ExitFailure,
		},
		{
			name: "root in olivares unit refused",
			kernel: func() fakeKernel {
				k := engineKernel()
				k.uid = 0
				k.account = "root"
				return k
			}(),
			wantCode: invocation.ExitRefused,
			wantRes:  helperschema.ResultRefused,
			wantErrC: helperschema.CodeNotAdmitted,
		},
		{
			name: "olivares account in wrong unit refused",
			kernel: func() fakeKernel {
				k := engineKernel()
				k.cgroup = "0::/system.slice/sshd.service\n"
				return k
			}(),
			wantCode: invocation.ExitRefused,
			wantRes:  helperschema.ResultRefused,
			wantErrC: helperschema.CodeNotAdmitted,
		},
		{
			name: "olivares account with controlling terminal refused",
			kernel: func() fakeKernel {
				k := engineKernel()
				k.stat = "4200 (olivares) S 1 4200 4200 1025 -1"
				return k
			}(),
			wantCode: invocation.ExitRefused,
			wantRes:  helperschema.ResultRefused,
			wantErrC: helperschema.CodeNotAdmitted,
		},
		{
			name: "unattested peer without pidfd refused",
			kernel: func() fakeKernel {
				k := engineKernel()
				k.pidfdErr = errors.New("SO_PEERPIDFD unsupported")
				return k
			}(),
			wantCode: invocation.ExitRefused,
			wantRes:  helperschema.ResultRefused,
			wantErrC: helperschema.CodeNotAdmitted,
		},
		{
			name: "recycled pid mismatch refused",
			kernel: func() fakeKernel {
				k := engineKernel()
				k.pidOf = 9999
				return k
			}(),
			wantCode: invocation.ExitRefused,
			wantRes:  helperschema.ResultRefused,
			wantErrC: helperschema.CodeNotAdmitted,
		},
		{
			name: "exited peer process refused",
			kernel: func() fakeKernel {
				k := engineKernel()
				k.aliveErr = errors.New("process exited")
				return k
			}(),
			wantCode: invocation.ExitRefused,
			wantRes:  helperschema.ResultRefused,
			wantErrC: helperschema.CodeNotAdmitted,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			cmd := func(context.Context, []string) (io.ReadCloser, func() error, error) {
				called = true
				return nil, nil, errors.New("unexpected command call")
			}
			var out, logBuf bytes.Buffer
			code := invocation.Serve(context.Background(), helper(cmd), tc.kernel, nil, 0, strings.NewReader(`{"op":"read"}`), &out, &logBuf)
			if code != tc.wantCode {
				t.Fatalf("Serve() = %d, want %d (out: %q, log: %q)", code, tc.wantCode, out.String(), logBuf.String())
			}
			if called {
				t.Fatal("command was invoked despite admission failure")
			}
			if tc.wantRes != "" {
				var resp helperschema.Response
				if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
					t.Fatalf("unmarshal response %q: %v", out.String(), err)
				}
				if resp.Result != tc.wantRes || resp.Code != tc.wantErrC {
					t.Fatalf("response = %+v, want result=%q code=%q", resp, tc.wantRes, tc.wantErrC)
				}
			}
		})
	}
}

func TestHelperInputValidationRefusals(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "empty body", input: ""},
		{name: "malformed json", input: "{not-json"},
		{name: "missing op", input: `{}`},
		{name: "unknown op", input: `{"op":"write"}`},
		{name: "unknown extra field", input: `{"op":"read","unit":"sshd.service"}`},
		{name: "case variant key", input: `{"OP":"read"}`},
		{name: "null value", input: `{"op":"read","after":null}`},
		{name: "flag injection in cursor", input: `{"op":"read","after":"--file=/etc/shadow"}`},
		{name: "path traversal in cursor", input: `{"op":"read","after":"../../var/log/journal"}`},
		{name: "shell metacharacters in cursor", input: `{"op":"read","after":"s=0;id"}`},
		{name: "second trailing document", input: `{"op":"read"}{"op":"read"}`},
		{name: "oversized document", input: `{"op":"read","after":"` + strings.Repeat("a", helperschema.MaxDocument) + `"}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			cmd := func(context.Context, []string) (io.ReadCloser, func() error, error) {
				called = true
				return nil, nil, errors.New("unexpected command call")
			}
			var out, logBuf bytes.Buffer
			code := invocation.Serve(context.Background(), helper(cmd), engineKernel(), nil, 0, strings.NewReader(tc.input), &out, &logBuf)
			if code != invocation.ExitRefused {
				t.Fatalf("Serve(%q) = %d, want %d (out: %q, log: %q)", tc.name, code, invocation.ExitRefused, out.String(), logBuf.String())
			}
			if called {
				t.Fatalf("command was invoked for invalid input %q", tc.name)
			}
			var resp helperschema.Response
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("unmarshal response %q: %v", out.String(), err)
			}
			if resp.Result != helperschema.ResultRefused || resp.Code != helperschema.CodeInputRefused {
				t.Fatalf("response = %+v, want result=%q code=%q", resp, helperschema.ResultRefused, helperschema.CodeInputRefused)
			}
		})
	}
}

func TestHelperReadHappyPathAndErrors(t *testing.T) {
	openLine := testCockpitEntry(1, "1105", "USER_START", "PAM:session_open", "admin", "192.0.2.10")
	closeLine := testCockpitEntry(2, "1106", "USER_END", "PAM:session_close", "admin", "192.0.2.10")

	t.Run("reads events without cursor", func(t *testing.T) {
		var gotArgv []string
		cmd := func(_ context.Context, argv []string) (io.ReadCloser, func() error, error) {
			gotArgv = slices.Clone(argv)
			return io.NopCloser(strings.NewReader(openLine + "\n" + closeLine + "\n")), func() error { return nil }, nil
		}
		var out, logBuf bytes.Buffer
		code := invocation.Serve(context.Background(), helper(cmd), engineKernel(), nil, 0, strings.NewReader(`{"op":"read"}`), &out, &logBuf)
		if code != invocation.ExitDone {
			t.Fatalf("Serve() = %d, want %d (out: %q, log: %q)", code, invocation.ExitDone, out.String(), logBuf.String())
		}
		if !slices.Equal(gotArgv, hostsessions.Args("")) {
			t.Fatalf("argv = %q, want %q", gotArgv, hostsessions.Args(""))
		}
		var resp helperschema.Response
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if resp.Result != helperschema.ResultAnswered {
			t.Fatalf("result = %q, want %q", resp.Result, helperschema.ResultAnswered)
		}
		var page hostsessions.Page
		if err := json.Unmarshal(resp.Sessions, &page); err != nil {
			t.Fatalf("unmarshal sessions page: %v", err)
		}
		if len(page.Events) != 2 || page.Events[0].Kind != hostsessions.KindOpened || page.Events[1].Kind != hostsessions.KindClosed {
			t.Fatalf("page.Events = %+v, want opened then closed", page.Events)
		}
		if page.Cursor != testCursor(2) || page.More {
			t.Fatalf("page cursor/more = %q/%t, want %q/false", page.Cursor, page.More, testCursor(2))
		}
	})

	t.Run("passes validated after cursor to journalctl", func(t *testing.T) {
		after := testCursor(10)
		var gotArgv []string
		cmd := func(_ context.Context, argv []string) (io.ReadCloser, func() error, error) {
			gotArgv = slices.Clone(argv)
			return io.NopCloser(strings.NewReader("")), func() error { return nil }, nil
		}
		req := fmt.Sprintf(`{"op":"read","after":%q}`, after)
		var out, logBuf bytes.Buffer
		code := invocation.Serve(context.Background(), helper(cmd), engineKernel(), nil, 0, strings.NewReader(req), &out, &logBuf)
		if code != invocation.ExitDone {
			t.Fatalf("Serve() = %d, want %d (out: %q, log: %q)", code, invocation.ExitDone, out.String(), logBuf.String())
		}
		if !slices.Equal(gotArgv, hostsessions.Args(after)) {
			t.Fatalf("argv = %q, want %q", gotArgv, hostsessions.Args(after))
		}
	})

	t.Run("journalctl failure returns effect_failed without leaking internal error", func(t *testing.T) {
		cmd := func(context.Context, []string) (io.ReadCloser, func() error, error) {
			return nil, nil, errors.New("secret-internal-path:/var/log/journal/abc")
		}
		var out, logBuf bytes.Buffer
		code := invocation.Serve(context.Background(), helper(cmd), engineKernel(), nil, 0, strings.NewReader(`{"op":"read"}`), &out, &logBuf)
		if code != invocation.ExitFailure {
			t.Fatalf("Serve() = %d, want %d", code, invocation.ExitFailure)
		}
		var resp helperschema.Response
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if resp.Result != helperschema.ResultFailed || resp.Code != helperschema.CodeEffectFailed {
			t.Fatalf("response = %+v, want failed/effect_failed", resp)
		}
		if resp.Detail != "the system journal could not be read" {
			t.Fatalf("detail = %q, want fixed generic message", resp.Detail)
		}
		if strings.Contains(out.String(), "secret-internal-path") {
			t.Fatalf("response leaked internal error: %q", out.String())
		}
	})
}

func TestRunIsolatesEnvironmentAndStreams(t *testing.T) {
	t.Setenv("OLIVARES_TEST_SECRET", "must-not-leak")
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-journalctl")
	body := `#!/bin/sh
echo "stderr-noise" >&2
printf 'arg1=%s\n' "$1"
printf 'secret=%s\n' "${OLIVARES_TEST_SECRET:-}"
printf 'cmdline_set=%s\n' "${SYSTEMD_PROC_CMDLINE+yes}"
printf 'cmdline_val=%s\n' "${SYSTEMD_PROC_CMDLINE:-}"
stdin_data=$(cat)
printf 'stdin_len=%d\n' "${#stdin_data}"
`
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}

	out, wait, err := run(context.Background(), []string{script, "probe"})
	if err != nil {
		t.Fatalf("run() start error: %v", err)
	}
	data, readErr := io.ReadAll(out)
	waitErr := wait()
	if readErr != nil || waitErr != nil {
		t.Fatalf("readErr=%v waitErr=%v", readErr, waitErr)
	}
	got := string(data)
	for _, want := range []string{
		"arg1=probe\n",
		"secret=\n",
		"cmdline_set=yes\n",
		"cmdline_val=\n",
		"stdin_len=0\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("stdout missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "stderr-noise") {
		t.Errorf("stderr leaked into stdout: %q", got)
	}
}

func TestRunErrorPaths(t *testing.T) {
	t.Run("missing binary returns start error", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		if _, _, err := run(context.Background(), []string{missing}); err == nil {
			t.Fatal("run(missing) = nil, want error")
		}
	})

	t.Run("non-zero exit returns wait error", func(t *testing.T) {
		script := filepath.Join(t.TempDir(), "fail-cmd")
		if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 3\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		out, wait, err := run(context.Background(), []string{script})
		if err != nil {
			t.Fatalf("run() start error: %v", err)
		}
		_, _ = io.ReadAll(out)
		if err := wait(); err == nil {
			t.Fatal("wait() = nil for exit 3, want error")
		}
	})

	t.Run("canceled context fails start", func(t *testing.T) {
		script := filepath.Join(t.TempDir(), "noop-cmd")
		if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := run(ctx, []string{script}); err == nil {
			t.Fatal("run(canceled) = nil, want error")
		}
	})
}
