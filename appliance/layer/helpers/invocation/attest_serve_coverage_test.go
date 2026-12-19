// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package invocation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"
)

type covKernel struct {
	pid         int
	uid         uint32
	peerCredErr error
	account     string
	accountErr  error
	pidfd       int
	pidfdErr    error
	pidOf       int
	pidOfErr    error
	cgroup      string
	cgroupErr   error
	stat        string
	statErr     error
	aliveErr    error
	closed      int
}

func covValidKernel() *covKernel {
	return &covKernel{
		pid:     700,
		uid:     990,
		account: "olivares",
		pidfd:   55,
		pidOf:   700,
		cgroup:  "0::/system.slice/olivares.service\n",
		stat:    "700 (olivares) S 1 700 700 0 700 0 0\n",
	}
}

func (k *covKernel) PeerCred(int) (int, uint32, error) { return k.pid, k.uid, k.peerCredErr }
func (k *covKernel) PeerPidfd(int) (int, error)        { return k.pidfd, k.pidfdErr }
func (k *covKernel) PidOf(int) (int, error)            { return k.pidOf, k.pidOfErr }
func (k *covKernel) Cgroup(int) (string, error)        { return k.cgroup, k.cgroupErr }
func (k *covKernel) Stat(int) (string, error)          { return k.stat, k.statErr }
func (k *covKernel) AccountOf(uint32) (string, error)  { return k.account, k.accountErr }
func (k *covKernel) Alive(int) error                   { return k.aliveErr }
func (k *covKernel) Close(int)                         { k.closed++ }

type covFailReader struct{}

func (covFailReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

type covFailWriter struct{}

func (covFailWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

type covReadRequest struct {
	Op string `json:"op"`
}

func (r covReadRequest) Subcommand() string { return r.Op }
func (r covReadRequest) Operation() string  { return "" }
func (r covReadRequest) Validate() error {
	if r.Op != "read" {
		return &helperschema.InputError{Field: "$.op", Reason: "expected read"}
	}
	return nil
}

func TestTTYOfAndUnitOf_CoverageTable(t *testing.T) {
	t.Run("ttyOf", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			stat   string
			want   string
			wantOK bool
		}{
			{"no controlling terminal", "10 (srv) S 1 10 10 0 10\n", "", true},
			{"tty1 lower bound", "10 (srv) S 1 10 10 1025 10\n", "/dev/tty1", true},
			{"tty63 upper bound", "10 (srv) S 1 10 10 1087 10\n", "/dev/tty63", true},
			{"major 4 minor 0 is not a virtual console", "10 (srv) S 1 10 10 1024 10\n", "device 4:0", true},
			{"major 4 minor 64 serial console", "10 (srv) S 1 10 10 1088 10\n", "device 4:64", true},
			{"extended minor encoding", "10 (srv) S 1 10 10 1083392 10\n", "device 136:256", true},
			{"comm with spaces and closing parens", "10 (a ) b) S 1 10 10 1025 10\n", "/dev/tty1", true},
			{"missing closing paren", "10 (srv S 1 10 10 1025 10\n", "", false},
			{"too few fields after comm", "10 (srv) S 1 10 10\n", "", false},
			{"non-numeric tty_nr", "10 (srv) S 1 10 10 bad 10\n", "", false},
			{"negative tty_nr", "10 (srv) S 1 10 10 -1 10\n", "", false},
			{"overflow tty_nr", "10 (srv) S 1 10 10 4294967296 10\n", "", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, ok := ttyOf(tc.stat)
				if ok != tc.wantOK || got != tc.want {
					t.Fatalf("ttyOf = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
				}
			})
		}
	})

	t.Run("unitOf", func(t *testing.T) {
		longUnit := strings.Repeat("a", 248) + ".service" // 256 bytes > 255
		for _, tc := range []struct {
			name   string
			cgroup string
			want   string
			wantOK bool
		}{
			{"plain service with newline", "0::/system.slice/olivares.service\n", "olivares.service", true},
			{"plain service without newline", "0::/system.slice/olivares.service", "olivares.service", true},
			{"template and escaped characters", `0::/system.slice/foo@bar_1:2\x2d3.service` + "\n", `foo@bar_1:2\x2d3.service`, true},
			{"multiple lines rejected", "0::/system.slice/a.service\n1::/system.slice/b.service\n", "", false},
			{"user slice rejected", "0::/user.slice/olivares.service\n", "", false},
			{"nested cgroup rejected", "0::/system.slice/olivares.service/child\n", "", false},
			{"non-service suffix rejected", "0::/system.slice/olivares.socket\n", "", false},
			{"exceeds 255 bytes rejected", "0::/system.slice/" + longUnit + "\n", "", false},
			{"disallowed character rejected", "0::/system.slice/bad$unit.service\n", "", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got, ok := unitOf(tc.cgroup)
				if ok != tc.wantOK || got != tc.want {
					t.Fatalf("unitOf(%q) = (%q, %v), want (%q, %v)", tc.cgroup, got, ok, tc.want, tc.wantOK)
				}
			})
		}
	})
}

func TestAttest_CoverageKernelFailureMatrix(t *testing.T) {
	t.Run("PeerCred error returns ErrNoPeer", func(t *testing.T) {
		k := covValidKernel()
		k.peerCredErr = errors.New("not a socket")
		if _, err := Attest(k, 3); !errors.Is(err, ErrNoPeer) {
			t.Fatalf("Attest = %v, want ErrNoPeer", err)
		}
		if k.closed != 0 {
			t.Fatalf("Close called %d times, want 0", k.closed)
		}
	})

	t.Run("AccountOf failure still attests unit and TTY with empty account", func(t *testing.T) {
		k := covValidKernel()
		k.accountErr = errors.New("unknown uid")
		peer, err := Attest(k, 3)
		if err != nil {
			t.Fatal(err)
		}
		if !peer.Attested || peer.Account != "" || peer.Unit != "olivares.service" || peer.UID != 990 {
			t.Fatalf("unexpected peer: %+v", peer)
		}
		if k.closed != 1 {
			t.Fatalf("Close called %d times, want 1", k.closed)
		}
	})

	for _, tc := range []struct {
		name       string
		mutate     func(*covKernel)
		wantClosed int
	}{
		{"PeerPidfd error", func(k *covKernel) { k.pidfdErr = errors.New("unsupported") }, 0},
		{"PidOf error", func(k *covKernel) { k.pidOfErr = errors.New("exited") }, 1},
		{"PidOf returns zero", func(k *covKernel) { k.pidOf = 0 }, 1},
		{"PidOf mismatches PeerCred pid", func(k *covKernel) { k.pidOf = k.pid + 1 }, 1},
		{"Cgroup error", func(k *covKernel) { k.cgroupErr = errors.New("enoent") }, 1},
		{"Stat error", func(k *covKernel) { k.statErr = errors.New("enoent") }, 1},
		{"unparseable cgroup", func(k *covKernel) { k.cgroup = "0::/user.slice/x.scope\n" }, 1},
		{"unparseable stat", func(k *covKernel) { k.stat = "broken" }, 1},
		{"Alive error", func(k *covKernel) { k.aliveErr = errors.New("esrch") }, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := covValidKernel()
			tc.mutate(k)
			peer, err := Attest(k, 3)
			if err != nil {
				t.Fatalf("Attest returned unexpected error: %v", err)
			}
			if peer.Attested || peer.Unit != "" || peer.TTY != "" {
				t.Fatalf("expected unattested peer, got %+v", peer)
			}
			if k.closed != tc.wantClosed {
				t.Fatalf("Close called %d times, want %d", k.closed, tc.wantClosed)
			}
		})
	}
}

func TestServeAndAnswer_CoverageExitCodesAndIOFailures(t *testing.T) {
	readHelper := func(resp helperschema.Response) Helper {
		return Helper{
			Name: "sessions",
			Rules: []helperschema.Rule{
				{Subcommand: "read", Mutating: false, Invokers: []helperschema.Invoker{helperschema.Engine}},
			},
			NewRequest: func() helperschema.Request { return &covReadRequest{} },
			Perform: func(context.Context, helperschema.Peer, helperschema.Request) helperschema.Response {
				return resp
			},
		}
	}

	t.Run("--help writes Usage and handles write failure", func(t *testing.T) {
		var out, log bytes.Buffer
		h := readHelper(helperschema.Response{Result: helperschema.ResultAnswered})
		if code := Serve(context.Background(), h, covValidKernel(), []string{"--help"}, 3, strings.NewReader(""), &out, &log); code != ExitDone || out.String() != helperschema.Usage {
			t.Fatalf("--help: code=%d out=%q", code, out.String())
		}
		if code := Serve(context.Background(), h, covValidKernel(), []string{"--help"}, 3, strings.NewReader(""), covFailWriter{}, &log); code != ExitFailure {
			t.Fatalf("--help write failure: code=%d, want %d", code, ExitFailure)
		}
	})

	t.Run("PeerCred failure and input ErrRead return ExitFailure with empty stdout", func(t *testing.T) {
		h := readHelper(helperschema.Response{Result: helperschema.ResultAnswered})

		badK := covValidKernel()
		badK.peerCredErr = errors.New("not a socket")
		var out, log bytes.Buffer
		if code := Serve(context.Background(), h, badK, nil, 3, strings.NewReader(`{"op":"read"}`), &out, &log); code != ExitFailure || out.Len() != 0 || !strings.Contains(log.String(), "not a connection") {
			t.Fatalf("PeerCred error: code=%d out=%q log=%q", code, out.String(), log.String())
		}

		out.Reset()
		log.Reset()
		if code := Serve(context.Background(), h, covValidKernel(), nil, 3, covFailReader{}, &out, &log); code != ExitFailure || out.Len() != 0 {
			t.Fatalf("ErrRead: code=%d out=%q log=%q", code, out.String(), log.String())
		}
	})

	t.Run("non-mutating subcommand succeeds even when guest proof is false", func(t *testing.T) {
		h := readHelper(helperschema.Response{Result: helperschema.ResultAnswered, Detail: "ok"})
		var out, log bytes.Buffer
		code := serve(context.Background(), h, covValidKernel(), false, nil, 3, strings.NewReader(`{"op":"read"}`), &out, &log)
		if code != ExitDone {
			t.Fatalf("non-mutating serve with proven=false: code=%d out=%q log=%q", code, out.String(), log.String())
		}
		var resp helperschema.Response
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Result != helperschema.ResultAnswered {
			t.Fatalf("response = (%+v, %v)", resp, err)
		}
	})

	t.Run("answer exit code mapping and write failure", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			result   string
			wantCode int
		}{
			{"performed", helperschema.ResultPerformed, ExitDone},
			{"answered", helperschema.ResultAnswered, ExitDone},
			{"refused", helperschema.ResultRefused, ExitRefused},
			{"failed", helperschema.ResultFailed, ExitFailure},
			{"unknown result", "unexpected", ExitFailure},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var out, log bytes.Buffer
				h := readHelper(helperschema.Response{Result: tc.result})
				code := Serve(context.Background(), h, covValidKernel(), nil, 3, strings.NewReader(`{"op":"read"}`), &out, &log)
				if code != tc.wantCode {
					t.Fatalf("result %q: code=%d, want %d", tc.result, code, tc.wantCode)
				}
			})
		}

		var log bytes.Buffer
		h := readHelper(helperschema.Response{Result: helperschema.ResultAnswered})
		if code := Serve(context.Background(), h, covValidKernel(), nil, 3, strings.NewReader(`{"op":"read"}`), covFailWriter{}, &log); code != ExitFailure || !strings.Contains(log.String(), "the answer could not be written") {
			t.Fatalf("failing output writer: code=%d log=%q", code, log.String())
		}
	})

	t.Run("mutating helper returns false for unknown subcommand", func(t *testing.T) {
		rules := []helperschema.Rule{{Subcommand: "write", Mutating: true}}
		if !mutating(rules, "write") || mutating(rules, "missing") {
			t.Fatal("mutating returned unexpected result")
		}
	})
}
