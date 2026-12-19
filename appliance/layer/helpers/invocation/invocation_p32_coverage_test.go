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

type p32FakeKernel struct {
	pid         int
	uid         uint32
	peerCredErr error
	pidfd       int
	pidfdErr    error
	pidOf       int
	pidOfErr    error
	cgroup      string
	cgroupErr   error
	stat        string
	statErr     error
	account     string
	accountErr  error
	aliveErr    error
	closed      []int
}

func (k *p32FakeKernel) PeerCred(int) (int, uint32, error) { return k.pid, k.uid, k.peerCredErr }
func (k *p32FakeKernel) PeerPidfd(int) (int, error)        { return k.pidfd, k.pidfdErr }
func (k *p32FakeKernel) PidOf(int) (int, error)            { return k.pidOf, k.pidOfErr }
func (k *p32FakeKernel) Cgroup(int) (string, error)        { return k.cgroup, k.cgroupErr }
func (k *p32FakeKernel) Stat(int) (string, error)          { return k.stat, k.statErr }
func (k *p32FakeKernel) AccountOf(uint32) (string, error)  { return k.account, k.accountErr }
func (k *p32FakeKernel) Alive(int) error                   { return k.aliveErr }
func (k *p32FakeKernel) Close(fd int)                      { k.closed = append(k.closed, fd) }

type p32HelperRequest struct {
	Cmd string `json:"cmd"`
	Op  string `json:"op,omitempty"`
}

func (r *p32HelperRequest) Subcommand() string { return r.Cmd }
func (r *p32HelperRequest) Operation() string  { return r.Op }
func (r *p32HelperRequest) Validate() error {
	if r.Cmd != "read" && r.Cmd != "mutate" {
		return &helperschema.InputError{Field: "$.cmd", Reason: "unsupported cmd"}
	}
	return nil
}

type p32FailIO struct{}

func (p32FailIO) Read([]byte) (int, error)  { return 0, errors.New("io read fail") }
func (p32FailIO) Write([]byte) (int, error) { return 0, errors.New("io write fail") }

func TestAttestSuccessAndFailurePathsP32(t *testing.T) {
	t.Parallel()

	// PeerCred error -> ErrNoPeer.
	k := &p32FakeKernel{peerCredErr: errors.New("not a socket")}
	if _, err := Attest(k, 0); !errors.Is(err, ErrNoPeer) {
		t.Fatalf("Attest(no peer) = %v, want ErrNoPeer", err)
	}

	// No pidfd -> unattested peer with UID/Account preserved.
	k = &p32FakeKernel{pid: 42, uid: 990, account: "olivares", pidfdErr: errors.New("enoprotoopt")}
	peer, err := Attest(k, 0)
	if err != nil || peer.Attested || peer.UID != 990 || peer.Account != "olivares" || peer.Unit != "" {
		t.Fatalf("Attest(no pidfd) = (%+v, %v)", peer, err)
	}

	// Full attestation with virtual console tty1 (major 4, minor 1 => 4*256+1 = 1025).
	k = &p32FakeKernel{
		pid:     101,
		uid:     0,
		account: "root",
		pidfd:   7,
		pidOf:   101,
		cgroup:  "0::/system.slice/getty@tty1.service\n",
		stat:    "101 (login (v2)) S 1 101 101 1025 101\n",
	}
	peer, err = Attest(k, 0)
	if err != nil || !peer.Attested || peer.Unit != "getty@tty1.service" || peer.TTY != "/dev/tty1" {
		t.Fatalf("Attest(valid) = (%+v, %v)", peer, err)
	}
	if len(k.closed) != 1 || k.closed[0] != 7 {
		t.Fatalf("expected pidfd 7 closed, got %v", k.closed)
	}

	// Recycled/mismatched PID -> unattested, pidfd still closed.
	k.closed = nil
	k.pidOf = 999
	peer, err = Attest(k, 0)
	if err != nil || peer.Attested || len(k.closed) != 1 {
		t.Fatalf("Attest(pid mismatch) = (%+v, %v), closed=%v", peer, err, k.closed)
	}

	// Process exited before Alive check -> unattested.
	k.pidOf = 101
	k.aliveErr = errors.New("exited")
	peer, err = Attest(k, 0)
	if err != nil || peer.Attested {
		t.Fatalf("Attest(not alive) = (%+v, %v)", peer, err)
	}
}

func TestTTYOfAndUnitOfParsingP32(t *testing.T) {
	t.Parallel()

	if tty, ok := ttyOf("10 (proc) S 1 10 10 0 10"); !ok || tty != "" {
		t.Fatalf("ttyOf(none) = (%q, %v)", tty, ok)
	}
	if tty, ok := ttyOf("10 (proc (nested)) S 1 10 10 1026 10"); !ok || tty != "/dev/tty2" {
		t.Fatalf("ttyOf(tty2) = (%q, %v)", tty, ok)
	}
	// major 136, minor 2 => (136<<8)|2 = 34818
	if tty, ok := ttyOf("10 (pts) S 1 10 10 34818 10"); !ok || tty != "device 136:2" {
		t.Fatalf("ttyOf(pts) = (%q, %v)", tty, ok)
	}
	for _, bad := range []string{"no-paren", "10 (short) S 1 2", "10 (neg) S 1 2 3 -1 4", "10 (nan) S 1 2 3 abc 4"} {
		if _, ok := ttyOf(bad); ok {
			t.Fatalf("ttyOf(%q) unexpectedly succeeded", bad)
		}
	}

	if u, ok := unitOf("0::/system.slice/olivares.service\n"); !ok || u != "olivares.service" {
		t.Fatalf("unitOf(valid) = (%q, %v)", u, ok)
	}
	for _, bad := range []string{
		"0::/user.slice/user-1000.slice\n",
		"0::/system.slice/olivares.service\n1:name=systemd:/x\n",
		"0::/system.slice/olivares.scope\n",
		"0::/system.slice/nested/olivares.service\n",
		"0::/system.slice/bad unit.service\n",
	} {
		if _, ok := unitOf(bad); ok {
			t.Fatalf("unitOf(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestServeHelpArgsAndInputErrorsP32(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := Helper{
		Name:       "test",
		Rules:      []helperschema.Rule{{Subcommand: "read", Invokers: []helperschema.Invoker{helperschema.Engine}}},
		NewRequest: func() helperschema.Request { return &p32HelperRequest{} },
		Perform: func(context.Context, helperschema.Peer, helperschema.Request) helperschema.Response {
			return helperschema.Response{Result: helperschema.ResultAnswered}
		},
	}
	k := &p32FakeKernel{
		pid: 50, uid: 990, account: "olivares", pidfd: 3, pidOf: 50,
		cgroup: "0::/system.slice/olivares.service\n",
		stat:   "50 (olivares) S 1 50 50 0 50\n",
	}

	var out, logBuf bytes.Buffer
	if code := Serve(ctx, h, k, []string{"--help"}, 0, strings.NewReader(""), &out, &logBuf); code != ExitDone || out.String() != helperschema.Usage {
		t.Fatalf("Serve(--help) = %d, out=%q", code, out.String())
	}
	if code := Serve(ctx, h, k, []string{"--help"}, 0, strings.NewReader(""), p32FailIO{}, &logBuf); code != ExitFailure {
		t.Fatalf("Serve(--help write fail) = %d, want ExitFailure", code)
	}
	if code := Serve(ctx, h, k, []string{"unexpected"}, 0, strings.NewReader(""), &out, &logBuf); code != ExitFailure {
		t.Fatalf("Serve(bad args) = %d, want ExitFailure", code)
	}

	// Read error -> ExitFailure.
	out.Reset()
	if code := Serve(ctx, h, k, nil, 0, p32FailIO{}, &out, &logBuf); code != ExitFailure {
		t.Fatalf("Serve(read err) = %d, want ExitFailure", code)
	}

	// Malformed JSON -> ExitRefused with CodeInputRefused.
	out.Reset()
	if code := Serve(ctx, h, k, nil, 0, strings.NewReader(`{"bad":1}`), &out, &logBuf); code != ExitRefused {
		t.Fatalf("Serve(bad json) = %d, want ExitRefused", code)
	}
	var resp helperschema.Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Code != helperschema.CodeInputRefused {
		t.Fatalf("Serve(bad json) resp = (%+v, %v)", resp, err)
	}
}

func TestServeAdmissionAndUnprovenMutationP32(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	performed := false
	h := Helper{
		Name: "host",
		Rules: []helperschema.Rule{
			{Subcommand: "read", Mutating: false, Invokers: []helperschema.Invoker{helperschema.Engine}},
			{Subcommand: "mutate", Mutating: true, Invokers: []helperschema.Invoker{helperschema.Engine}},
		},
		NewRequest: func() helperschema.Request { return &p32HelperRequest{} },
		Perform: func(context.Context, helperschema.Peer, helperschema.Request) helperschema.Response {
			performed = true
			return helperschema.Response{Result: helperschema.ResultPerformed}
		},
	}
	k := &p32FakeKernel{
		pid: 50, uid: 990, account: "olivares", pidfd: 3, pidOf: 50,
		cgroup: "0::/system.slice/olivares.service\n",
		stat:   "50 (olivares) S 1 50 50 0 50\n",
	}

	// Mutating subcommand with proven=false -> refused with CodePidfdUnproven, Perform not called.
	var out, logBuf bytes.Buffer
	code := serve(ctx, h, k, false, nil, 0, strings.NewReader(`{"cmd":"mutate","op":"op-42"}`), &out, &logBuf)
	if code != ExitRefused || performed {
		t.Fatalf("serve(unproven mutate) = %d, performed=%v", code, performed)
	}
	var resp helperschema.Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Code != helperschema.CodePidfdUnproven {
		t.Fatalf("unproven mutate response = (%+v, %v)", resp, err)
	}

	// Mutating subcommand with proven=true -> ExitDone, Perform called.
	out.Reset()
	code = Serve(ctx, h, k, nil, 0, strings.NewReader(`{"cmd":"mutate","op":"op-43"}`), &out, &logBuf)
	if code != ExitDone || !performed {
		t.Fatalf("Serve(proven mutate) = %d, performed=%v", code, performed)
	}

	// Non-admitted peer -> ExitRefused with CodeNotAdmitted.
	kWrong := &p32FakeKernel{
		pid: 60, uid: 1000, account: "nobody", pidfd: 4, pidOf: 60,
		cgroup: "0::/system.slice/other.service\n",
		stat:   "60 (other) S 1 60 60 0 60\n",
	}
	out.Reset()
	code = Serve(ctx, h, kWrong, nil, 0, strings.NewReader(`{"cmd":"read"}`), &out, &logBuf)
	if code != ExitRefused {
		t.Fatalf("Serve(wrong peer) = %d, want ExitRefused", code)
	}
	resp = helperschema.Response{}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Code != helperschema.CodeNotAdmitted {
		t.Fatalf("wrong peer response = (%+v, %v)", resp, err)
	}
}

func TestServeAnswerExitCodesAndWriteFailureP32(t *testing.T) {
	t.Parallel()

	noopLog := func(string, ...any) {}
	var out bytes.Buffer
	if code := answer(&out, noopLog, helperschema.Response{Result: helperschema.ResultAnswered}); code != ExitDone {
		t.Fatalf("answer(answered) = %d, want ExitDone", code)
	}
	if code := answer(&out, noopLog, helperschema.Response{Result: helperschema.ResultPerformed}); code != ExitDone {
		t.Fatalf("answer(performed) = %d, want ExitDone", code)
	}
	if code := answer(&out, noopLog, helperschema.Response{Result: helperschema.ResultRefused}); code != ExitRefused {
		t.Fatalf("answer(refused) = %d, want ExitRefused", code)
	}
	if code := answer(&out, noopLog, helperschema.Response{Result: helperschema.ResultFailed}); code != ExitFailure {
		t.Fatalf("answer(failed) = %d, want ExitFailure", code)
	}
	if code := answer(p32FailIO{}, noopLog, helperschema.Response{Result: helperschema.ResultAnswered}); code != ExitFailure {
		t.Fatalf("answer(write error) = %d, want ExitFailure", code)
	}
	if mutating(nil, "any") {
		t.Fatal("mutating(nil, any) should be false")
	}
}
