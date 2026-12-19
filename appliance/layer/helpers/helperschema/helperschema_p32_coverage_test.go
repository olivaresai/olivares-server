// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package helperschema

import (
	"errors"
	"strings"
	"testing"
)

type p32Request struct {
	Action      string `json:"action"`
	OperationID string `json:"operation_id,omitempty"`
	ignored     string
	Skipped     string `json:"-"`
}

func (r *p32Request) Subcommand() string { return r.Action }
func (r *p32Request) Operation() string  { return r.OperationID }
func (r *p32Request) Validate() error {
	if r.Action != "read" && r.Action != "mutate" {
		return &InputError{Field: "$.action", Reason: "unsupported action"}
	}
	return nil
}

type p32FailingReader struct{}

func (p32FailingReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestDecodeStrictSchemaValidationP32(t *testing.T) {
	t.Parallel()

	var req p32Request
	if err := Decode(strings.NewReader(`{"action":"read","operation_id":"op-1"}`), &req); err != nil {
		t.Fatalf("Decode(valid) = %v", err)
	}
	if req.Subcommand() != "read" || req.Operation() != "op-1" {
		t.Fatalf("decoded request = %+v", req)
	}

	cases := []struct {
		name string
		body string
		want string
	}{
		{"empty", "", "expected one JSON object"},
		{"array", `[]`, "expected one JSON object"},
		{"case-variant-key", `{"Action":"read"}`, "byte for byte"},
		{"unknown-key", `{"action":"read","extra":"no"}`, "byte for byte"},
		{"duplicate-key", `{"action":"read","action":"mutate"}`, "repeated"},
		{"null-value", `{"action":null}`, "null is not a value"},
		{"trailing-doc", `{"action":"read"}{"action":"read"}`, "second document"},
		{"wrong-type", `{"action":123}`, "wrong type"},
		{"validate-refused", `{"action":"other"}`, "unsupported action"},
	}
	for _, tc := range cases {
		var r p32Request
		err := Decode(strings.NewReader(tc.body), &r)
		var ie *InputError
		if !errors.As(err, &ie) || !strings.Contains(ie.Error(), tc.want) {
			t.Fatalf("%s: Decode() = %v, want *InputError containing %q", tc.name, err, tc.want)
		}
	}
}

func TestDecodeLimitsDepthAndReadErrorP32(t *testing.T) {
	t.Parallel()

	var req p32Request
	if err := Decode(p32FailingReader{}, &req); !errors.Is(err, ErrRead) {
		t.Fatalf("Decode(failing reader) = %v, want ErrRead", err)
	}

	oversized := `{"action":"` + strings.Repeat("a", MaxDocument) + `"}`
	if err := Decode(strings.NewReader(oversized), &req); err == nil || !strings.Contains(err.Error(), "4096 bytes") {
		t.Fatalf("Decode(oversized) = %v", err)
	}

	// Nesting beyond maxDepth (8) must be refused.
	deep := `{"action":` + strings.Repeat(`[`, 10) + `"x"` + strings.Repeat(`]`, 10) + `}`
	if err := Decode(strings.NewReader(deep), &req); err == nil || !strings.Contains(err.Error(), "nests too deeply") {
		t.Fatalf("Decode(deep nesting) = %v", err)
	}
}

func TestCheckArgsP32(t *testing.T) {
	t.Parallel()

	if act, err := CheckArgs(nil); err != nil || act != ArgsServe {
		t.Fatalf("CheckArgs(nil) = (%v, %v), want (ArgsServe, nil)", act, err)
	}
	if act, err := CheckArgs([]string{"--help"}); err != nil || act != ArgsHelp {
		t.Fatalf("CheckArgs(--help) = (%v, %v), want (ArgsHelp, nil)", act, err)
	}
	for _, args := range [][]string{{"-h"}, {"--help", "extra"}, {"/etc/passwd"}} {
		if _, err := CheckArgs(args); err == nil {
			t.Fatalf("CheckArgs(%v) should fail", args)
		}
	}
}

func TestAdmitRulesAndRootBoundaryP32(t *testing.T) {
	t.Parallel()

	rootConsole := Invoker{Name: "root console", Account: "root", Unit: "getty@tty1.service", TTY: "/dev/tty1"}
	rules := []Rule{
		{Subcommand: "read", Mutating: false, Invokers: []Invoker{Engine}},
		{Subcommand: "mutate", Mutating: true, Invokers: []Invoker{rootConsole}},
		{Subcommand: "unimplemented", Mutating: false, Invokers: nil},
	}

	// Engine admitted for read.
	enginePeer := Peer{UID: 990, Account: "olivares", Unit: "olivares.service", TTY: "", Attested: true}
	if err := Admit(enginePeer, rules, "read"); err != nil {
		t.Fatalf("Admit(engine, read) = %v", err)
	}

	// Root admitted for mutate only when UID==0 and Account=="root".
	rootPeer := Peer{UID: 0, Account: "root", Unit: "getty@tty1.service", TTY: "/dev/tty1", Attested: true}
	if err := Admit(rootPeer, rules, "mutate"); err != nil {
		t.Fatalf("Admit(root, mutate) = %v", err)
	}

	// Account named "root" with non-zero UID must be refused.
	fakeRoot := Peer{UID: 1000, Account: "root", Unit: "getty@tty1.service", TTY: "/dev/tty1", Attested: true}
	var ref *Refusal
	if err := Admit(fakeRoot, rules, "mutate"); !errors.As(err, &ref) || ref.Code != CodeNotAdmitted {
		t.Fatalf("Admit(fakeRoot) = %v, want %s", err, CodeNotAdmitted)
	}

	// Non-root account with UID 0 must also be refused.
	uidZeroEngine := Peer{UID: 0, Account: "olivares", Unit: "olivares.service", Attested: true}
	if err := Admit(uidZeroEngine, rules, "read"); !errors.As(err, &ref) || ref.Code != CodeNotAdmitted {
		t.Fatalf("Admit(uidZeroEngine) = %v, want %s", err, CodeNotAdmitted)
	}

	// Unattested peer requesting mutating subcommand -> CodeNoConnectionIdentity.
	unattested := Peer{UID: 0, Account: "root", Unit: "getty@tty1.service", TTY: "/dev/tty1", Attested: false}
	if err := Admit(unattested, rules, "mutate"); !errors.As(err, &ref) || ref.Code != CodeNoConnectionIdentity {
		t.Fatalf("Admit(unattested mutate) = %v, want %s", err, CodeNoConnectionIdentity)
	}

	// Unknown subcommand -> CodeInputRefused; empty invokers -> CodeVerbUnavailable.
	if err := Admit(enginePeer, rules, "nope"); !errors.As(err, &ref) || ref.Code != CodeInputRefused {
		t.Fatalf("Admit(unknown) = %v, want %s", err, CodeInputRefused)
	}
	if err := Admit(enginePeer, rules, "unimplemented"); !errors.As(err, &ref) || ref.Code != CodeVerbUnavailable {
		t.Fatalf("Admit(unimplemented) = %v, want %s", err, CodeVerbUnavailable)
	}
	if !strings.Contains(ref.Error(), CodeVerbUnavailable+":") {
		t.Fatalf("Refusal.Error() = %q", ref.Error())
	}
}
