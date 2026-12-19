// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package helperschema

import (
	"errors"
	"strings"
	"testing"
)

type p39SampleRequest struct {
	Verb   string `json:"verb"`
	Op     string `json:"op,omitempty"`
	Nested any    `json:"nested,omitempty"`
	Hidden string `json:"-"`
}

func (r *p39SampleRequest) Subcommand() string { return r.Verb }
func (r *p39SampleRequest) Operation() string  { return r.Op }
func (r *p39SampleRequest) Validate() error {
	if r.Verb != "read" && r.Verb != "apply" {
		return refuse("verb", "unknown verb")
	}
	return nil
}

type p39ErrReader struct{}

func (p39ErrReader) Read([]byte) (int, error) { return 0, errors.New("io boom") }

func TestDecodeValidAndValidationErrorsP39(t *testing.T) {
	var req p39SampleRequest
	if err := Decode(strings.NewReader(`{"verb":"read","op":"op-1"}`), &req); err != nil {
		t.Fatalf("Decode(valid) error = %v", err)
	}
	if req.Subcommand() != "read" || req.Operation() != "op-1" {
		t.Fatalf("decoded req = %+v", req)
	}

	var invalidReq p39SampleRequest
	err := Decode(strings.NewReader(`{"verb":"delete"}`), &invalidReq)
	var ie *InputError
	if !errors.As(err, &ie) || ie.Field != "verb" || !strings.Contains(ie.Error(), "input refused at verb:") {
		t.Fatalf("Decode(invalid verb) err = %v, want *InputError on verb", err)
	}

	var readReq p39SampleRequest
	if err := Decode(p39ErrReader{}, &readReq); !errors.Is(err, ErrRead) {
		t.Fatalf("Decode(errReader) err = %v, want ErrRead", err)
	}
}

func TestDecodeStrictRejectionsP39(t *testing.T) {
	deep := `{"verb":"read","nested":` + strings.Repeat("[", maxDepth+1) + `1` + strings.Repeat("]", maxDepth+1) + `}`
	oversized := `{"verb":"read","op":"` + strings.Repeat("a", MaxDocument) + `"}`

	cases := []struct {
		name string
		body string
	}{
		{"oversized", oversized},
		{"empty", ""},
		{"whitespace only", "   \n\t "},
		{"array root", `["read"]`},
		{"scalar root", `"read"`},
		{"second trailing document", `{"verb":"read"} {"verb":"read"}`},
		{"null top-level field", `{"verb":"read","op":null}`},
		{"null inside nested array", `{"verb":"read","nested":[1,null]}`},
		{"duplicate top-level key", `{"verb":"read","verb":"read"}`},
		{"duplicate nested key", `{"verb":"read","nested":{"a":1,"a":2}}`},
		{"unknown field", `{"verb":"read","extra":1}`},
		{"case-variant field", `{"Verb":"read"}`},
		{"json-ignored field", `{"verb":"read","Hidden":"x"}`},
		{"wrong value type", `{"verb":123}`},
		{"excessive depth", deep},
		{"truncated json", `{"verb":"read"`},
	}

	for _, tc := range cases {
		var req p39SampleRequest
		err := Decode(strings.NewReader(tc.body), &req)
		var ie *InputError
		if !errors.As(err, &ie) {
			t.Errorf("%s: Decode error = %v, want *InputError", tc.name, err)
		}
	}
}

func TestCheckArgsP39(t *testing.T) {
	if act, err := CheckArgs(nil); err != nil || act != ArgsServe {
		t.Fatalf("CheckArgs(nil) = (%v, %v), want (ArgsServe, nil)", act, err)
	}
	if act, err := CheckArgs([]string{}); err != nil || act != ArgsServe {
		t.Fatalf("CheckArgs([]) = (%v, %v), want (ArgsServe, nil)", act, err)
	}
	if act, err := CheckArgs([]string{"--help"}); err != nil || act != ArgsHelp {
		t.Fatalf("CheckArgs([--help]) = (%v, %v), want (ArgsHelp, nil)", act, err)
	}
	for _, bad := range [][]string{{"-h"}, {"--version"}, {"--help", "extra"}, {"/etc/passwd"}} {
		if _, err := CheckArgs(bad); err == nil {
			t.Errorf("CheckArgs(%v) succeeded, want error", bad)
		}
	}
}

func TestAdmitReadAndMutatingRulesP39(t *testing.T) {
	rules := []Rule{
		{Subcommand: "list", Mutating: false, Invokers: []Invoker{Engine}},
		{Subcommand: "apply", Mutating: true, Invokers: []Invoker{Engine}},
		{Subcommand: "future", Mutating: false, Invokers: nil},
	}
	attestedEngine := Peer{
		UID:      999,
		Account:  Engine.Account,
		Unit:     Engine.Unit,
		TTY:      "",
		Attested: true,
	}

	if err := Admit(attestedEngine, rules, "list"); err != nil {
		t.Fatalf("Admit(attested engine, list) = %v", err)
	}
	if err := Admit(attestedEngine, rules, "apply"); err != nil {
		t.Fatalf("Admit(attested engine, apply) = %v", err)
	}

	cases := []struct {
		name     string
		peer     Peer
		subcmd   string
		wantCode string
	}{
		{"unknown subcommand", attestedEngine, "nope", CodeInputRefused},
		{"mutating unattested", Peer{UID: 999, Account: Engine.Account, Unit: Engine.Unit, Attested: false}, "apply", CodeNoConnectionIdentity},
		{"unavailable verb", attestedEngine, "future", CodeVerbUnavailable},
		{"read unattested", Peer{UID: 999, Account: Engine.Account, Unit: Engine.Unit, Attested: false}, "list", CodeNotAdmitted},
		{"wrong unit", Peer{UID: 999, Account: Engine.Account, Unit: "other.service", Attested: true}, "list", CodeNotAdmitted},
		{"unexpected tty", Peer{UID: 999, Account: Engine.Account, Unit: Engine.Unit, TTY: "/dev/tty1", Attested: true}, "list", CodeNotAdmitted},
	}
	for _, tc := range cases {
		err := Admit(tc.peer, rules, tc.subcmd)
		var ref *Refusal
		if !errors.As(err, &ref) || ref.Code != tc.wantCode {
			t.Errorf("%s: Admit = %v, want Refusal{%s}", tc.name, err, tc.wantCode)
		}
		if ref != nil && !strings.HasPrefix(ref.Error(), tc.wantCode+": ") {
			t.Errorf("%s: Refusal.Error() = %q", tc.name, ref.Error())
		}
	}
}

func TestAdmitRootUIDBindingP39(t *testing.T) {
	consoleRoot := Invoker{Name: "local console", Account: "root", Unit: "getty@tty1.service", TTY: "/dev/tty1"}
	rules := []Rule{
		{Subcommand: "reboot", Mutating: true, Invokers: []Invoker{consoleRoot}},
		{Subcommand: "status", Mutating: false, Invokers: []Invoker{Engine}},
	}

	// Genuine root (UID 0 + account "root") matches.
	goodRoot := Peer{UID: 0, Account: "root", Unit: "getty@tty1.service", TTY: "/dev/tty1", Attested: true}
	if err := Admit(goodRoot, rules, "reboot"); err != nil {
		t.Fatalf("Admit(goodRoot) = %v", err)
	}

	// Account "root" with non-zero UID must be refused.
	fakeRoot := Peer{UID: 1000, Account: "root", Unit: "getty@tty1.service", TTY: "/dev/tty1", Attested: true}
	if err := Admit(fakeRoot, rules, "reboot"); err == nil {
		t.Fatal("Admit(account root with non-zero UID) succeeded, want refusal")
	}

	// Non-root account with UID 0 must be refused.
	uidZeroNonRoot := Peer{UID: 0, Account: Engine.Account, Unit: Engine.Unit, Attested: true}
	if err := Admit(uidZeroNonRoot, rules, "status"); err == nil {
		t.Fatal("Admit(non-root account with UID 0) succeeded, want refusal")
	}

	// Empty account must be refused even when attested.
	emptyAcct := Peer{UID: 999, Account: "", Unit: Engine.Unit, Attested: true}
	if err := Admit(emptyAcct, rules, "status"); err == nil {
		t.Fatal("Admit(empty account) succeeded, want refusal")
	}
}
