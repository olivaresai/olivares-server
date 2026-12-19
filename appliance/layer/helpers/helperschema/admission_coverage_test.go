// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package helperschema

import (
	"errors"
	"strings"
	"testing"
)

type covErrReader struct{}

func (covErrReader) Read([]byte) (int, error) { return 0, errors.New("broken pipe") }

type covFieldNamesRequest struct {
	Visible    string `json:"visible"`
	Optional   string `json:"optional,omitempty"`
	Ignored    string `json:"-"`
	Untagged   string
	unexported string
}

func (r covFieldNamesRequest) Subcommand() string { return r.Visible }
func (r covFieldNamesRequest) Operation() string  { return "" }
func (r covFieldNamesRequest) Validate() error    { return nil }

func TestAdmit_CoverageMatrix(t *testing.T) {
	consoleInvoker := Invoker{
		Name:    "console",
		Account: "root",
		Unit:    "olivares-console.service",
		TTY:     "/dev/tty1",
	}
	rules := []Rule{
		{Subcommand: "read", Mutating: false, Invokers: []Invoker{Engine}},
		{Subcommand: "mutate", Mutating: true, Invokers: []Invoker{Engine, consoleInvoker}},
		{Subcommand: "disabled-read", Mutating: false, Invokers: nil},
		{Subcommand: "disabled-mutate", Mutating: true, Invokers: nil},
	}

	enginePeer := Peer{UID: 990, Account: "olivares", Unit: "olivares.service", TTY: "", Attested: true}
	rootConsolePeer := Peer{UID: 0, Account: "root", Unit: "olivares-console.service", TTY: "/dev/tty1", Attested: true}

	for _, tc := range []struct {
		name       string
		peer       Peer
		subcommand string
		wantCode   string
	}{
		{
			name:       "admits attested engine for read",
			peer:       enginePeer,
			subcommand: "read",
		},
		{
			name:       "admits attested engine as first invoker for mutate",
			peer:       enginePeer,
			subcommand: "mutate",
		},
		{
			name:       "admits attested root on tty1 as second invoker for mutate",
			peer:       rootConsolePeer,
			subcommand: "mutate",
		},
		{
			name:       "unknown subcommand returns CodeInputRefused",
			peer:       enginePeer,
			subcommand: "unknown",
			wantCode:   CodeInputRefused,
		},
		{
			name:       "unattested peer on mutating subcommand returns CodeNoConnectionIdentity",
			peer:       Peer{UID: 990, Account: "olivares", Unit: "olivares.service", Attested: false},
			subcommand: "mutate",
			wantCode:   CodeNoConnectionIdentity,
		},
		{
			name:       "unattested peer on mutating subcommand with empty invokers still returns CodeNoConnectionIdentity first",
			peer:       Peer{UID: 0, Account: "root", Attested: false},
			subcommand: "disabled-mutate",
			wantCode:   CodeNoConnectionIdentity,
		},
		{
			name:       "attested peer on mutating subcommand with empty invokers returns CodeVerbUnavailable",
			peer:       enginePeer,
			subcommand: "disabled-mutate",
			wantCode:   CodeVerbUnavailable,
		},
		{
			name:       "non-mutating subcommand with empty invokers returns CodeVerbUnavailable",
			peer:       Peer{UID: 990, Account: "olivares", Attested: false},
			subcommand: "disabled-read",
			wantCode:   CodeVerbUnavailable,
		},
		{
			name:       "unattested peer on non-mutating subcommand returns CodeNotAdmitted",
			peer:       Peer{UID: 990, Account: "olivares", Unit: "olivares.service", Attested: false},
			subcommand: "read",
			wantCode:   CodeNotAdmitted,
		},
		{
			name:       "attested peer with empty account returns CodeNotAdmitted",
			peer:       Peer{UID: 990, Account: "", Unit: "olivares.service", Attested: true},
			subcommand: "read",
			wantCode:   CodeNotAdmitted,
		},
		{
			name:       "UID 0 claiming non-root account is refused",
			peer:       Peer{UID: 0, Account: "olivares", Unit: "olivares.service", Attested: true},
			subcommand: "read",
			wantCode:   CodeNotAdmitted,
		},
		{
			name:       "non-zero UID claiming root account is refused",
			peer:       Peer{UID: 1000, Account: "root", Unit: "olivares-console.service", TTY: "/dev/tty1", Attested: true},
			subcommand: "mutate",
			wantCode:   CodeNotAdmitted,
		},
		{
			name:       "wrong unit is refused",
			peer:       Peer{UID: 990, Account: "olivares", Unit: "other.service", Attested: true},
			subcommand: "read",
			wantCode:   CodeNotAdmitted,
		},
		{
			name:       "wrong TTY on console invoker is refused",
			peer:       Peer{UID: 0, Account: "root", Unit: "olivares-console.service", TTY: "/dev/tty2", Attested: true},
			subcommand: "mutate",
			wantCode:   CodeNotAdmitted,
		},
		{
			name:       "unexpected TTY on unit-only invoker is refused",
			peer:       Peer{UID: 990, Account: "olivares", Unit: "olivares.service", TTY: "/dev/tty1", Attested: true},
			subcommand: "read",
			wantCode:   CodeNotAdmitted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Admit(tc.peer, rules, tc.subcommand)
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("Admit returned unexpected error: %v", err)
				}
				return
			}
			var refusal *Refusal
			if !errors.As(err, &refusal) {
				t.Fatalf("Admit = %v, want *Refusal", err)
			}
			if refusal.Code != tc.wantCode {
				t.Fatalf("Refusal.Code = %q, want %q (err=%v)", refusal.Code, tc.wantCode, err)
			}
			if wantText := refusal.Code + ": " + refusal.Reason; refusal.Error() != wantText {
				t.Fatalf("Refusal.Error() = %q, want %q", refusal.Error(), wantText)
			}
		})
	}
}

func TestDecodeStrictnessAndErrors_CoverageTable(t *testing.T) {
	t.Run("read failure returns ErrRead", func(t *testing.T) {
		var req PowerRequest
		if err := Decode(covErrReader{}, &req); !errors.Is(err, ErrRead) {
			t.Fatalf("Decode(errReader) = %v, want ErrRead", err)
		}
	})

	t.Run("exact MaxDocument bytes with trailing whitespace succeeds", func(t *testing.T) {
		doc := `{"verb":"shutdown","operation_id":"0123456789abcdef0123456789abcdef"}`
		padded := doc + strings.Repeat(" ", MaxDocument-len(doc))
		if len(padded) != MaxDocument {
			t.Fatalf("padded len = %d, want %d", len(padded), MaxDocument)
		}
		var req PowerRequest
		if err := Decode(strings.NewReader(padded), &req); err != nil {
			t.Fatalf("exact MaxDocument bytes refused: %v", err)
		}
		if req.Subcommand() != PowerShutdown || req.Operation() != "0123456789abcdef0123456789abcdef" {
			t.Fatalf("decoded request unexpected: %+v", req)
		}
	})

	t.Run("strictValue rejects deep nesting, incomplete JSON, nested null, and nested duplicate key", func(t *testing.T) {
		deep := `{"visible":` + strings.Repeat("[", maxDepth+1) + strings.Repeat("]", maxDepth+1) + `}`
		for _, tc := range []struct {
			name        string
			input       string
			wantContain string
		}{
			{"exceeds maxDepth", deep, "nests too deeply"},
			{"incomplete JSON object", `{"visible": "ok"`, "invalid or incomplete JSON"},
			{"nested null inside array", `{"visible": [null]}`, "null is not a value"},
			{"duplicate key inside nested object", `{"visible": {"a": 1, "a": 2}}`, "a key is repeated"},
			{"trailing junk after object", `{"visible": "ok"} 123`, "a second document"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var req covFieldNamesRequest
				err := Decode(strings.NewReader(tc.input), &req)
				var inputErr *InputError
				if !errors.As(err, &inputErr) || !strings.Contains(inputErr.Error(), tc.wantContain) {
					t.Fatalf("Decode(%s) = %v, want *InputError containing %q", tc.name, err, tc.wantContain)
				}
			})
		}
	})

	t.Run("fieldNames includes only exported non-ignored tagged fields", func(t *testing.T) {
		names := fieldNames(&covFieldNamesRequest{})
		if !names["visible"] || !names["optional"] {
			t.Fatalf("expected visible and optional in fieldNames, got %v", names)
		}
		for _, forbidden := range []string{"-", "", "Untagged", "unexported"} {
			if names[forbidden] {
				t.Errorf("unexpected key %q in fieldNames: %v", forbidden, names)
			}
		}
		if len(names) != 2 {
			t.Fatalf("fieldNames size = %d (%v), want 2", len(names), names)
		}
	})

	t.Run("InputError formatting", func(t *testing.T) {
		err := &InputError{Field: "$.op", Reason: "expected read"}
		if got, want := err.Error(), "input refused at $.op: expected read"; got != want {
			t.Fatalf("InputError.Error() = %q, want %q", got, want)
		}
	})
}
