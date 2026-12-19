// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package hostsessions

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"
)

func p38Cursor(seq int) string {
	return fmt.Sprintf("s=0123456789abcdef0123456789abcdef;i=%x;b=fedcba9876543210fedcba9876543210;m=10;t=6000000000000;x=deadbeef", seq)
}

func p38JournalLine(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("marshal journal line: %v", err)
	}
	return b
}

func TestRequestValidateAndRulesP38(t *testing.T) {
	valid := Request{Op: SubcommandRead}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid Request without cursor failed: %v", err)
	}
	if valid.Subcommand() != SubcommandRead || valid.Operation() != "" {
		t.Fatalf("unexpected Subcommand=%q Operation=%q", valid.Subcommand(), valid.Operation())
	}

	withCursor := Request{Op: SubcommandRead, After: p38Cursor(1)}
	if err := withCursor.Validate(); err != nil {
		t.Fatalf("valid Request with cursor failed: %v", err)
	}

	badCases := []struct {
		name      string
		req       Request
		wantField string
	}{
		{"missing op", Request{}, "$.op"},
		{"wrong op", Request{Op: "write"}, "$.op"},
		{"uppercase cursor", Request{Op: SubcommandRead, After: strings.ToUpper(p38Cursor(1))}, "$.after"},
		{"malformed cursor", Request{Op: SubcommandRead, After: "not-a-cursor"}, "$.after"},
	}
	for _, tc := range badCases {
		err := tc.req.Validate()
		var ie *helperschema.InputError
		if !errors.As(err, &ie) || ie.Field != tc.wantField {
			t.Errorf("%s: Validate() = %v, want InputError on %s", tc.name, err, tc.wantField)
		}
	}

	rules := Rules()
	if len(rules) != 1 || rules[0].Subcommand != SubcommandRead || len(rules[0].Invokers) != 1 || rules[0].Invokers[0] != helperschema.Engine {
		t.Fatalf("unexpected Rules(): %+v", rules)
	}
}

func TestArgsWithAndWithoutAfterCursorP38(t *testing.T) {
	noCursor := Args("")
	if len(noCursor) == 0 || noCursor[0] != Journalctl {
		t.Fatalf("Args(\"\") must start with %s, got %v", Journalctl, noCursor)
	}
	for _, arg := range noCursor {
		if strings.HasPrefix(arg, "--after-cursor=") {
			t.Fatalf("unexpected --after-cursor in Args(\"\"): %v", noCursor)
		}
	}

	cur := p38Cursor(42)
	withCursor := Args(cur)
	foundCursor := false
	for _, arg := range withCursor {
		if arg == "--after-cursor="+cur {
			foundCursor = true
		}
	}
	if !foundCursor {
		t.Fatalf("Args(cur) missing --after-cursor=%s: %v", cur, withCursor)
	}
	tail := withCursor[len(withCursor)-3:]
	if tail[0] != "_TRANSPORT=audit" || tail[1] != "_AUDIT_TYPE=1105" || tail[2] != "_AUDIT_TYPE=1106" {
		t.Fatalf("unexpected audit filter tail: %v", tail)
	}
}

func TestParseValidOpenCloseHexAcctAndSourceFallbackP38(t *testing.T) {
	cur1 := p38Cursor(1)
	openLine := p38JournalLine(t, map[string]any{
		"__CURSOR":             cur1,
		"__REALTIME_TIMESTAMP": "1700000000000000",
		"_TRANSPORT":           "audit",
		"_AUDIT_TYPE":          "1105",
		"MESSAGE":              `USER_START pid=100 uid=0 auid=1000 ses=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_open acct="alice" exe="/usr/libexec/cockpit-session" hostname=browser.test addr=192.0.2.10 res=success'`,
	})
	gotCur, ev, ok, err := Parse(openLine)
	if err != nil || !ok || gotCur != cur1 {
		t.Fatalf("Parse(open) = (%q, %+v, %v, %v)", gotCur, ev, ok, err)
	}
	if ev.Kind != KindOpened || ev.User != "alice" || ev.Source != "192.0.2.10" || ev.Time == "" {
		t.Fatalf("unexpected open event: %+v", ev)
	}

	// Hex-encoded acct and fallback from addr=? to hostname.
	cur2 := p38Cursor(2)
	hexUser := hex.EncodeToString([]byte("bob-admin"))
	closeLine := p38JournalLine(t, map[string]any{
		"__CURSOR":             cur2,
		"__REALTIME_TIMESTAMP": "1700000060000000",
		"_TRANSPORT":           "audit",
		"_AUDIT_TYPE":          "1106",
		"MESSAGE":              `USER_END pid=100 uid=0 auid=1000 ses=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_close acct=` + hexUser + ` exe="/usr/libexec/cockpit-session" hostname=198.51.100.7 addr=? res=success'`,
	})
	gotCur, ev, ok, err = Parse(closeLine)
	if err != nil || !ok || gotCur != cur2 {
		t.Fatalf("Parse(close) = (%q, %+v, %v, %v)", gotCur, ev, ok, err)
	}
	if ev.Kind != KindClosed || ev.User != "bob-admin" || ev.Source != "198.51.100.7" {
		t.Fatalf("unexpected close event: %+v", ev)
	}
}

func TestParseRejectionsAndSpoofingDefensesP38(t *testing.T) {
	if _, _, _, err := Parse([]byte("{not-json")); !errors.Is(err, ErrEntry) {
		t.Fatalf("invalid JSON: err = %v, want ErrEntry", err)
	}
	if _, _, _, err := Parse(p38JournalLine(t, map[string]any{"__CURSOR": "bad"})); !errors.Is(err, ErrEntry) {
		t.Fatalf("invalid cursor: err = %v, want ErrEntry", err)
	}

	cur := p38Cursor(3)
	ignoredCases := []struct {
		name   string
		fields map[string]any
	}{
		{
			name: "non-audit transport",
			fields: map[string]any{
				"__CURSOR":             cur,
				"__REALTIME_TIMESTAMP": "1700000000000000",
				"_TRANSPORT":           "syslog",
				"_AUDIT_TYPE":          "1105",
			},
		},
		{
			name: "spoofed non-cockpit SELinux domain",
			fields: map[string]any{
				"__CURSOR":             cur,
				"__REALTIME_TIMESTAMP": "1700000000000000",
				"_TRANSPORT":           "audit",
				"_AUDIT_TYPE":          "1105",
				"MESSAGE":              `USER_START pid=1 subj=system_u:system_r:sshd_t:s0 msg='op=PAM:session_open acct="alice" exe="/usr/libexec/cockpit-session" addr=192.0.2.1 res=success'`,
			},
		},
		{
			name: "duplicate key injection in msg",
			fields: map[string]any{
				"__CURSOR":             cur,
				"__REALTIME_TIMESTAMP": "1700000000000000",
				"_TRANSPORT":           "audit",
				"_AUDIT_TYPE":          "1105",
				"MESSAGE":              `USER_START pid=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_open acct="alice" exe="/usr/libexec/cockpit-session" res=failed res=success'`,
			},
		},
		{
			name: "non-positive timestamp",
			fields: map[string]any{
				"__CURSOR":             cur,
				"__REALTIME_TIMESTAMP": "0",
				"_TRANSPORT":           "audit",
				"_AUDIT_TYPE":          "1105",
				"MESSAGE":              `USER_START pid=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_open acct="alice" exe="/usr/libexec/cockpit-session" res=success'`,
			},
		},
	}

	for _, tc := range ignoredCases {
		gotCur, _, ok, err := Parse(p38JournalLine(t, tc.fields))
		if err != nil || ok || gotCur != cur {
			t.Errorf("%s: Parse = (%q, _, %v, %v), want (%q, _, false, nil)", tc.name, gotCur, ok, err, cur)
		}
	}
}

func TestCollectAndReadFlowP38(t *testing.T) {
	line1 := p38JournalLine(t, map[string]any{
		"__CURSOR":             p38Cursor(1),
		"__REALTIME_TIMESTAMP": "1700000000000000",
		"_TRANSPORT":           "audit",
		"_AUDIT_TYPE":          "1105",
		"MESSAGE":              `USER_START pid=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_open acct="alice" exe="/usr/libexec/cockpit-session" addr=192.0.2.5 res=success'`,
	})
	line2 := p38JournalLine(t, map[string]any{
		"__CURSOR":   p38Cursor(2),
		"_TRANSPORT": "syslog",
	})
	var buf bytes.Buffer
	buf.Write(line1)
	buf.WriteByte('\n')
	buf.Write(line2)
	buf.WriteByte('\n')

	page, err := Collect(&buf)
	if err != nil {
		t.Fatalf("Collect error: %v", err)
	}
	if page.More || page.Cursor != p38Cursor(2) || len(page.Events) != 1 {
		t.Fatalf("unexpected Collect page: %+v", page)
	}

	// Read propagates start error.
	startErr := errors.New("exec failed")
	if _, err := Read(context.Background(), "", func(context.Context, []string) (io.ReadCloser, func() error, error) {
		return nil, nil, startErr
	}); !errors.Is(err, startErr) {
		t.Fatalf("Read start err = %v, want %v", err, startErr)
	}

	// Read fails when EOF reached but journalctl wait fails.
	if _, err := Read(context.Background(), "", func(context.Context, []string) (io.ReadCloser, func() error, error) {
		return io.NopCloser(bytes.NewReader(append(line1, '\n'))), func() error { return errors.New("exit 1") }, nil
	}); err == nil {
		t.Fatalf("expected error when !page.More and wait fails")
	}

	// Read succeeds when MaxEvents triggers early stop even if wait returns error.
	var many bytes.Buffer
	for i := 1; i <= MaxEvents+2; i++ {
		many.Write(p38JournalLine(t, map[string]any{
			"__CURSOR":             p38Cursor(i),
			"__REALTIME_TIMESTAMP": "1700000000000000",
			"_TRANSPORT":           "audit",
			"_AUDIT_TYPE":          "1105",
			"MESSAGE":              `USER_START pid=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_open acct="alice" exe="/usr/libexec/cockpit-session" res=success'`,
		}))
		many.WriteByte('\n')
	}
	gotPage, err := Read(context.Background(), "", func(context.Context, []string) (io.ReadCloser, func() error, error) {
		return io.NopCloser(bytes.NewReader(many.Bytes())), func() error { return errors.New("killed") }, nil
	})
	if err != nil || !gotPage.More || len(gotPage.Events) != MaxEvents {
		t.Fatalf("early-stop Read = (%+v, %v), want More=true len=%d", gotPage, err, MaxEvents)
	}
}
