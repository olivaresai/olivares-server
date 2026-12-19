// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package hostsessions

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"
)

const p34SampleCursor = "s=0123456789abcdef0123456789abcdef;i=1;b=fedcba9876543210fedcba9876543210;m=2a;t=3b;x=4c"

func p34JournalLine(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func p34ValidAuditLine(t *testing.T, cursor, auditType, op, acct, exe, addr, hostname, subj, ts string) []byte {
	t.Helper()
	msg := fmt.Sprintf("USER_START pid=100 uid=0 auid=1000 ses=1 subj=%s msg='op=%s acct=%s exe=%s hostname=%s addr=%s terminal=pts/0 res=success'",
		subj, op, acct, exe, hostname, addr)
	return p34JournalLine(t, map[string]any{
		"__CURSOR":             cursor,
		"__REALTIME_TIMESTAMP": ts,
		"_TRANSPORT":           "audit",
		"_AUDIT_TYPE":          auditType,
		"MESSAGE":              msg,
	})
}

func TestValidCursorAndRequestValidationP34(t *testing.T) {
	if !ValidCursor(p34SampleCursor) {
		t.Fatalf("ValidCursor(%q) = false, want true", p34SampleCursor)
	}
	for _, bad := range []string{
		"",
		"s=0123456789ABCDEF0123456789ABCDEF;i=1;b=fedcba9876543210fedcba9876543210;m=2a;t=3b;x=4c",
		"s=short;i=1;b=fedcba9876543210fedcba9876543210;m=2a;t=3b;x=4c",
		p34SampleCursor + ";extra=1",
		"--system",
	} {
		if ValidCursor(bad) {
			t.Errorf("ValidCursor(%q) = true, want false", bad)
		}
	}

	req := Request{Op: SubcommandRead, After: p34SampleCursor}
	if req.Subcommand() != SubcommandRead || req.Operation() != "" {
		t.Fatalf("Subcommand=%q Operation=%q", req.Subcommand(), req.Operation())
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("valid Request.Validate() error: %v", err)
	}
	if err := (Request{Op: SubcommandRead}).Validate(); err != nil {
		t.Fatalf("Request without After error: %v", err)
	}

	for _, badReq := range []Request{
		{Op: ""},
		{Op: "write"},
		{Op: SubcommandRead, After: "not-a-cursor"},
	} {
		err := badReq.Validate()
		var ie *helperschema.InputError
		if !errors.As(err, &ie) {
			t.Errorf("Request(%+v).Validate() = %v, want *helperschema.InputError", badReq, err)
		}
	}

	rules := Rules()
	if len(rules) != 1 || rules[0].Subcommand != SubcommandRead || !slices.Equal(rules[0].Invokers, []helperschema.Invoker{helperschema.Engine}) {
		t.Fatalf("unexpected Rules(): %+v", rules)
	}

	argsNoAfter := Args("")
	if argsNoAfter[0] != Journalctl || slices.ContainsFunc(argsNoAfter, func(s string) bool { return strings.HasPrefix(s, "--after-cursor=") }) {
		t.Fatalf("unexpected Args(''): %v", argsNoAfter)
	}
	argsWithAfter := Args(p34SampleCursor)
	if !slices.Contains(argsWithAfter, "--after-cursor="+p34SampleCursor) {
		t.Fatalf("Args(cursor) missing --after-cursor: %v", argsWithAfter)
	}
}

func TestParseValidOpenCloseAndHexAcctP34(t *testing.T) {
	ts := "1700000000123456"
	subj := "system_u:system_r:cockpit_session_t:s0"

	openLine := p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_open",
		`"alice"`, `"`+CockpitSession+`"`, "192.0.2.10", "browser.example", subj, ts)
	cur, ev, ok, err := Parse(openLine)
	if err != nil || !ok {
		t.Fatalf("Parse(open) = (cur=%q, ok=%v, err=%v)", cur, ok, err)
	}
	if cur != p34SampleCursor || ev.Kind != KindOpened || ev.User != "alice" || ev.Source != "192.0.2.10" || ev.Time == "" {
		t.Fatalf("unexpected open event: %+v", ev)
	}

	// Hex-encoded acct and exe, addr=?, fallback to hostname.
	hexAcct := hex.EncodeToString([]byte("bob.admin"))
	hexExe := hex.EncodeToString([]byte(CockpitSession))
	closeLine := p34ValidAuditLine(t, p34SampleCursor, "1106", "PAM:session_close",
		hexAcct, hexExe, "?", "workstation.local", subj, ts)
	_, evClose, ok, err := Parse(closeLine)
	if err != nil || !ok {
		t.Fatalf("Parse(close) = (ok=%v, err=%v)", ok, err)
	}
	if evClose.Kind != KindClosed || evClose.User != "bob.admin" || evClose.Source != "workstation.local" {
		t.Fatalf("unexpected close event: %+v", evClose)
	}

	// Both addr and hostname "?" yields empty Source.
	noSrcLine := p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_open",
		`"carol"`, `"`+CockpitSession+`"`, "?", "?", subj, ts)
	_, evNoSrc, ok, err := Parse(noSrcLine)
	if err != nil || !ok || evNoSrc.Source != "" {
		t.Fatalf("Parse(no source) = (ev=%+v, ok=%v, err=%v)", evNoSrc, ok, err)
	}
}

func TestParseRejectionsAndSpoofGuardsP34(t *testing.T) {
	if _, _, _, err := Parse([]byte("{not-json")); !errors.Is(err, ErrEntry) {
		t.Errorf("invalid JSON err = %v, want ErrEntry", err)
	}
	if _, _, _, err := Parse(p34JournalLine(t, map[string]any{"__CURSOR": "bad"})); !errors.Is(err, ErrEntry) {
		t.Errorf("bad cursor err = %v, want ErrEntry", err)
	}

	subj := "system_u:system_r:cockpit_session_t:s0"
	ts := "1700000000123456"

	ignored := [][]byte{
		// Non-audit transport.
		p34JournalLine(t, map[string]any{"__CURSOR": p34SampleCursor, "_TRANSPORT": "syslog"}),
		// Wrong audit type / op mismatch.
		p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_close", `"alice"`, `"`+CockpitSession+`"`, "192.0.2.1", "?", subj, ts),
		// Spoofed SELinux subject domain.
		p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_open", `"alice"`, `"`+CockpitSession+`"`, "192.0.2.1", "?", "system_u:system_r:container_t:s0", ts),
		// Wrong exe.
		p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_open", `"alice"`, `"/usr/sbin/sshd"`, "192.0.2.1", "?", subj, ts),
		// Non-positive timestamp.
		p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_open", `"alice"`, `"`+CockpitSession+`"`, "192.0.2.1", "?", subj, "0"),
		// Duplicate key in msg='...' (anti-spoofing).
		p34JournalLine(t, map[string]any{
			"__CURSOR":             p34SampleCursor,
			"__REALTIME_TIMESTAMP": ts,
			"_TRANSPORT":           "audit",
			"_AUDIT_TYPE":          "1105",
			"MESSAGE":              "USER_START subj=" + subj + " msg='op=PAM:session_open acct=\"alice\" acct=\"root\" exe=\"" + CockpitSession + "\" res=success'",
		}),
		// Unprintable user (hex space).
		p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_open", hex.EncodeToString([]byte("bad user")), `"`+CockpitSession+`"`, "192.0.2.1", "?", subj, ts),
	}

	for i, line := range ignored {
		cur, _, ok, err := Parse(line)
		if err != nil || ok || cur != p34SampleCursor {
			t.Errorf("ignored[%d]: cur=%q ok=%v err=%v, want cursor advanced with ok=false, err=nil", i, cur, ok, err)
		}
	}
}

func TestCollectBoundsAndErrorsP34(t *testing.T) {
	// Empty reader yields empty page.
	emptyPage, err := Collect(strings.NewReader(""))
	if err != nil || len(emptyPage.Events) != 0 || emptyPage.Cursor != "" || emptyPage.More {
		t.Fatalf("Collect(empty) = (%+v, %v)", emptyPage, err)
	}

	// Stopping at MaxEvents sets More=true.
	line := string(p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_open",
		`"alice"`, `"`+CockpitSession+`"`, "192.0.2.10", "?", "system_u:system_r:cockpit_session_t:s0", "1700000000123456"))
	var b strings.Builder
	for i := 0; i < MaxEvents+5; i++ {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	page, err := Collect(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("Collect(MaxEvents) error: %v", err)
	}
	if len(page.Events) != MaxEvents || !page.More {
		t.Fatalf("Collect(MaxEvents) len=%d More=%v, want %d true", len(page.Events), page.More, MaxEvents)
	}

	// Malformed line returns ErrEntry.
	if _, err := Collect(strings.NewReader("not-json\n")); !errors.Is(err, ErrEntry) {
		t.Fatalf("Collect(malformed) err = %v, want ErrEntry", err)
	}
}

func TestReadCommandLifecycleP34(t *testing.T) {
	// Start error propagates.
	startErr := errors.New("exec failed")
	if _, err := Read(context.Background(), "", func(context.Context, []string) (io.ReadCloser, func() error, error) {
		return nil, nil, startErr
	}); !errors.Is(err, startErr) {
		t.Fatalf("Read(startErr) = %v, want %v", err, startErr)
	}

	// Normal EOF with wait failure returns error.
	if _, err := Read(context.Background(), "", func(context.Context, []string) (io.ReadCloser, func() error, error) {
		return io.NopCloser(strings.NewReader("")), func() error { return errors.New("exit 1") }, nil
	}); err == nil {
		t.Fatal("expected error when journalctl exits non-zero at EOF")
	}

	// Early stop (More=true) cancels context and ignores wait error.
	line := string(p34ValidAuditLine(t, p34SampleCursor, "1105", "PAM:session_open",
		`"alice"`, `"`+CockpitSession+`"`, "192.0.2.10", "?", "system_u:system_r:cockpit_session_t:s0", "1700000000123456"))
	var many strings.Builder
	for i := 0; i < MaxEvents+2; i++ {
		many.WriteString(line)
		many.WriteByte('\n')
	}
	var seenCtx context.Context
	page, err := Read(context.Background(), p34SampleCursor, func(ctx context.Context, argv []string) (io.ReadCloser, func() error, error) {
		seenCtx = ctx
		return io.NopCloser(strings.NewReader(many.String())), func() error { return errors.New("killed") }, nil
	})
	if err != nil {
		t.Fatalf("Read(More=true) error: %v", err)
	}
	if !page.More || len(page.Events) != MaxEvents {
		t.Fatalf("Read(More=true) page = (len=%d, More=%v)", len(page.Events), page.More)
	}
	if seenCtx.Err() == nil {
		t.Error("expected context to be cancelled on early stop")
	}
}
