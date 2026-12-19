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
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"
)

func p31Cursor(seq int) string {
	return fmt.Sprintf("s=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;i=%x;b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb;m=1;t=2;x=3", seq)
}

func p31EntryJSON(seq int, ts, transport, auditType, msg string) string {
	raw, _ := json.Marshal(map[string]string{
		"__CURSOR":             p31Cursor(seq),
		"__REALTIME_TIMESTAMP": ts,
		"_TRANSPORT":           transport,
		"_AUDIT_TYPE":          auditType,
		"MESSAGE":              msg,
	})
	return string(raw)
}

func TestValidCursorBoundariesP31(t *testing.T) {
	valid := []string{
		"s=00000000000000000000000000000000;i=0;b=ffffffffffffffffffffffffffffffff;m=0;t=0;x=0",
		"s=0123456789abcdef0123456789abcdef;i=0123456789abcdef;b=fedcba9876543210fedcba9876543210;m=abcdef0123456789;t=1111222233334444;x=5555666677778888",
	}
	for _, c := range valid {
		if !ValidCursor(c) {
			t.Errorf("ValidCursor(%q) = false, want true", c)
		}
	}

	invalid := []string{
		"",
		"s=0000000000000000000000000000000;i=1;b=ffffffffffffffffffffffffffffffff;m=1;t=1;x=1",
		"s=000000000000000000000000000000000;i=1;b=ffffffffffffffffffffffffffffffff;m=1;t=1;x=1",
		"s=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA;i=1;b=ffffffffffffffffffffffffffffffff;m=1;t=1;x=1",
		"s=00000000000000000000000000000000;i=0123456789abcdef0;b=ffffffffffffffffffffffffffffffff;m=1;t=1;x=1",
		"s=00000000000000000000000000000000;i=1;b=ffffffffffffffffffffffffffffffff;m=1;t=1;x=1\n",
		"s=00000000000000000000000000000000;i=1;b=ffffffffffffffffffffffffffffffff;m=1;t=1",
	}
	for _, c := range invalid {
		if ValidCursor(c) {
			t.Errorf("ValidCursor(%q) = true, want false", c)
		}
	}
}

func TestRequestMethodsAndValidateErrorsP31(t *testing.T) {
	req := Request{Op: SubcommandRead, After: p31Cursor(5)}
	if req.Subcommand() != SubcommandRead {
		t.Fatalf("Subcommand() = %q, want %q", req.Subcommand(), SubcommandRead)
	}
	if req.Operation() != "" {
		t.Fatalf("Operation() = %q, want empty", req.Operation())
	}
	if err := req.Validate(); err != nil {
		t.Fatalf("Validate(valid) = %v, want nil", err)
	}
	if err := (Request{Op: SubcommandRead}).Validate(); err != nil {
		t.Fatalf("Validate(no cursor) = %v, want nil", err)
	}

	cases := []struct {
		name      string
		req       Request
		wantField string
	}{
		{"empty op", Request{}, "$.op"},
		{"wrong op", Request{Op: "delete"}, "$.op"},
		{"bad cursor", Request{Op: SubcommandRead, After: "not-a-cursor"}, "$.after"},
	}
	for _, tc := range cases {
		err := tc.req.Validate()
		var inputErr *helperschema.InputError
		if !errors.As(err, &inputErr) || inputErr.Field != tc.wantField {
			t.Errorf("%s: Validate() = %v, want InputError on %s", tc.name, err, tc.wantField)
		}
	}
}

func TestParseTimestampEncodingAndSourceEdgeCasesP31(t *testing.T) {
	hexExe := strings.ToUpper(hex.EncodeToString([]byte(CockpitSession)))
	validMsg := fmt.Sprintf(
		`USER_START pid=9 uid=0 auid=1000 ses=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_open acct="ops" exe=%s hostname=203.0.113.5 addr=? terminal=? res=success'`,
		hexExe,
	)
	cur, ev, ok, err := Parse([]byte(p31EntryJSON(1, "1763112345000000", "audit", "1105", validMsg)))
	if err != nil || !ok || cur != p31Cursor(1) || ev.User != "ops" || ev.Source != "203.0.113.5" || ev.Kind != KindOpened {
		t.Fatalf("Parse(hex exe) = %q %+v %t %v", cur, ev, ok, err)
	}

	for _, badTS := range []string{"0", "-10", "not-a-number", ""} {
		c, _, ok, err := Parse([]byte(p31EntryJSON(2, badTS, "audit", "1105", validMsg)))
		if err != nil || ok || c != p31Cursor(2) {
			t.Errorf("bad timestamp %q: Parse = %q %t %v, want cursor and ok=false", badTS, c, ok, err)
		}
	}

	longUser := strings.Repeat("a", maxField+1)
	tooLongMsg := fmt.Sprintf(
		`USER_START pid=9 uid=0 auid=1000 ses=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_open acct=%q exe="/usr/libexec/cockpit-session" hostname=? addr=? terminal=? res=success'`,
		longUser,
	)
	if c, _, ok, err := Parse([]byte(p31EntryJSON(3, "1763112345000000", "audit", "1105", tooLongMsg))); err != nil || ok || c != p31Cursor(3) {
		t.Fatalf("overlong user: Parse = %q %t %v, want cursor and ok=false", c, ok, err)
	}

	badHexMsg := `USER_START pid=9 uid=0 auid=1000 ses=1 subj=system_u:system_r:cockpit_session_t:s0 msg='op=PAM:session_open acct=ZZZZ exe="/usr/libexec/cockpit-session" hostname=? addr=? terminal=? res=success'`
	if c, _, ok, err := Parse([]byte(p31EntryJSON(4, "1763112345000000", "audit", "1105", badHexMsg))); err != nil || ok || c != p31Cursor(4) {
		t.Fatalf("bad hex acct: Parse = %q %t %v, want cursor and ok=false", c, ok, err)
	}
}

func TestAuditFieldsAndCockpitSubjectEdgeCasesP31(t *testing.T) {
	if h, f := auditFields("USER_START no-msg-here"); h != "" || len(f) != 0 {
		t.Fatalf("auditFields(missing msg) = %q %v, want empty", h, f)
	}
	if h, f := auditFields("USER_START msg=''"); h != "" || len(f) != 0 {
		t.Fatalf("auditFields(empty msg) = %q %v, want empty", h, f)
	}
	if h, f := auditFields("USER_START msg='a=1 b=2 a=3'"); h != "" || len(f) != 0 {
		t.Fatalf("auditFields(duplicate key) = %q %v, want empty", h, f)
	}
	h, f := auditFields("USER_START pid=1 subj=u:r:cockpit_session_t:s0 msg='flag op=PAM:session_open res=success'")
	if h != "USER_START pid=1 subj=u:r:cockpit_session_t:s0" || f["op"] != "PAM:session_open" || f["res"] != "success" {
		t.Fatalf("auditFields(valid) = %q %v", h, f)
	}

	if !cockpitSubject("pid=1 subj=system_u:system_r:cockpit_session_t:s0-s0:c0.c1023") {
		t.Fatal("cockpitSubject(5-part MLS) = false, want true")
	}
	if cockpitSubject("pid=1 subj=system_u:system_r:cockpit_session_t") {
		t.Fatal("cockpitSubject(3-part label) = true, want false")
	}
	if cockpitSubject("pid=1 subj=system_u:system_r:sshd_t:s0") {
		t.Fatal("cockpitSubject(sshd_t) = true, want false")
	}
}

func TestCollectMaxScanLimitAndReadErrorsP31(t *testing.T) {
	var b strings.Builder
	for i := 1; i <= MaxScan+2; i++ {
		b.WriteString(p31EntryJSON(i, "1763112345000000", "syslog", "", "ignored"))
		b.WriteByte('\n')
	}
	page, err := Collect(strings.NewReader(b.String()))
	if err != nil {
		t.Fatalf("Collect(MaxScan): %v", err)
	}
	if !page.More || len(page.Events) != 0 || page.Cursor != p31Cursor(MaxScan) {
		t.Fatalf("Collect(MaxScan) = %+v, want More=true, 0 events, cursor=%q", page, p31Cursor(MaxScan))
	}

	startErr := errors.New("exec failed")
	_, err = Read(context.Background(), "", func(_ context.Context, _ []string) (io.ReadCloser, func() error, error) {
		return nil, nil, startErr
	})
	if !errors.Is(err, startErr) {
		t.Fatalf("Read(start error) = %v, want %v", err, startErr)
	}

	var waitCtxErr error
	_, err = Read(context.Background(), "", func(ctx context.Context, _ []string) (io.ReadCloser, func() error, error) {
		return io.NopCloser(strings.NewReader("not-json\n")), func() error {
			waitCtxErr = ctx.Err()
			return nil
		}, nil
	})
	if !errors.Is(err, ErrEntry) {
		t.Fatalf("Read(malformed line) = %v, want ErrEntry", err)
	}
	if waitCtxErr == nil {
		t.Fatal("expected Read to cancel context when Collect returns an error")
	}
}
