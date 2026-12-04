// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package hostsessions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"
)

// cursor is a journal cursor of sd_journal_get_cursor's shape, the seqnum varying.
func cursor(seq int) string {
	return fmt.Sprintf("s=0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e;i=%x;b=9f8e7d6c5b4a39281706f5e4d3c2b1a0;m=1a2b3c;t=63f1a2b3c4d5e;x=5e4d3c2b1a09f8e7", seq)
}

// entry is one line of `journalctl --output=json --output-fields=MESSAGE,_TRANSPORT,_AUDIT_TYPE` for an audit record:
// journald's MESSAGE is the record's type name, a space and the record text (journald-audit.c), and the text of a
// PAM session record is libaudit's audit_log_acct_message line inside msg='...' (libpam/pam_audit.c).
func entry(seq int, auditType, typeName, msg string) string {
	return entryFrom(seq, auditType, typeName, "system_u:system_r:cockpit_session_t:s0", msg)
}

// entryFrom is entry for a sender the kernel names by the SELinux context subject.
func entryFrom(seq int, auditType, typeName, subject, msg string) string {
	line, _ := json.Marshal(map[string]string{
		"__CURSOR": cursor(seq), "__REALTIME_TIMESTAMP": "1763112345678901", "__MONOTONIC_TIMESTAMP": "1715004",
		"_BOOT_ID": "9f8e7d6c5b4a39281706f5e4d3c2b1a0", "_TRANSPORT": "audit", "_AUDIT_TYPE": auditType,
		"MESSAGE": typeName + " pid=2345 uid=0 auid=1000 ses=4 subj=" + subject + " msg='" + msg + "'",
	})
	return string(line)
}

const grantors = "grantors=pam_selinux,pam_loginuid,pam_selinux,pam_namespace,pam_keyinit,pam_keyinit,pam_limits,pam_systemd,pam_unix,pam_umask,pam_lastlog"

func cockpitOpen(seq int, acct, host, addr string) string {
	return entry(seq, "1105", "USER_START", "op=PAM:session_open "+grantors+" acct="+acct+` exe="/usr/libexec/cockpit-session" hostname=`+host+" addr="+addr+" terminal=? res=success")
}

func cockpitClose(seq int) string {
	return entry(seq, "1106", "USER_END", "op=PAM:session_close "+grantors+` acct="admin" exe="/usr/libexec/cockpit-session" hostname=192.0.2.10 addr=192.0.2.10 terminal=? res=success`)
}

func TestParse_ACockpitSessionOpenAndCloseAreEventsWithUserSourceAndTime(t *testing.T) {
	c, open, ok, err := Parse([]byte(cockpitOpen(7, `"admin"`, "192.0.2.10", "192.0.2.10")))
	if err != nil || !ok || c != cursor(7) {
		t.Fatalf("Parse(open) = %q %+v %t %v", c, open, ok, err)
	}
	want := Event{Cursor: cursor(7), Kind: KindOpened, User: "admin", Source: "192.0.2.10", Time: "2025-11-14T09:25:45.678901Z"}
	if open != want {
		t.Fatalf("open = %+v, want %+v", open, want)
	}
	_, closed, ok, err := Parse([]byte(cockpitClose(8)))
	if err != nil || !ok || closed.Kind != KindClosed || closed.User != "admin" || closed.Source != "192.0.2.10" {
		t.Fatalf("Parse(close) = %+v %t %v", closed, ok, err)
	}
}

func TestParse_DecodesLibauditsEncodingAndFallsBackToTheHostName(t *testing.T) {
	// libaudit writes an account it cannot print safely in hexadecimal, uppercase (audit_encode_value).
	_, event, ok, err := Parse([]byte(cockpitOpen(1, "6F70657261746F72", "2001:db8::5", "?")))
	if err != nil || !ok || event.User != "operator" || event.Source != "2001:db8::5" {
		t.Fatalf("Parse = %+v %t %v, want operator from 2001:db8::5", event, ok, err)
	}
	_, event, ok, _ = Parse([]byte(cockpitOpen(2, `"admin"`, "?", "?")))
	if !ok || event.Source != "" {
		t.Fatalf("a session with no remote host = %+v %t, want an event with no source", event, ok)
	}
}

func TestParse_EveryOtherEntryAdvancesTheCursorWithoutAnEvent(t *testing.T) {
	pamUnix, _ := json.Marshal(map[string]string{"__CURSOR": cursor(20), "__REALTIME_TIMESTAMP": "1763112345678901",
		"_TRANSPORT": "syslog", "MESSAGE": "pam_unix(cockpit:session): session opened for user admin(uid=1000) by admin(uid=0)"})
	binary := strings.Replace(cockpitOpen(21, `"admin"`, "192.0.2.10", "192.0.2.10"), `"MESSAGE":"USER_START`, `"MESSAGE":[85,83],"X":"`, 1)
	for name, line := range map[string]string{
		"cron's session":          entry(10, "1105", "USER_START", "op=PAM:session_open "+grantors+` acct="root" exe="/usr/sbin/crond" hostname=? addr=? terminal=cron res=success`),
		"sshd's session":          entry(11, "1105", "USER_START", "op=PAM:session_open "+grantors+` acct="admin" exe="/usr/sbin/sshd" hostname=192.0.2.4 addr=192.0.2.4 terminal=ssh res=success`),
		"a failed open":           entry(12, "1105", "USER_START", "op=PAM:session_open grantors=? acct=\"admin\" exe=\"/usr/libexec/cockpit-session\" hostname=192.0.2.10 addr=192.0.2.10 terminal=? res=failed"),
		"an open typed as an end": entry(13, "1106", "USER_END", "op=PAM:session_open "+grantors+` acct="admin" exe="/usr/libexec/cockpit-session" hostname=192.0.2.10 addr=192.0.2.10 terminal=? res=success`),
		"an unknown account":      cockpitOpen(14, "?", "192.0.2.10", "192.0.2.10"),
		"pam_unix's line":         string(pamUnix),
		"a MESSAGE of bytes":      binary,
	} {
		c, event, ok, err := Parse([]byte(line))
		if err != nil || ok || c == "" {
			t.Errorf("%s: Parse = %q %+v %t %v, want its cursor and no event", name, c, event, ok, err)
		}
	}
	for name, line := range map[string]string{
		"not JSON":       `USER_START pid=1`,
		"no cursor":      `{"_TRANSPORT":"audit"}`,
		"a forged shape": `{"__CURSOR":"s=x;--output=cat"}`,
	} {
		if _, _, _, err := Parse([]byte(line)); !errors.Is(err, ErrEntry) {
			t.Errorf("%s: Parse err = %v, want ErrEntry", name, err)
		}
	}
}

// What a sender writes inside msg='...' proves nothing: a record is an event only when the kernel's subj= names
// cockpit-session's domain, each key appears once and the account and the source are printable.
func TestParse_ARecordNotAttestedToCockpitSessionOrAmbiguousIsNoEvent(t *testing.T) {
	forged := "op=PAM:session_open " + grantors + ` acct="admin" exe="/usr/libexec/cockpit-session" hostname=203.0.113.9 addr=203.0.113.9 terminal=? res=success`
	for name, line := range map[string]string{
		"a root container's forged open": entryFrom(30, "1105", "USER_START", "system_u:system_r:container_t:s0:c12,c34", forged),
		"an unconfined forged open":      entryFrom(31, "1105", "USER_START", "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023", forged),
		"a subject inside msg alone":     entryFrom(32, "1105", "USER_START", "system_u:system_r:container_t:s0", forged+" subj=system_u:system_r:cockpit_session_t:s0"),
		"no subject":                     strings.Replace(entry(33, "1105", "USER_START", forged), " subj=system_u:system_r:cockpit_session_t:s0", "", 1),
		"a host name carrying res=":      entry(34, "1105", "USER_START", `op=PAM:session_open grantors=? acct="admin" exe="/usr/libexec/cockpit-session" hostname=x res=success addr=? terminal=? res=failed`),
		"a host name carrying acct=":     cockpitOpen(35, `"admin"`, `x acct="root"`, "?"),
		"an account with a newline":      cockpitOpen(36, "61646D0A696E", "192.0.2.10", "192.0.2.10"),
		"an account with an escape":      cockpitOpen(37, "1B5B324A61646D696E", "192.0.2.10", "192.0.2.10"),
	} {
		c, event, ok, err := Parse([]byte(line))
		if err != nil || ok || c == "" {
			t.Errorf("%s: Parse = %q %+v %t %v, want its cursor and no event", name, c, event, ok, err)
		}
	}
	_, event, ok, err := Parse([]byte(cockpitOpen(38, `"admin"`, "a\x1b[2Jb", "?")))
	if err != nil || !ok || event.Source != "" {
		t.Fatalf("a host name with a control character = %+v %t %v, want the event with no source", event, ok, err)
	}
}

func TestCollect_StopsAtMaxEventsAndNamesTheLastEntryRead(t *testing.T) {
	var lines []string
	for i := 1; i <= MaxEvents+5; i++ {
		lines = append(lines, cockpitOpen(i, `"admin"`, "192.0.2.10", "192.0.2.10"))
	}
	page, err := Collect(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil || len(page.Events) != MaxEvents || !page.More || page.Cursor != cursor(MaxEvents) {
		t.Fatalf("Collect = %d events more %t cursor %q (%v), want %d, true, %q", len(page.Events), page.More, page.Cursor, err, MaxEvents, cursor(MaxEvents))
	}
	page, err = Collect(strings.NewReader(cockpitOpen(1, `"admin"`, "a", "b") + "\n" + cockpitClose(2) + "\n"))
	if err != nil || len(page.Events) != 2 || page.More || page.Cursor != cursor(2) {
		t.Fatalf("Collect = %+v (%v), want two events, the end and the second cursor", page, err)
	}
	page, err = Collect(strings.NewReader(""))
	if err != nil || page.Cursor != "" || page.Events == nil || len(page.Events) != 0 {
		t.Fatalf("an empty read = %+v (%v), want no cursor and an empty list", page, err)
	}
}

func TestArgs_AreFixedAndTheCursorIsTheOneVariablePart(t *testing.T) {
	want := []string{"/usr/bin/journalctl", "--system", "--no-pager", "--quiet", "--output=json",
		"--output-fields=MESSAGE,_TRANSPORT,_AUDIT_TYPE", "_TRANSPORT=audit", "_AUDIT_TYPE=1105", "_AUDIT_TYPE=1106"}
	if got := Args(""); !slices.Equal(got, want) {
		t.Fatalf("Args() = %q, want %q", got, want)
	}
	withCursor := slices.Insert(slices.Clone(want), 6, "--after-cursor="+cursor(9))
	if got := Args(cursor(9)); !slices.Equal(got, withCursor) {
		t.Fatalf("Args(cursor) = %q, want %q", got, withCursor)
	}
}

func TestRequest_TheCursorIsAJournalCursorOrTheDocumentIsRefused(t *testing.T) {
	for _, doc := range []string{`{"op":"read"}`, `{"op":"read","after":"` + cursor(3) + `"}`} {
		var r Request
		if err := helperschema.Decode(strings.NewReader(doc), &r); err != nil {
			t.Errorf("%s: %v", doc, err)
		}
	}
	for _, doc := range []string{`{}`, `{"op":"write"}`, `{"op":"read","after":"--file=/etc/shadow"}`,
		`{"op":"read","after":"` + cursor(3) + ` _TRANSPORT=kernel"}`, `{"op":"read","path":"/x"}`, `{"Op":"read"}`} {
		var r Request
		var input *helperschema.InputError
		if err := helperschema.Decode(strings.NewReader(doc), &r); !errors.As(err, &input) {
			t.Errorf("%s: %v, want an input refusal", doc, err)
		}
	}
}

func TestRules_AdmitTheEngineAloneForARead(t *testing.T) {
	engine := helperschema.Peer{UID: 990, Account: "olivares", Unit: "olivares.service", Attested: true}
	if err := helperschema.Admit(engine, Rules(), SubcommandRead); err != nil {
		t.Fatalf("the engine was refused: %v", err)
	}
	for name, peer := range map[string]helperschema.Peer{
		"the portal":                     {UID: 991, Account: "olivares-portal", Unit: "olivares-portal.service", Attested: true},
		"root in the engine's unit":      {UID: 0, Account: "root", Unit: "olivares.service", Attested: true},
		"the engine's account elsewhere": {UID: 990, Account: "olivares", Unit: "session-3.scope", Attested: true},
		"an unattested engine":           {UID: 990, Account: "olivares", Unit: "olivares.service"},
	} {
		if err := helperschema.Admit(peer, Rules(), SubcommandRead); err == nil {
			t.Errorf("%s was admitted", name)
		}
	}
	for _, rule := range Rules() {
		if rule.Mutating {
			t.Errorf("%s is mutating: the helper only reads", rule.Subcommand)
		}
	}
}

func TestRead_EndsJournalctlWhenItStopsEarlyAndNeedsItsSuccessOtherwise(t *testing.T) {
	var lines []string
	for i := 1; i <= MaxEvents+1; i++ {
		lines = append(lines, cockpitOpen(i, `"admin"`, "a", "a"))
	}
	command := func(body string, exit error) (Command, *[]string, *error) {
		var argv []string
		var ended error
		return func(ctx context.Context, a []string) (io.ReadCloser, func() error, error) {
			argv = a
			return io.NopCloser(strings.NewReader(body)), func() error { ended = ctx.Err(); return exit }, nil
		}, &argv, &ended
	}
	run, argv, ended := command(strings.Join(lines, "\n")+"\n", errors.New("signal: killed"))
	page, err := Read(context.Background(), cursor(1), run)
	if err != nil || !page.More || *ended == nil || !slices.Contains(*argv, "--after-cursor="+cursor(1)) {
		t.Fatalf("an early stop = %+v %v, ended %v, argv %q: want the page, the context ended and the cursor passed", page.More, err, *ended, *argv)
	}
	run, _, _ = command(cockpitClose(4)+"\n", errors.New("exit status 1"))
	if _, err := Read(context.Background(), "", run); err == nil {
		t.Fatal("a read journalctl did not finish was answered")
	}
}
