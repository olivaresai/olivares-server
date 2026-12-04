// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// Package hostsessions reads Cockpit's session opens and closes from the system journal, so the product's ledger can
// record who was on the host (#4876, keep unit (a)). It records sessions only, never the acts done in them: those stay
// in the journal, auditd and Cockpit.
//
// The source is the audit record Linux-PAM writes for each session: cockpit-session opens and closes every session
// through PAM service "cockpit" with PAM_RHOST set to the browser's address (cockpit src/session/session.c:
// pam_start("cockpit", ...), pam_set_item(PAM_RHOST, rhost), rhost from cockpit-ws's "remote-peer"). libpam writes
// AUDIT_USER_START (1105) for pam_open_session and AUDIT_USER_END (1106) for pam_close_session, with
// op=PAM:session_open or op=PAM:session_close, acct, exe, hostname (PAM_RHOST), addr and res (libpam/pam_audit.c,
// _pam_audit_writelog). journald stores each audit record with _TRANSPORT=audit, _AUDIT_TYPE=<number> and
// MESSAGE="<type name> <record text>" (systemd src/journal/journald-audit.c). pam_unix's own "session opened for user"
// line names no remote host (modules/pam_unix/pam_unix_sess.c), so it is not read.
package hostsessions

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"
)

const (
	// Journalctl is the distribution's journal reader, run with a fixed argument vector (Args).
	Journalctl = "/usr/bin/journalctl"
	// CockpitSession is the program that opens Cockpit's PAM sessions (cockpit-ws's package).
	CockpitSession = "/usr/libexec/cockpit-session"
	// SubcommandRead is the helper's one subcommand: the session events after a cursor. It changes nothing.
	SubcommandRead = "read"
	// MaxScan bounds the journal entries one read takes. Every PAM session of the host matches the journal filter
	// (cron's, sshd's), so a read can end with no Cockpit event and still advance the cursor.
	MaxScan = 4096
	// MaxEvents bounds the events one answer carries.
	MaxEvents = 256
	// maxLine bounds one journal entry in JSON.
	maxLine = 64 << 10
	// maxField bounds the user and the source a record carries.
	maxField = 256
)

// The kinds of session event.
const (
	KindOpened = "opened"
	KindClosed = "closed"
)

// cursorShape is sd_journal_get_cursor's format (systemd src/libsystemd/sd-journal/sd-journal.c):
// s=<seqnum id>;i=<seqnum>;b=<boot id>;m=<monotonic>;t=<realtime>;x=<xor hash>, ids in 32 hexadecimal digits and the
// numbers in lowercase hexadecimal.
var cursorShape = regexp.MustCompile(`^s=[0-9a-f]{32};i=[0-9a-f]{1,16};b=[0-9a-f]{32};m=[0-9a-f]{1,16};t=[0-9a-f]{1,16};x=[0-9a-f]{1,16}$`)

// ValidCursor reports whether c has a journal cursor's shape.
func ValidCursor(c string) bool { return cursorShape.MatchString(c) }

// Request is the helper's document: {"op": "read"} or {"op": "read", "after": "<journal cursor>"}.
type Request struct {
	Op    string `json:"op"`
	After string `json:"after,omitempty"`
}

// Subcommand implements helperschema.Request.
func (r Request) Subcommand() string { return r.Op }

// Operation implements helperschema.Request: a read carries no operation id.
func (r Request) Operation() string { return "" }

// Validate implements helperschema.Request. The cursor reaches journalctl's command line, so it is a cursor's shape
// or it is refused.
func (r Request) Validate() error {
	switch {
	case r.Op == "":
		return &helperschema.InputError{Field: "$.op", Reason: "required: read"}
	case r.Op != SubcommandRead:
		return &helperschema.InputError{Field: "$.op", Reason: "expected read"}
	case r.After != "" && !ValidCursor(r.After):
		return &helperschema.InputError{Field: "$.after", Reason: "expected a journal cursor"}
	}
	return nil
}

// Rules is the helper's admission: read, for the product engine alone.
func Rules() []helperschema.Rule {
	return []helperschema.Rule{{Subcommand: SubcommandRead, Invokers: []helperschema.Invoker{helperschema.Engine}}}
}

// Event is one Cockpit session opened or closed.
type Event struct {
	// Cursor is the journal entry's cursor: the product deduplicates by it and resumes after it.
	Cursor string `json:"cursor"`
	Kind   string `json:"kind"`
	// User is the host account the session is for (acct).
	User string `json:"user"`
	// Source is the address the browser connected from (addr, else hostname), "" when PAM had none.
	Source string `json:"source,omitempty"`
	// Time is the entry's time, RFC 3339 in UTC.
	Time string `json:"time"`
}

// Page is one read's answer.
type Page struct {
	Events []Event `json:"events"`
	// Cursor is the last entry read, "" when there was none: the next read starts after it.
	Cursor string `json:"cursor,omitempty"`
	// More is true when the read stopped at MaxScan or MaxEvents.
	More bool `json:"more"`
}

// Args is journalctl's fixed argument vector for a read after cursor ("" reads from the journal's start): the
// system journal, one JSON object per entry with the three fields the parser reads (journalctl always adds __CURSOR
// and __REALTIME_TIMESTAMP), the session audit records only (_AUDIT_TYPE is matched twice, which journalctl ORs).
func Args(after string) []string {
	args := []string{Journalctl, "--system", "--no-pager", "--quiet", "--output=json",
		"--output-fields=MESSAGE,_TRANSPORT,_AUDIT_TYPE"}
	if after != "" {
		args = append(args, "--after-cursor="+after)
	}
	return append(args, "_TRANSPORT=audit", "_AUDIT_TYPE=1105", "_AUDIT_TYPE=1106")
}

// ErrEntry refuses a line that is not a journal entry with a cursor.
var ErrEntry = errors.New("not a journal entry with a cursor")

// Parse reads one line of journalctl's JSON output. It returns the entry's cursor and, when the entry is a successful
// Cockpit session open or close, its event; ok is false for any other entry, which still advances the cursor.
func Parse(line []byte) (cursor string, event Event, ok bool, err error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(line, &fields) != nil {
		return "", Event{}, false, ErrEntry
	}
	cursor = text(fields["__CURSOR"])
	if !ValidCursor(cursor) {
		return "", Event{}, false, ErrEntry
	}
	if text(fields["_TRANSPORT"]) != "audit" {
		return cursor, Event{}, false, nil
	}
	audit := text(fields["_AUDIT_TYPE"])
	header, record := auditFields(text(fields["MESSAGE"]))
	kind := ""
	switch {
	case audit == "1105" && record["op"] == "PAM:session_open":
		kind = KindOpened
	case audit == "1106" && record["op"] == "PAM:session_close":
		kind = KindClosed
	default:
		return cursor, Event{}, false, nil
	}
	user, okUser := encoded(record["acct"])
	exe, okExe := encoded(record["exe"])
	if !okUser || !okExe || exe != CockpitSession || record["res"] != "success" || !printable(user) || !cockpitSubject(header) {
		return cursor, Event{}, false, nil
	}
	source := ""
	for _, candidate := range []string{record["addr"], record["hostname"]} {
		if candidate != "" && candidate != "?" && printable(candidate) {
			source = candidate
			break
		}
	}
	micros, perr := strconv.ParseInt(text(fields["__REALTIME_TIMESTAMP"]), 10, 64)
	if perr != nil || micros <= 0 {
		return cursor, Event{}, false, nil
	}
	return cursor, Event{Cursor: cursor, Kind: kind, User: user, Source: source,
		Time: time.UnixMicro(micros).UTC().Format(time.RFC3339Nano)}, true, nil
}

// Collect reads journalctl's output until its end, MaxScan entries or MaxEvents events.
func Collect(r io.Reader) (Page, error) {
	page := Page{Events: []Event{}}
	lines := bufio.NewScanner(r)
	lines.Buffer(make([]byte, 0, 4096), maxLine)
	for scanned := 0; lines.Scan(); {
		cursor, event, ok, err := Parse(lines.Bytes())
		if err != nil {
			return Page{}, err
		}
		page.Cursor = cursor
		if ok {
			page.Events = append(page.Events, event)
		}
		if scanned++; scanned >= MaxScan || len(page.Events) >= MaxEvents {
			page.More = true
			return page, nil
		}
	}
	return page, lines.Err()
}

// Command starts argv and returns its standard output and the wait for its end; the caller's context ends it.
type Command func(ctx context.Context, argv []string) (io.ReadCloser, func() error, error)

// Read runs journalctl for the entries after cursor and collects them. A read that stops early ends journalctl, whose
// exit then says nothing; a read that ran to the end needs journalctl's success.
func Read(ctx context.Context, after string, run Command) (Page, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, wait, err := run(ctx, Args(after))
	if err != nil {
		return Page{}, err
	}
	page, err := Collect(out)
	if page.More || err != nil {
		cancel()
	}
	_ = out.Close()
	werr := wait()
	switch {
	case err != nil:
		return Page{}, err
	case !page.More && werr != nil:
		return Page{}, errors.New("journalctl did not finish the read")
	}
	return page, nil
}

// text is a journal field's value when journalctl printed it as one JSON string; an array (a repeated field or
// bytes that are not text) is no value.
func text(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// auditFields splits a user audit record into the kernel's part, the text before msg='...', and the key=value pairs of
// msg='...', as libaudit writes them: space-separated, string values quoted or hexadecimal (audit_log_acct_message).
// A key written twice makes it no record: libaudit writes each key once, and PAM_RHOST, which it writes unencoded as
// hostname=, could otherwise carry a res=, an addr= or an acct= of its own beside the real one.
func auditFields(message string) (string, map[string]string) {
	fields := map[string]string{}
	start := strings.Index(message, " msg='")
	end := strings.LastIndexByte(message, '\'')
	if start < 0 || end <= start+len(" msg='") {
		return "", fields
	}
	for _, token := range strings.Fields(message[start+len(" msg='") : end]) {
		if key, value, ok := strings.Cut(token, "="); ok {
			if _, seen := fields[key]; seen {
				return "", map[string]string{}
			}
			fields[key] = value
		}
	}
	return message[:start], fields
}

// cockpitSessionDomain is the SELinux domain cockpit-session runs in (selinux-policy's cockpit module).
const cockpitSessionDomain = "cockpit_session_t"

// cockpitSubject reports whether the kernel's part of a user audit record names a sender in cockpitSessionDomain.
// Everything inside msg='...', exe= included, is what the sending process wrote, and any process with CAP_AUDIT_WRITE
// can send a USER_START that names cockpit-session: a root container with Docker's default capabilities among them.
// The kernel writes pid=, uid=, auid=, ses= and subj= before msg='...' (audit_log_common_recv_msg), and subj= is the
// sender's SELinux context, which no process outside that domain can claim.
func cockpitSubject(header string) bool {
	for _, token := range strings.Fields(header) {
		if label, ok := strings.CutPrefix(token, "subj="); ok {
			parts := strings.Split(label, ":")
			return len(parts) >= 4 && parts[2] == cockpitSessionDomain
		}
	}
	return false
}

// encoded decodes libaudit's encoding of a string value: "quoted" when it is safe to print, hexadecimal otherwise;
// "?" and an empty value are none.
func encoded(value string) (string, bool) {
	switch {
	case value == "" || value == "?":
		return "", false
	case len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"':
		return value[1 : len(value)-1], true
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return "", false
	}
	return string(raw), true
}

// printable reports whether s is a bounded, non-empty run of printable characters with no space.
func printable(s string) bool {
	if s == "" || len(s) > maxField {
		return false
	}
	for _, r := range s {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}
