// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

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
	"github.com/olivaresai/olivares/appliance/layer/hostsessions"
)

func p31Cursor(seq int) string {
	return fmt.Sprintf("s=0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e;i=%x;b=9f8e7d6c5b4a39281706f5e4d3c2b1a0;m=1a2b3c;t=63f1a2b3c4d5e;x=5e4d3c2b1a09f8e7", seq)
}

func p31JournalLine(seq int, auditType, typeName, op, acct, addr string) string {
	msg := fmt.Sprintf(
		`%s pid=1001 uid=0 auid=1000 ses=2 subj=system_u:system_r:cockpit_session_t:s0 msg='op=%s grantors=pam_unix acct=%q exe="/usr/libexec/cockpit-session" hostname=%s addr=%s terminal=? res=success'`,
		typeName, op, acct, addr, addr,
	)
	raw, _ := json.Marshal(map[string]string{
		"__CURSOR":             p31Cursor(seq),
		"__REALTIME_TIMESTAMP": "1763112345678901",
		"_TRANSPORT":           "audit",
		"_AUDIT_TYPE":          auditType,
		"MESSAGE":              msg,
	})
	return string(raw)
}

func TestHelperDefinitionMetadataP31(t *testing.T) {
	h := helper(nil)
	if h.Name != helperName {
		t.Fatalf("helper Name = %q, want %q", h.Name, helperName)
	}
	wantRules := hostsessions.Rules()
	if len(h.Rules) != len(wantRules) || h.Rules[0].Subcommand != wantRules[0].Subcommand {
		t.Fatalf("helper Rules = %+v, want %+v", h.Rules, wantRules)
	}
	req := h.NewRequest()
	typed, ok := req.(*hostsessions.Request)
	if !ok || typed == nil {
		t.Fatalf("NewRequest() = %T, want non-nil *hostsessions.Request", req)
	}
}

func TestHelperPerformReturnsSessionsJSONP31(t *testing.T) {
	stream := strings.Join([]string{
		p31JournalLine(10, "1105", "USER_START", "PAM:session_open", "alice", "192.0.2.20"),
		p31JournalLine(11, "1106", "USER_END", "PAM:session_close", "alice", "192.0.2.20"),
	}, "\n") + "\n"

	var gotArgv []string
	mockRun := func(_ context.Context, argv []string) (io.ReadCloser, func() error, error) {
		gotArgv = slices.Clone(argv)
		return io.NopCloser(strings.NewReader(stream)), func() error { return nil }, nil
	}

	h := helper(mockRun)
	after := p31Cursor(9)
	resp := h.Perform(context.Background(), helperschema.Peer{UID: 990, Account: "olivares", Unit: "olivares.service", Attested: true}, &hostsessions.Request{
		Op:    hostsessions.SubcommandRead,
		After: after,
	})
	if resp.Result != helperschema.ResultAnswered {
		t.Fatalf("Perform Result = %q (code=%q detail=%q), want %q", resp.Result, resp.Code, resp.Detail, helperschema.ResultAnswered)
	}
	if !slices.Contains(gotArgv, "--after-cursor="+after) {
		t.Fatalf("argv %q did not include after-cursor %q", gotArgv, after)
	}
	var page hostsessions.Page
	if err := json.Unmarshal(resp.Sessions, &page); err != nil {
		t.Fatalf("unmarshal Sessions: %v", err)
	}
	if len(page.Events) != 2 || page.More || page.Cursor != p31Cursor(11) {
		t.Fatalf("page = %+v, want 2 events, more=false, cursor=%q", page, p31Cursor(11))
	}
	if page.Events[0].Kind != hostsessions.KindOpened || page.Events[1].Kind != hostsessions.KindClosed {
		t.Fatalf("unexpected event kinds: %+v", page.Events)
	}
}

func TestHelperPerformReturnsFailedOnRunnerErrorP31(t *testing.T) {
	mockRun := func(_ context.Context, _ []string) (io.ReadCloser, func() error, error) {
		return nil, nil, errors.New("journalctl unavailable")
	}
	h := helper(mockRun)
	resp := h.Perform(context.Background(), helperschema.Peer{}, &hostsessions.Request{Op: hostsessions.SubcommandRead})
	if resp.Result != helperschema.ResultFailed || resp.Code != helperschema.CodeEffectFailed {
		t.Fatalf("resp = %+v, want ResultFailed / CodeEffectFailed", resp)
	}
	if resp.Detail == "" {
		t.Fatal("expected non-empty Detail on runner failure")
	}
}

func TestHelperPerformReturnsFailedOnMalformedJournalLineP31(t *testing.T) {
	mockRun := func(_ context.Context, _ []string) (io.ReadCloser, func() error, error) {
		return io.NopCloser(strings.NewReader("not-json\n")), func() error { return nil }, nil
	}
	h := helper(mockRun)
	resp := h.Perform(context.Background(), helperschema.Peer{}, &hostsessions.Request{Op: hostsessions.SubcommandRead})
	if resp.Result != helperschema.ResultFailed || resp.Code != helperschema.CodeEffectFailed {
		t.Fatalf("resp = %+v, want ResultFailed / CodeEffectFailed", resp)
	}
}

func TestRunCommandFailsOnMissingBinaryP31(t *testing.T) {
	out, wait, err := run(context.Background(), []string{"/nonexistent-p31-journalctl-binary"})
	if err == nil {
		_ = out.Close()
		_ = wait()
		t.Fatal("expected error when starting nonexistent binary")
	}
}
