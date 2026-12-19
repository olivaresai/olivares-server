// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package carriers

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type p32StaticCarrier struct {
	name     string
	delivery Delivery
	present  bool
	err      error
}

func (c p32StaticCarrier) Name() string { return c.name }

func (c p32StaticCarrier) Read(context.Context) (Delivery, bool, error) {
	return c.delivery, c.present, c.err
}

func p32ValidLocalAnswersJSON(source, hostname string) []byte {
	return []byte(`{
		"schema_version": "appliance-answers/v1",
		"source": "` + source + `",
		"host": {
			"owner": "local",
			"hostname": "` + hostname + `",
			"network": {"mode": "dhcp"},
			"time": {"timezone": "UTC", "servers": ["ntp.example.com"]},
			"ssh_authorized_keys": []
		},
		"product": {
			"storage_profile": "single-node-prod",
			"public_console_url": "",
			"update_channel": "stable",
			"node_role": "control"
		}
	}`)
}

func TestResolveAgreementConflictAndSelectionP32(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	docA := p32ValidLocalAnswersJSON("file", "node-a.example.com")
	docASame := p32ValidLocalAnswersJSON("file", "NODE-A.example.com")
	docB := p32ValidLocalAnswersJSON("file", "node-b.example.com")

	// Empty carriers -> ErrNoCarrier.
	if _, err := Resolve(ctx, "", p32StaticCarrier{name: File}); !errors.Is(err, ErrNoCarrier) {
		t.Fatalf("Resolve(none) = %v, want ErrNoCarrier", err)
	}
	if _, err := Resolve(ctx, NoCloud, p32StaticCarrier{name: File, present: true, delivery: Delivery{Carrier: File, Ref: "/f", Document: docA}}); !errors.Is(err, ErrNoCarrier) {
		t.Fatalf("Resolve(selected absent) = %v, want ErrNoCarrier", err)
	}

	// Two carriers with canonically identical documents agree.
	got, err := Resolve(ctx, "",
		p32StaticCarrier{name: File, present: true, delivery: Delivery{Carrier: File, Ref: FilePath, Document: docA}},
		p32StaticCarrier{name: Credential, present: true, delivery: Delivery{Carrier: Credential, Ref: CredentialName, Document: docASame}},
	)
	if err != nil {
		t.Fatalf("Resolve(agreeing carriers) = %v", err)
	}
	if got.String() != File+":"+FilePath {
		t.Fatalf("Delivery.String() = %q", got.String())
	}

	// Disagreeing carriers produce ConflictError with sorted carrier names.
	_, err = Resolve(ctx, "",
		p32StaticCarrier{name: NoCloud, present: true, delivery: Delivery{Carrier: NoCloud, Ref: NoCloudPath, Document: docA}},
		p32StaticCarrier{name: File, present: true, delivery: Delivery{Carrier: File, Ref: FilePath, Document: docB}},
	)
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("Resolve(conflict) = %v, want *ConflictError", err)
	}
	if len(conflict.Carriers) != 2 || conflict.Carriers[0] != File || conflict.Carriers[1] != NoCloud {
		t.Fatalf("ConflictError.Carriers = %v", conflict.Carriers)
	}
	if !strings.Contains(conflict.Error(), SelectionPath) {
		t.Fatalf("ConflictError.Error() = %q", conflict.Error())
	}

	// Explicit selection picks only the named carrier and ignores the conflicting one.
	got, err = Resolve(ctx, NoCloud,
		p32StaticCarrier{name: NoCloud, present: true, delivery: Delivery{Carrier: NoCloud, Ref: NoCloudPath, Document: docA}},
		p32StaticCarrier{name: File, present: true, delivery: Delivery{Carrier: File, Ref: FilePath, Document: docB}},
	)
	if err != nil || got.Carrier != NoCloud {
		t.Fatalf("Resolve(selected=nocloud) = (%+v, %v)", got, err)
	}

	// Invalid document wraps into InvalidError.
	_, err = Resolve(ctx, "", p32StaticCarrier{
		name:     File,
		present:  true,
		delivery: Delivery{Carrier: File, Ref: "/bad", Document: []byte(`{"bad":true}`)},
	})
	var inv *InvalidError
	if !errors.As(err, &inv) || inv.Unwrap() == nil || !strings.Contains(inv.Error(), "file:/bad:") {
		t.Fatalf("Resolve(invalid doc) = %v, want *InvalidError", err)
	}
}

func TestReadProtectedAndSelectionErrorsP32(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	// Missing file -> (nil, false, nil).
	data, ok, err := ReadProtected(filepath.Join(dir, "missing"), 64)
	if err != nil || ok || data != nil {
		t.Fatalf("ReadProtected(missing) = (%v, %v, %v)", data, ok, err)
	}

	// Regular 0600 file -> succeeds.
	goodPath := filepath.Join(dir, "good")
	if err := os.WriteFile(goodPath, []byte("nocloud\n"), 0o600); err != nil {
		t.Fatalf("write good: %v", err)
	}
	data, ok, err = ReadProtected(goodPath, 64)
	if err != nil || !ok || string(data) != "nocloud\n" {
		t.Fatalf("ReadProtected(good) = (%q, %v, %v)", data, ok, err)
	}

	// Selection reads valid carrier name and rejects unknown names.
	sel, err := Selection(goodPath)
	if err != nil || sel != NoCloud {
		t.Fatalf("Selection(nocloud) = (%q, %v)", sel, err)
	}
	sel, err = Selection(filepath.Join(dir, "absent"))
	if err != nil || sel != "" {
		t.Fatalf("Selection(absent) = (%q, %v)", sel, err)
	}
	badSelPath := filepath.Join(dir, "bad-sel")
	if err := os.WriteFile(badSelPath, []byte("unknown-carrier\n"), 0o600); err != nil {
		t.Fatalf("write bad-sel: %v", err)
	}
	if _, err := Selection(badSelPath); err == nil || !strings.Contains(err.Error(), "names no known carrier") {
		t.Fatalf("Selection(unknown) = %v", err)
	}

	// Oversized file is refused.
	if _, _, err := ReadProtected(goodPath, 3); err == nil || !strings.Contains(err.Error(), "larger than 3 bytes") {
		t.Fatalf("ReadProtected(oversized) = %v", err)
	}

	// Symlink, directory, and group-writable file are refused.
	linkPath := filepath.Join(dir, "link")
	if err := os.Symlink(goodPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := ReadProtected(linkPath, 64); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("ReadProtected(symlink) = %v", err)
	}
	if _, _, err := ReadProtected(dir, 64); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("ReadProtected(dir) = %v", err)
	}
	writablePath := filepath.Join(dir, "writable")
	if err := os.WriteFile(writablePath, []byte("x"), 0o600); err != nil {
		t.Fatalf("write writable: %v", err)
	}
	if err := os.Chmod(writablePath, 0o660); err != nil {
		t.Fatalf("chmod writable: %v", err)
	}
	if _, _, err := ReadProtected(writablePath, 64); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("ReadProtected(writable) = %v", err)
	}
}

func TestGuestInfoCarrierParsingAndLimitsP32(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if (GuestInfoCarrier{}).Name() != GuestInfo {
		t.Fatalf("GuestInfoCarrier.Name() = %q", (GuestInfoCarrier{}).Name())
	}

	// Absent when runner returns error or empty output.
	c := GuestInfoCarrier{Run: func(context.Context, string, ...string) ([]byte, error) {
		return nil, errors.New("no vmtoolsd")
	}}
	if _, ok, err := c.Read(ctx); err != nil || ok {
		t.Fatalf("GuestInfoCarrier(err) = (%v, %v), want (false, nil)", ok, err)
	}

	// Valid OVF XML with whitespace-wrapped base64 payload.
	payload := `{"hello":"world"}`
	b64 := base64.StdEncoding.EncodeToString([]byte(payload))
	xmlDoc := `<Environment><PropertySection><Property key="` + OVFProperty + `" value=" ` + b64[:4] + "\n" + b64[4:] + ` "/></PropertySection></Environment>`
	c = GuestInfoCarrier{Run: func(context.Context, string, ...string) ([]byte, error) {
		return []byte(xmlDoc), nil
	}}
	del, ok, err := c.Read(ctx)
	if err != nil || !ok || string(del.Document) != payload || del.Carrier != GuestInfo {
		t.Fatalf("GuestInfoCarrier(valid) = (%+v, %v, %v)", del, ok, err)
	}

	// Missing property -> absent without error.
	c = GuestInfoCarrier{Run: func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`<Environment><PropertySection><Property key="other" value="abc"/></PropertySection></Environment>`), nil
	}}
	if _, ok, err := c.Read(ctx); err != nil || ok {
		t.Fatalf("GuestInfoCarrier(missing property) = (%v, %v)", ok, err)
	}

	// Duplicate property, malformed XML, invalid base64, and oversized environment -> InputError.
	errCases := []struct {
		name string
		out  []byte
		want string
	}{
		{"duplicate", []byte(`<Environment><PropertySection><Property key="` + OVFProperty + `" value="YQ=="/><Property key="` + OVFProperty + `" value="Yg=="/></PropertySection></Environment>`), "more than once"},
		{"bad-xml", []byte(`<Environment><broken`), "not well-formed XML"},
		{"bad-b64", []byte(`<Environment><PropertySection><Property key="` + OVFProperty + `" value="!!!not-base64!!!"/></PropertySection></Environment>`), "not standard base64"},
		{"oversized-env", make([]byte, maxEnvironmentBytes+1), "larger than 1 MiB"},
	}
	for _, tc := range errCases {
		gc := GuestInfoCarrier{Run: func(context.Context, string, ...string) ([]byte, error) { return tc.out, nil }}
		_, _, err := gc.Read(ctx)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: Read() = %v, want substring %q", tc.name, err, tc.want)
		}
	}
}

func TestFileAndCredentialCarriersAndInstalledP32(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()

	// FileCarrier
	fp := filepath.Join(dir, "answers.json")
	doc := p32ValidLocalAnswersJSON("file", "node.example.com")
	if err := os.WriteFile(fp, doc, 0o600); err != nil {
		t.Fatalf("write answers.json: %v", err)
	}
	fc := FileCarrier{Label: File, Path: fp}
	if fc.Name() != File {
		t.Fatalf("FileCarrier.Name() = %q", fc.Name())
	}
	del, ok, err := fc.Read(ctx)
	if err != nil || !ok || del.Ref != fp || string(del.Document) != string(doc) {
		t.Fatalf("FileCarrier.Read() = (%+v, %v, %v)", del, ok, err)
	}

	// CredentialCarrier empty dir -> absent; populated dir -> reads CredentialName.
	emptyCred := CredentialCarrier{}
	if emptyCred.Name() != Credential {
		t.Fatalf("CredentialCarrier.Name() = %q", emptyCred.Name())
	}
	if _, ok, err := emptyCred.Read(ctx); err != nil || ok {
		t.Fatalf("CredentialCarrier(empty).Read() = (%v, %v)", ok, err)
	}
	credPath := filepath.Join(dir, CredentialName)
	if err := os.WriteFile(credPath, doc, 0o600); err != nil {
		t.Fatalf("write credential: %v", err)
	}
	cc := CredentialCarrier{Dir: dir}
	del, ok, err = cc.Read(ctx)
	if err != nil || !ok || del.Ref != CredentialName || del.Carrier != Credential {
		t.Fatalf("CredentialCarrier.Read() = (%+v, %v, %v)", del, ok, err)
	}

	installed := Installed(dir, ExecRunner)
	if len(installed) != 4 || installed[0].Name() != Credential || installed[1].Name() != GuestInfo || installed[2].Name() != NoCloud || installed[3].Name() != File {
		t.Fatalf("unexpected Installed carriers order: %d", len(installed))
	}
}

func TestExecRunnerUnlistedProgramAndErrorsP32(t *testing.T) {
	t.Parallel()

	if _, err := ExecRunner(context.Background(), "/bin/sh", "-c", "true"); !errors.Is(err, ErrUnlistedProgram) {
		t.Fatalf("ExecRunner(unlisted) = %v, want ErrUnlistedProgram", err)
	}
	if _, err := ExecRunner(context.Background(), "vmware-rpctool"); !errors.Is(err, ErrUnlistedProgram) {
		t.Fatalf("ExecRunner(vmware-rpctool) = %v, want ErrUnlistedProgram", err)
	}
	ie := &InputError{Ref: "ref", Reason: "bad"}
	if ie.Error() != "ref: bad" {
		t.Fatalf("InputError.Error() = %q", ie.Error())
	}
}
