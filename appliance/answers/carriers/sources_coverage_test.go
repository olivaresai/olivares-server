// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package carriers_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/answers/carriers"
)

func covWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func covOVFEnv(properties string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?><Environment><PropertySection>` + properties + `</PropertySection></Environment>`)
}

type covStubCarrier struct {
	name string
	read func(context.Context) (carriers.Delivery, bool, error)
}

func (c covStubCarrier) Name() string { return c.name }
func (c covStubCarrier) Read(ctx context.Context) (carriers.Delivery, bool, error) {
	return c.read(ctx)
}

func TestReadProtected_CoverageBoundariesAndRejections(t *testing.T) {
	dir := t.TempDir()

	missing := filepath.Join(dir, "missing.json")
	data, ok, err := carriers.ReadProtected(missing, 64)
	if err != nil || ok || data != nil {
		t.Fatalf("missing file: got (%q, %v, %v), want (nil, false, nil)", data, ok, err)
	}

	empty := filepath.Join(dir, "empty.json")
	covWriteFile(t, empty, nil, 0o600)
	exact := filepath.Join(dir, "exact.json")
	covWriteFile(t, exact, []byte("12345678"), 0o644)

	for _, tc := range []struct {
		name  string
		path  string
		limit int64
		want  []byte
	}{
		{"empty file", empty, 8, []byte{}},
		{"exact limit", exact, 8, []byte("12345678")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, found, readErr := carriers.ReadProtected(tc.path, tc.limit)
			if readErr != nil || !found || !bytes.Equal(got, tc.want) {
				t.Fatalf("ReadProtected(%s, %d) = (%q, %v, %v), want (%q, true, nil)",
					tc.path, tc.limit, got, found, readErr, tc.want)
			}
		})
	}

	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.json")
	covWriteFile(t, target, []byte("secret"), 0o600)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	groupWritable := filepath.Join(dir, "group.json")
	covWriteFile(t, groupWritable, []byte("secret"), 0o620)
	worldWritable := filepath.Join(dir, "world.json")
	covWriteFile(t, worldWritable, []byte("secret"), 0o602)
	overLimit := filepath.Join(dir, "over.json")
	covWriteFile(t, overLimit, []byte("123456789"), 0o600)

	for _, tc := range []struct {
		name       string
		path       string
		limit      int64
		wantReason string
	}{
		{"directory", subDir, 64, "is not a regular file"},
		{"symlink", link, 64, "is a symbolic link"},
		{"group writable", groupWritable, 64, "is writable by group or others"},
		{"world writable", worldWritable, 64, "is writable by group or others"},
		{"exceeds limit", overLimit, 8, "is larger than 8 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, found, readErr := carriers.ReadProtected(tc.path, tc.limit)
			var inputErr *carriers.InputError
			if found || got != nil || !errors.As(readErr, &inputErr) {
				t.Fatalf("got (%q, %v, %v), want *InputError", got, found, readErr)
			}
			if inputErr.Ref != tc.path || inputErr.Reason != tc.wantReason {
				t.Fatalf("InputError = %+v, want Ref=%q Reason=%q", inputErr, tc.path, tc.wantReason)
			}
			if wantMsg := tc.path + ": " + tc.wantReason; inputErr.Error() != wantMsg {
				t.Fatalf("Error() = %q, want %q", inputErr.Error(), wantMsg)
			}
		})
	}
}

func TestGuestInfoCarrier_CoverageParsingAndLimits(t *testing.T) {
	payload := []byte(`{"schema_version":"appliance-answers/v1"}`)
	encoded := base64.StdEncoding.EncodeToString(payload)
	wrapped := encoded[:12] + "\n  \t" + encoded[12:]
	exactPayload := bytes.Repeat([]byte("a"), carriers.MaxDocumentBytes)
	overPayload := bytes.Repeat([]byte("a"), carriers.MaxDocumentBytes+1)
	wantRef := carriers.GuestInfoKey + "#" + carriers.OVFProperty

	if got := (carriers.GuestInfoCarrier{}).Name(); got != carriers.GuestInfo {
		t.Fatalf("Name() = %q, want %q", got, carriers.GuestInfo)
	}

	for _, tc := range []struct {
		name       string
		out        []byte
		runErr     error
		wantOK     bool
		wantDoc    []byte
		wantReason string
	}{
		{
			name:   "runner failure reports absent",
			runErr: errors.New("no vmtoolsd"),
			wantOK: false,
		},
		{
			name:   "empty stdout reports absent",
			out:    nil,
			wantOK: false,
		},
		{
			name:   "valid XML without answers property reports absent",
			out:    covOVFEnv(`<Property key="other" value="abc"/>`),
			wantOK: false,
		},
		{
			name:    "whitespace-wrapped base64 decodes cleanly",
			out:     covOVFEnv(`<Property key="` + carriers.OVFProperty + `" value="` + wrapped + `"/>`),
			wantOK:  true,
			wantDoc: payload,
		},
		{
			name:    "exact max document bytes accepted",
			out:     covOVFEnv(`<Property key="` + carriers.OVFProperty + `" value="` + base64.StdEncoding.EncodeToString(exactPayload) + `"/>`),
			wantOK:  true,
			wantDoc: exactPayload,
		},
		{
			name:       "OVF environment larger than 1 MiB refused",
			out:        bytes.Repeat([]byte(" "), (1<<20)+1),
			wantReason: "the OVF environment is larger than 1 MiB",
		},
		{
			name:       "malformed XML refused",
			out:        []byte(`<Environment><PropertySection>`),
			wantReason: "the OVF environment is not well-formed XML",
		},
		{
			name: "duplicate answers property refused",
			out: covOVFEnv(`<Property key="` + carriers.OVFProperty + `" value="` + encoded + `"/>` +
				`<Property key="` + carriers.OVFProperty + `" value="` + encoded + `"/>`),
			wantReason: "the property appears more than once",
		},
		{
			name:       "invalid base64 refused",
			out:        covOVFEnv(`<Property key="` + carriers.OVFProperty + `" value="%%%not-base64%%%"/>`),
			wantReason: "the property is not standard base64",
		},
		{
			name:       "decoded document larger than 64 KiB refused",
			out:        covOVFEnv(`<Property key="` + carriers.OVFProperty + `" value="` + base64.StdEncoding.EncodeToString(overPayload) + `"/>`),
			wantReason: "the decoded document is larger than 64 KiB",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			carrier := carriers.GuestInfoCarrier{
				Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
					if name != "vmtoolsd" || len(args) != 2 || args[0] != "--cmd" || args[1] != "info-get "+carriers.GuestInfoKey {
						t.Fatalf("unexpected command: %s %v", name, args)
					}
					return tc.out, tc.runErr
				},
			}
			got, ok, err := carrier.Read(context.Background())
			if tc.wantReason != "" {
				var inputErr *carriers.InputError
				if ok || !errors.As(err, &inputErr) || inputErr.Ref != wantRef || inputErr.Reason != tc.wantReason {
					t.Fatalf("got (%+v, %v, %v), want *InputError{Ref:%q Reason:%q}", got, ok, err, wantRef, tc.wantReason)
				}
				return
			}
			if err != nil || ok != tc.wantOK {
				t.Fatalf("got (%+v, %v, %v), want ok=%v err=nil", got, ok, err, tc.wantOK)
			}
			if tc.wantOK {
				if got.Carrier != carriers.GuestInfo || got.Ref != wantRef || !bytes.Equal(got.Document, tc.wantDoc) {
					t.Fatalf("unexpected delivery: carrier=%q ref=%q docLen=%d", got.Carrier, got.Ref, len(got.Document))
				}
			}
		})
	}
}

func TestCredentialAndFileCarriers_CoverageAbsenceAndInstalledOrder(t *testing.T) {
	if got := (carriers.CredentialCarrier{}).Name(); got != carriers.Credential {
		t.Fatalf("CredentialCarrier.Name() = %q, want %q", got, carriers.Credential)
	}
	if d, ok, err := (carriers.CredentialCarrier{Dir: ""}).Read(context.Background()); err != nil || ok || d.Carrier != "" {
		t.Fatalf("empty credential dir: got (%+v, %v, %v), want absent", d, ok, err)
	}

	emptyDir := t.TempDir()
	if d, ok, err := (carriers.CredentialCarrier{Dir: emptyDir}).Read(context.Background()); err != nil || ok || d.Carrier != "" {
		t.Fatalf("missing credential file: got (%+v, %v, %v), want absent", d, ok, err)
	}

	badDir := t.TempDir()
	badCred := filepath.Join(badDir, carriers.CredentialName)
	covWriteFile(t, badCred, []byte(`{}`), 0o666)
	var inputErr *carriers.InputError
	if _, ok, err := (carriers.CredentialCarrier{Dir: badDir}).Read(context.Background()); ok || !errors.As(err, &inputErr) {
		t.Fatalf("world-writable credential: got ok=%v err=%v, want *InputError", ok, err)
	}

	fc := carriers.FileCarrier{Label: carriers.NoCloud, Path: filepath.Join(emptyDir, "absent.json")}
	if fc.Name() != carriers.NoCloud {
		t.Fatalf("FileCarrier.Name() = %q, want %q", fc.Name(), carriers.NoCloud)
	}
	if _, ok, err := fc.Read(context.Background()); err != nil || ok {
		t.Fatalf("missing file carrier: got ok=%v err=%v, want absent", ok, err)
	}

	installed := carriers.Installed("/run/credentials/example", nil)
	wantOrder := []string{carriers.Credential, carriers.GuestInfo, carriers.NoCloud, carriers.File}
	if len(installed) != len(wantOrder) {
		t.Fatalf("Installed returned %d carriers, want %d", len(installed), len(wantOrder))
	}
	for i, wantName := range wantOrder {
		if installed[i].Name() != wantName {
			t.Fatalf("Installed[%d].Name() = %q, want %q", i, installed[i].Name(), wantName)
		}
	}
}

func TestSelectionAndErrors_CoverageTable(t *testing.T) {
	dir := t.TempDir()

	if got, err := carriers.Selection(filepath.Join(dir, "absent")); err != nil || got != "" {
		t.Fatalf("absent selection: got (%q, %v), want (\"\", nil)", got, err)
	}

	for _, tc := range []struct {
		name    string
		content string
		want    string
		wantErr string
	}{
		{"nocloud", "nocloud\n", carriers.NoCloud, ""},
		{"guestinfo with spaces", "  guestinfo \t\n", carriers.GuestInfo, ""},
		{"systemd-credential", "systemd-credential\n", carriers.Credential, ""},
		{"file", "file", carriers.File, ""},
		{"empty content", "   \n", "", "names no known carrier"},
		{"unknown carrier", "env\n", "", "names no known carrier"},
		{"uppercase carrier", "FILE\n", "", "names no known carrier"},
		{"oversized selection", strings.Repeat("a", 65), "", "is larger than 64 bytes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_"))
			covWriteFile(t, path, []byte(tc.content), 0o600)
			got, err := carriers.Selection(path)
			if tc.wantErr != "" {
				var inputErr *carriers.InputError
				if !errors.As(err, &inputErr) || inputErr.Ref != path || inputErr.Reason != tc.wantErr {
					t.Fatalf("Selection = (%q, %v), want *InputError{Ref:%q Reason:%q}", got, err, path, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("Selection = (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}

	sentinel := errors.New("bad field")
	inv := &carriers.InvalidError{Delivery: "file:/etc/answers.json", Err: sentinel}
	if inv.Error() != "file:/etc/answers.json: bad field" || !errors.Is(inv, sentinel) {
		t.Fatalf("InvalidError formatting/unwrap failed: %q, unwrap=%v", inv.Error(), errors.Unwrap(inv))
	}

	conflict := &carriers.ConflictError{Carriers: []string{carriers.File, carriers.NoCloud}}
	if !strings.Contains(conflict.Error(), "file, nocloud") || !strings.Contains(conflict.Error(), carriers.SelectionPath) {
		t.Fatalf("ConflictError.Error() = %q", conflict.Error())
	}

	if _, err := carriers.Comparable([]byte(`{not-json}`)); err == nil {
		t.Fatal("Comparable accepted invalid JSON")
	}

	readFailure := &carriers.InputError{Ref: "/bad", Reason: "cannot be read"}
	failing := covStubCarrier{
		name: carriers.NoCloud,
		read: func(context.Context) (carriers.Delivery, bool, error) {
			return carriers.Delivery{}, false, readFailure
		},
	}
	absent := covStubCarrier{
		name: carriers.File,
		read: func(context.Context) (carriers.Delivery, bool, error) {
			return carriers.Delivery{}, false, nil
		},
	}
	if _, err := carriers.Resolve(context.Background(), "", failing, absent); !errors.Is(err, readFailure) {
		t.Fatalf("Resolve did not propagate read error: %v", err)
	}
	if _, err := carriers.Resolve(context.Background(), carriers.File, failing, absent); !errors.Is(err, carriers.ErrNoCarrier) {
		t.Fatalf("selected carrier should ignore failing unselected carrier and report ErrNoCarrier, got %v", err)
	}
}
