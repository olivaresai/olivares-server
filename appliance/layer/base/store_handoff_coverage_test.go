// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func covStoreWriteFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func covBaseEd25519Key(seed byte) string {
	blob := make([]byte, 51)
	binary.BigEndian.PutUint32(blob[0:4], 11)
	copy(blob[4:15], "ssh-ed25519")
	binary.BigEndian.PutUint32(blob[15:19], 32)
	for i := 19; i < 51; i++ {
		blob[i] = seed + byte(i)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob)
}

func covAnswersBytes(t *testing.T, source string, management []string) []byte {
	t.Helper()
	hostMap := map[string]any{
		"owner":    "cloud-init",
		"hostname": "appliance.example.test",
		"network":  map[string]any{"mode": "dhcp"},
		"time": map[string]any{
			"timezone": "UTC",
			"servers":  []string{"time.example.test"},
		},
		"ssh_authorized_keys": []string{covBaseEd25519Key(5)},
	}
	if management != nil {
		hostMap["management_interfaces"] = management
	}
	doc := map[string]any{
		"schema_version": "appliance-answers/v1",
		"source":         source,
		"host":           hostMap,
		"product": map[string]any{
			"storage_profile":    "single-node-prod",
			"public_console_url": "https://console.example.test",
			"update_channel":     "stable",
			"node_role":          "control",
		},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestStore_LoadSaveMarkReadyAndSchemaErrors(t *testing.T) {
	t.Run("missing record reports absent", func(t *testing.T) {
		store := Store{Dir: t.TempDir()}
		rec, found, err := store.Load()
		if err != nil || found || rec.Schema != "" {
			t.Fatalf("Load() = (%+v, %v, %v), want absent", rec, found, err)
		}
	})

	t.Run("malformed JSON and unknown schema refuse leaving file intact", func(t *testing.T) {
		dir := t.TempDir()
		store := Store{Dir: dir}
		path := filepath.Join(dir, recordFile)

		covStoreWriteFile(t, path, []byte("{not-json"), 0o600)
		if _, found, err := store.Load(); err == nil || found || !strings.Contains(err.Error(), "unreadable") {
			t.Fatalf("malformed record: got found=%v err=%v", found, err)
		}
		if raw, err := os.ReadFile(path); err != nil || string(raw) != "{not-json" {
			t.Fatalf("malformed record was modified: %q %v", raw, err)
		}

		future := `{"schema":"olivares-appliance-firstboot/v99","state":"ready","completed":[],"observed_at":"2026-10-01T00:00:00Z"}`
		covStoreWriteFile(t, path, []byte(future), 0o600)
		_, found, err := store.Load()
		var schemaErr *SchemaError
		if found || !errors.As(err, &schemaErr) || schemaErr.Found != "olivares-appliance-firstboot/v99" {
			t.Fatalf("unknown schema: got found=%v err=%v, want *SchemaError", found, err)
		}
		if !strings.Contains(schemaErr.Error(), "olivares-appliance-firstboot/v99") || !strings.Contains(schemaErr.Error(), recordSchema) {
			t.Fatalf("SchemaError.Error() = %q", schemaErr.Error())
		}
	})

	t.Run("ProductMayHaveStarted derivation table", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rec  Record
			want bool
		}{
			{
				name: "applying start-services derives true",
				rec:  Record{Schema: recordSchema, State: Applying, Stage: StageStartServices, Observed: "2026-10-01T00:00:00Z"},
				want: true,
			},
			{
				name: "completed start-services derives true",
				rec: Record{
					Schema:    recordSchema,
					State:     Ready,
					Completed: []Completed{{Stage: StageStartServices, Effect: "started"}},
					Observed:  "2026-10-01T00:00:00Z",
				},
				want: true,
			},
			{
				name: "refused at start-services stays false",
				rec:  Record{Schema: recordSchema, State: Refused, Stage: StageStartServices, Observed: "2026-10-01T00:00:00Z"},
				want: false,
			},
			{
				name: "applying earlier stage stays false",
				rec:  Record{Schema: recordSchema, State: Applying, Stage: StageFirewall, Observed: "2026-10-01T00:00:00Z"},
				want: false,
			},
			{
				name: "persisted true flag stays true",
				rec:  Record{Schema: recordSchema, State: Refused, Stage: StageValidate, ProductMayHaveStarted: true, Observed: "2026-10-01T00:00:00Z"},
				want: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := Store{Dir: t.TempDir()}
				if err := store.Save(tc.rec); err != nil {
					t.Fatal(err)
				}
				got, found, err := store.Load()
				if err != nil || !found {
					t.Fatalf("Load() = (%+v, %v, %v)", got, found, err)
				}
				if got.ProductMayHaveStarted != tc.want {
					t.Fatalf("ProductMayHaveStarted = %v, want %v", got.ProductMayHaveStarted, tc.want)
				}
			})
		}
	})

	t.Run("Save normalizes nil Completed and MarkReady writes observed timestamp", func(t *testing.T) {
		dir := t.TempDir()
		store := Store{Dir: dir}
		rec := Record{Schema: recordSchema, State: Ready, Observed: "2026-10-01T12:34:56Z"}
		if err := store.Save(rec); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, recordFile))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"completed": []`) {
			t.Fatalf("nil Completed was not serialized as empty array: %s", raw)
		}
		if err := store.MarkReady(rec); err != nil {
			t.Fatal(err)
		}
		marker, err := os.ReadFile(filepath.Join(dir, readyFile))
		if err != nil || string(marker) != "2026-10-01T12:34:56Z\n" {
			t.Fatalf("ready marker = (%q, %v)", marker, err)
		}
		info, err := os.Lstat(filepath.Join(dir, readyFile))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("ready marker mode = %o (%v), want 0600", info.Mode().Perm(), err)
		}
	})
}

func TestStore_LockAndStagedWriteSecurity(t *testing.T) {
	t.Run("Lock serializes concurrent runs and rejects writable directory", func(t *testing.T) {
		privateDir := filepath.Join(t.TempDir(), "state")
		store := Store{Dir: privateDir}
		unlock, err := store.Lock()
		if err != nil {
			t.Fatalf("first Lock failed: %v", err)
		}
		if _, err := store.Lock(); err == nil || !strings.Contains(err.Error(), "holds the lock") {
			t.Fatalf("second Lock should refuse while held, got %v", err)
		}
		unlock()

		unlock2, err := store.Lock()
		if err != nil {
			t.Fatalf("Lock after unlock failed: %v", err)
		}
		unlock2()

		looseDir := filepath.Join(t.TempDir(), "loose")
		if err := os.Mkdir(looseDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(looseDir, 0o775); err != nil {
			t.Fatal(err)
		}
		if _, err := (Store{Dir: looseDir}).Lock(); err == nil || !strings.Contains(err.Error(), "only its owner can write") {
			t.Fatalf("group-writable state dir accepted: %v", err)
		}
	})

	t.Run("writeStaged publishes atomically and refuses symlinks and hardlinks", func(t *testing.T) {
		dir := t.TempDir()
		covStoreWriteFile(t, filepath.Join(dir, "token.new"), []byte("stale-leftover"), 0o600)
		if err := writeStaged(dir, "token", []byte("fresh-value\n"), 0o600); err != nil {
			t.Fatalf("writeStaged over leftover failed: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dir, "token"))
		if err != nil || string(got) != "fresh-value\n" {
			t.Fatalf("staged target = (%q, %v)", got, err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "token.new")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("staging file was left behind: %v", err)
		}

		// Plant a symlink at the fixed staging name.
		symlinkDir := t.TempDir()
		victim := filepath.Join(symlinkDir, "victim")
		covStoreWriteFile(t, victim, []byte("untouched"), 0o600)
		if err := os.Symlink(victim, filepath.Join(symlinkDir, "secret.new")); err != nil {
			t.Fatal(err)
		}
		if err := writeStaged(symlinkDir, "secret", []byte("overwrite"), 0o600); err == nil {
			t.Fatal("writeStaged followed symlink at staging path")
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != "untouched" {
			t.Fatalf("symlink victim was modified: %q %v", got, err)
		}

		// Plant a hardlink at the fixed staging name (nlink == 2).
		hardlinkDir := t.TempDir()
		other := filepath.Join(hardlinkDir, "other")
		covStoreWriteFile(t, other, []byte("keep"), 0o600)
		if err := os.Link(other, filepath.Join(hardlinkDir, "secret.new")); err != nil {
			t.Fatal(err)
		}
		if err := writeStaged(hardlinkDir, "secret", []byte("overwrite"), 0o600); err == nil || !strings.Contains(err.Error(), "not private") {
			t.Fatalf("writeStaged accepted hardlinked staging file: %v", err)
		}
		if got, err := os.ReadFile(other); err != nil || string(got) != "keep" {
			t.Fatalf("hardlink peer was modified: %q %v", got, err)
		}

		info, err := os.Lstat(other)
		if err != nil {
			t.Fatal(err)
		}
		if !ownedByThisAccount(info) || !ownedByUID(info, os.Geteuid()) || ownedByUID(info, os.Geteuid()+1) {
			t.Fatal("ownership helpers returned unexpected results")
		}
	})
}

func TestHostSettingsHandoff_CoverageApplyVerifyAndUpgrades(t *testing.T) {
	t.Run("ownHostOwnerConfig accepts current and earlier formats only", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data string
			want bool
		}{
			{"current", hostOwnerConfig, true},
			{"earlier", earlierHostOwnerConfig, true},
			{"modified", hostOwnerConfig + "extra: true\n", false},
			{"empty", "", false},
		} {
			if got := ownHostOwnerConfig([]byte(tc.data)); got != tc.want {
				t.Errorf("%s: ownHostOwnerConfig = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("local handoff writes no file and verifies cloud-init absence or disabled marker", func(t *testing.T) {
		root := t.TempDir()
		step := HostSettingsHandoff{Host: Host{Root: root}}
		eff, err := step.Apply(context.Background(), Input{Answers: Answers{Owner: "local"}})
		if err != nil || eff != localHandoff {
			t.Fatalf("local Apply = (%q, %v), want (%q, nil)", eff, err, localHandoff)
		}
		if _, err := os.Lstat(step.Host.path(HostOwnerFile)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("local handoff created HostOwnerFile: %v", err)
		}
		if err := step.Verify(context.Background(), Input{}, localHandoff); err != nil {
			t.Fatalf("Verify without cloud-init failed: %v", err)
		}

		// Installing cloud-init without disabled marker causes refusal.
		covStoreWriteFile(t, step.Host.path(cloudInitProgram), []byte("#!/bin/sh\n"), 0o755)
		var out *Outcome
		if err := step.Verify(context.Background(), Input{}, localHandoff); !errors.As(err, &out) || out.State != Refused {
			t.Fatalf("Verify with enabled cloud-init = %v, want refused *Outcome", err)
		}
		// Adding cloud-init.disabled clears the refusal.
		covStoreWriteFile(t, step.Host.path(cloudInitDisabledFile), nil, 0o644)
		if err := step.Verify(context.Background(), Input{}, localHandoff); err != nil {
			t.Fatalf("Verify with disabled cloud-init failed: %v", err)
		}
	})

	t.Run("Apply refuses foreign content or unreadable owner file", func(t *testing.T) {
		conflictRoot := t.TempDir()
		step := HostSettingsHandoff{Host: Host{Root: conflictRoot}}
		covStoreWriteFile(t, step.Host.path(HostOwnerFile), []byte("network: {config: enabled}\n"), 0o644)
		var out *Outcome
		if _, err := step.Apply(context.Background(), Input{Answers: Answers{Owner: "cloud-init"}}); !errors.As(err, &out) || out.Reason != "host_owner_file_conflict" {
			t.Fatalf("foreign owner file: got %v, want host_owner_file_conflict", err)
		}

		unreadableRoot := t.TempDir()
		step2 := HostSettingsHandoff{Host: Host{Root: unreadableRoot}}
		covStoreWriteFile(t, step2.Host.path(HostOwnerFile), []byte(hostOwnerConfig), 0o666)
		if _, err := step2.Apply(context.Background(), Input{Answers: Answers{Owner: "cloud-init"}}); !errors.As(err, &out) || out.Reason != "host_owner_file_unreadable" {
			t.Fatalf("world-writable owner file: got %v, want host_owner_file_unreadable", err)
		}
	})

	t.Run("Verify refuses changed permissions, content, or recorded effect", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			content  string
			mode     os.FileMode
			recorded Effect
		}{
			{"wrong permissions", hostOwnerConfig, 0o600, "host_settings_owner: appliance"},
			{"modified content", "tampered\n", 0o644, "host_settings_owner: appliance"},
			{"wrong recorded effect", hostOwnerConfig, 0o644, "host_settings_owner: other"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				step := HostSettingsHandoff{Host: Host{Root: root}}
				covStoreWriteFile(t, step.Host.path(HostOwnerFile), []byte(tc.content), tc.mode)
				var out *Outcome
				if err := step.Verify(context.Background(), Input{}, tc.recorded); !errors.As(err, &out) || out.Reason != "host_owner_file_changed" {
					t.Fatalf("Verify = %v, want host_owner_file_changed", err)
				}
			})
		}
	})

	t.Run("HandOverHostSettings refuses unverified or conflicting records", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			rec        *Record
			wantReason string
		}{
			{
				name:       "no record",
				rec:        nil,
				wantReason: "host_settings_not_verified",
			},
			{
				name: "missing StageHostSettings",
				rec: &Record{
					Schema:    recordSchema,
					State:     Applying,
					Completed: []Completed{{Stage: StageIdentity, Effect: "ok"}},
					Observed:  "2026-10-01T00:00:00Z",
				},
				wantReason: "host_settings_not_verified",
			},
			{
				name: "HostSettingsOwner set without StageHostHandoff",
				rec: &Record{
					Schema:            recordSchema,
					State:             Ready,
					Completed:         []Completed{{Stage: StageHostSettings, Effect: localHostSettings}},
					HostSettingsOwner: "other",
					Observed:          "2026-10-01T00:00:00Z",
				},
				wantReason: "host_owner_record_conflict",
			},
			{
				name: "StageHostHandoff completed with wrong HostSettingsOwner",
				rec: &Record{
					Schema: recordSchema,
					State:  Ready,
					Completed: []Completed{
						{Stage: StageHostSettings, Effect: localHostSettings},
						{Stage: StageHostHandoff, Effect: localHandoff},
					},
					HostSettingsOwner: "cloud-init",
					Observed:          "2026-10-01T00:00:00Z",
				},
				wantReason: "host_owner_record_conflict",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				store := Store{Dir: filepath.Join(root, "state")}
				if err := os.MkdirAll(store.Dir, 0o700); err != nil {
					t.Fatal(err)
				}
				if tc.rec != nil {
					if err := store.Save(*tc.rec); err != nil {
						t.Fatal(err)
					}
				}
				var out *Outcome
				_, err := HandOverHostSettings(context.Background(), store, HostSettingsHandoff{Host: Host{Root: root}})
				if !errors.As(err, &out) || out.Reason != tc.wantReason {
					t.Fatalf("HandOverHostSettings = %v, want %q", err, tc.wantReason)
				}
			})
		}
	})
}

func TestNewInputAndManagementSelection_CoverageTable(t *testing.T) {
	docFile := covAnswersBytes(t, "file", []string{"eth1", "eth0"})
	docNoCloud := covAnswersBytes(t, "nocloud", []string{"eth1", "eth0"})

	in1, err := NewInput("file:/etc/answers.json", "", docFile)
	if err != nil {
		t.Fatalf("NewInput(file) failed: %v", err)
	}
	in2, err := NewInput("nocloud:/etc/nocloud.json", "", docNoCloud)
	if err != nil {
		t.Fatalf("NewInput(nocloud) failed: %v", err)
	}
	if in1.Digest != in2.Digest {
		t.Fatalf("advisory source changed digest: %s vs %s", in1.Digest, in2.Digest)
	}
	inSelected, err := NewInput("file:/etc/answers.json", "file", docFile)
	if err != nil {
		t.Fatal(err)
	}
	if inSelected.Digest == in1.Digest {
		t.Fatal("explicit carrier selection did not change input digest")
	}
	if !slices.Equal(in1.Answers.ManagementInterfaces, []string{"eth0", "eth1"}) {
		t.Fatalf("ManagementInterfaces = %v, want [eth0 eth1]", in1.Answers.ManagementInterfaces)
	}

	var out *Outcome
	if _, err := NewInput("file:/bad", "", []byte(`{bad-json}`)); !errors.As(err, &out) || out.State != Refused || !strings.HasPrefix(out.Reason, "the answers were refused at ") {
		t.Fatalf("invalid document: got %v, want refused *Outcome", err)
	}

	bTrue, bFalse := true, false
	sLocal, sMgmt := "local", "management"
	ifaces := []string{"eth0", "eth1"}
	for _, tc := range []struct {
		name   string
		portal *legacyPortal
		want   []string
	}{
		{"nil portal preserves interfaces", nil, ifaces},
		{"enabled true listen management preserves interfaces", &legacyPortal{Enabled: &bTrue, Listen: &sMgmt}, ifaces},
		{"enabled nil drops interfaces", &legacyPortal{Listen: &sMgmt}, nil},
		{"enabled false drops interfaces", &legacyPortal{Enabled: &bFalse, Listen: &sMgmt}, nil},
		{"listen nil drops interfaces", &legacyPortal{Enabled: &bTrue}, nil},
		{"listen local drops interfaces", &legacyPortal{Enabled: &bTrue, Listen: &sLocal}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := managementSelection(tc.portal, ifaces)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("managementSelection = %v, want %v", got, tc.want)
			}
		})
	}
}
