// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func p31OldFormatPacket(tag byte, lenType byte, body []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x80 | ((tag & 0x0F) << 2) | (lenType & 0x03))
	switch lenType {
	case 0:
		buf.WriteByte(byte(len(body)))
	case 1:
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(len(body)))
		buf.Write(b[:])
	case 2:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(len(body)))
		buf.Write(b[:])
	}
	buf.Write(body)
	return buf.Bytes()
}

func TestParseRepoSectionsValidAndErrorCasesP31(t *testing.T) {
	input := `
# comment line
; semicolon comment
[olivares-entitled]
baseurl = https://licenses.olivares.ai/rpm
gpgcheck = 1
repo_gpgcheck = 1
enabled = 0
enabled = 1

[olivares-public]
baseurl = https://licenses.olivares.ai/public
`
	sections, err := parseRepoSections("olivares.repo", input)
	if err != nil {
		t.Fatalf("parseRepoSections(valid): %v", err)
	}
	if len(sections) != 2 || sections[0].name != "olivares-entitled" || sections[1].name != "olivares-public" {
		t.Fatalf("unexpected sections: %+v", sections)
	}
	if len(sections[0].settings["enabled"]) != 2 || sections[0].settings["enabled"][1] != "1" {
		t.Fatalf("expected repeated enabled values preserved: %+v", sections[0].settings["enabled"])
	}

	badInputs := map[string]string{
		"empty":           "   \n# only comment\n",
		"empty section":   "[]\nbaseurl=https://licenses.olivares.ai\n",
		"outside section": "gpgcheck=1\n[sec]\n",
		"missing equals":  "[sec]\nnot-a-key-value\n",
	}
	for name, raw := range badInputs {
		if _, err := parseRepoSections("bad.repo", raw); err == nil {
			t.Errorf("%s: parseRepoSections succeeded, want error", name)
		}
	}
}

func TestSectionEnabledDefaultsAndValuesP31(t *testing.T) {
	cases := []struct {
		name string
		vals []string
		want bool
	}{
		{"default omitted", nil, true},
		{"one", []string{"1"}, true},
		{"true", []string{"True"}, true},
		{"yes", []string{"YES"}, true},
		{"on", []string{"on"}, true},
		{"zero", []string{"0"}, false},
		{"false", []string{"false"}, false},
		{"no", []string{"no"}, false},
		{"last value wins true", []string{"0", "yes"}, true},
		{"last value wins false", []string{"1", "off"}, false},
	}
	for _, tc := range cases {
		sec := repoSection{name: tc.name, settings: map[string][]string{}}
		if tc.vals != nil {
			sec.settings["enabled"] = tc.vals
		}
		if got := sectionEnabled(sec); got != tc.want {
			t.Errorf("%s: sectionEnabled = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestRepoURLOriginValidationP31(t *testing.T) {
	origin, err := repoURLOrigin("https://licenses.olivares.ai/rpm/stable/")
	if err != nil || origin != "https://licenses.olivares.ai" {
		t.Fatalf("repoURLOrigin(valid) = %q, %v", origin, err)
	}

	invalid := []string{
		"not-a-url",
		"http://licenses.olivares.ai/rpm",
		"https://user:pass@licenses.olivares.ai/rpm",
		"https://licenses.olivares.ai/rpm?token=1",
		"https://licenses.olivares.ai/rpm?",
		"https://licenses.olivares.ai/rpm#frag",
	}
	for _, raw := range invalid {
		if got, err := repoURLOrigin(raw); err == nil {
			t.Errorf("repoURLOrigin(%q) = %q, want error", raw, got)
		}
	}
}

func TestCheckSectionPinRulesAndSandboxAllowlistP31(t *testing.T) {
	keyPath := "/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository"
	wantKeyURI := "file://" + keyPath

	makeSec := func(baseurl string) repoSection {
		return repoSection{
			name: "olivares",
			settings: map[string][]string{
				"gpgcheck":      {"1"},
				"repo_gpgcheck": {"1"},
				"gpgkey":        {wantKeyURI},
				"baseurl":       {baseurl},
			},
		}
	}

	if err := checkSectionPin("olivares.repo", makeSec("https://licenses.olivares.ai/rpm"), wantKeyURI, keyPath, []string{releaseRepositoryFingerprint}, false); err != nil {
		t.Fatalf("prod release fingerprint rejected: %v", err)
	}
	if err := checkSectionPin("olivares.repo", makeSec("https://licenses.olivares.ai/rpm"), wantKeyURI, keyPath, []string{sandboxRepositoryFingerprint}, false); err == nil {
		t.Fatal("sandbox fingerprint accepted for production origin")
	}
	if err := checkSectionPin("olivares.repo", makeSec(sandboxLicensingOrigin+"/rpm"), wantKeyURI, keyPath, []string{sandboxRepositoryFingerprint, sandboxPackageFingerprint}, false); err != nil {
		t.Fatalf("sandbox fingerprints rejected for sandbox origin: %v", err)
	}
	if err := checkSectionPin("olivares.repo", makeSec(sandboxLicensingOrigin+"/rpm"), wantKeyURI, keyPath, []string{"DEADBEEF"}, false); err == nil {
		t.Fatal("unpinned fingerprint accepted on sandbox origin")
	}

	badGPG := makeSec("https://licenses.olivares.ai/rpm")
	badGPG.settings["repo_gpgcheck"] = []string{"0"}
	if err := checkSectionPin("olivares.repo", badGPG, wantKeyURI, keyPath, []string{releaseRepositoryFingerprint}, false); err == nil {
		t.Fatal("repo_gpgcheck=0 accepted")
	}

	badKey := makeSec("https://licenses.olivares.ai/rpm")
	badKey.settings["gpgkey"] = []string{"file:///tmp/other.key"}
	if err := checkSectionPin("olivares.repo", badKey, wantKeyURI, keyPath, []string{releaseRepositoryFingerprint}, false); err == nil {
		t.Fatal("mismatched gpgkey accepted")
	}

	spaceURL := makeSec("https://licenses.olivares.ai/rpm https://evil.example/rpm")
	if err := checkSectionPin("olivares.repo", spaceURL, wantKeyURI, keyPath, []string{releaseRepositoryFingerprint}, false); err == nil {
		t.Fatal("whitespace-separated baseurl accepted")
	}
}

func TestPublicKeyFingerprintsAndPacketVersionsP31(t *testing.T) {
	if _, err := packetFingerprint(nil); err == nil {
		t.Fatal("packetFingerprint(nil) succeeded, want error")
	}
	if _, err := packetFingerprint([]byte{3, 1, 2, 3}); err == nil {
		t.Fatal("packetFingerprint(v3) succeeded, want unsupported version error")
	}

	v4fp, err := packetFingerprint([]byte{4, 1, 2, 3, 4})
	if err != nil || len(v4fp) != 40 {
		t.Fatalf("v4 fingerprint = %q, %v; want 40 hex chars", v4fp, err)
	}
	v5fp, err := packetFingerprint([]byte{5, 1, 2, 3, 4})
	if err != nil || len(v5fp) != 64 {
		t.Fatalf("v5 fingerprint = %q, %v; want 64 hex chars", v5fp, err)
	}
	v6fp, err := packetFingerprint([]byte{6, 1, 2, 3, 4})
	if err != nil || len(v6fp) != 64 || v6fp == v5fp {
		t.Fatalf("v6 fingerprint = %q (v5=%q), %v; want distinct 64 hex chars", v6fp, v5fp, err)
	}

	// Old-format 1-byte, 2-byte, and 4-byte length headers for tag 6 (public key).
	for _, lenType := range []byte{0, 1, 2} {
		pkt := p31OldFormatPacket(openPGPTagPublicKey, lenType, []byte{4, 1, 2, 3, 4})
		fps, err := publicKeyFingerprints(pkt)
		if err != nil || len(fps) != 1 || fps[0] != v4fp {
			t.Errorf("old-format lenType=%d: fps=%v err=%v, want [%s]", lenType, fps, err, v4fp)
		}
	}

	// Secret key and secret subkey must be refused.
	for _, secretTag := range []byte{openPGPTagSecretKey, openPGPTagSecretSubkey} {
		pkt := p31OldFormatPacket(secretTag, 0, []byte{4, 1, 2, 3})
		if _, err := publicKeyFingerprints(pkt); err == nil || !strings.Contains(err.Error(), "secret key") {
			t.Errorf("secret tag %d: err = %v, want secret key refusal", secretTag, err)
		}
	}

	// Malformed inputs: empty, non-packet byte, indeterminate length, partial body length, invalid armor.
	malformed := map[string][]byte{
		"empty":         nil,
		"non-packet":    {0x00, 0x01, 0x02},
		"indeterminate": {0x80 | (openPGPTagPublicKey << 2) | 3, 4, 1, 2},
		"partial-body":  {0xC0 | openPGPTagPublicKey, 224, 4, 1, 2},
		"bad-armor":     []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!not-base64!!!\n-----END PGP PUBLIC KEY BLOCK-----\n"),
		"two-blocks":    []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAA==\n-----END PGP PUBLIC KEY BLOCK-----\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAA==\n-----END PGP PUBLIC KEY BLOCK-----\n"),
	}
	for name, raw := range malformed {
		if _, err := publicKeyFingerprints(raw); err == nil {
			t.Errorf("%s: publicKeyFingerprints succeeded, want error", name)
		}
	}
}
