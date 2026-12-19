// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license/entitledrepo"
)

// The OpenPGP public-key fingerprints pinned by the appliance image recipe
// (appliance/images/kiwi/package-repository-key.json): the production repository key, and the two
// rehearsal keys trusted only when the repository file's baseurl points at the sandbox licensing origin.
const (
	releaseRepositoryFingerprint = "AE27B5B818C9BCFE485B4D8B155E5EC6550A6EF8"
	sandboxRepositoryFingerprint = "26CC3DEBB937AA6C3576087E99FB18A1B60F80BC"
	sandboxPackageFingerprint    = "FCC86361B6C9C73B30C2F975C12B579407389F15"
	sandboxLicensingOrigin       = "https://licenses-sandbox.olivares.ai"
)

const maxKeyFileBytes = 1 << 20

const (
	openPGPTagSecretKey    = 5
	openPGPTagPublicKey    = 6
	openPGPTagSecretSubkey = 7
)

var (
	armorBegin = regexp.MustCompile(`-----BEGIN PGP ([A-Z ]+)-----`)
	armorBlock = regexp.MustCompile(`(?s)\A\s*-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(.*?)\r?\n-----END PGP PUBLIC KEY BLOCK-----\s*\z`)
)

type repoSection struct {
	name     string
	settings map[string][]string
}

// verifyRepositoryPins checks that the repository file(s) DNF will read and the preinstalled OpenPGP key
// file they reference agree with the appliance's pinned trust before any non-interactive DNF invocation
// imports that key into a per-repository keyring. When repoFiles is empty, every enabled Olivares
// repository section present under repoDir is checked.
func verifyRepositoryPins(repoDir, keyPath string, repoFiles ...string) error {
	return verifyRepositoryPinsWithOwner(repoDir, keyPath, os.Geteuid() == 0, repoFiles...)
}

func verifyRepositoryPinsWithOwner(repoDir, keyPath string, requireRoot bool, repoFiles ...string) error {
	keyBytes, err := readRegularKeyFile(keyPath, requireRoot)
	if err != nil {
		return err
	}
	fingerprints, err := publicKeyFingerprints(keyBytes)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", keyPath, err)
	}
	root, err := os.OpenRoot(repoDir)
	if err != nil {
		return fmt.Errorf("open repository directory %s: %w", repoDir, err)
	}
	defer func() { _ = root.Close() }()

	wantKeyURI := "file://" + keyPath
	var checked int
	if len(repoFiles) > 0 {
		for _, name := range repoFiles {
			sections, err := readRepoSections(root, name, true)
			if err != nil {
				return err
			}
			for _, sec := range sections {
				if err := checkSectionPin(name, sec, wantKeyURI, keyPath, fingerprints, requireRoot); err != nil {
					return err
				}
				checked++
			}
		}
	} else {
		for _, name := range []string{entitled.RepoFile, entitled.PublicRepoFile} {
			sections, err := readRepoSections(root, name, false)
			if err != nil {
				return err
			}
			for _, sec := range sections {
				if !sectionEnabled(sec) {
					continue
				}
				if err := checkSectionPin(name, sec, wantKeyURI, keyPath, fingerprints, requireRoot); err != nil {
					return err
				}
				checked++
			}
		}
	}
	if checked == 0 {
		return fmt.Errorf("no enabled Olivares repository in %s", repoDir)
	}
	return nil
}

func checkSectionPin(fileName string, sec repoSection, wantKeyURI, keyPath string, fingerprints []string, requireRoot bool) error {
	for _, opt := range []string{"gpgcheck", "repo_gpgcheck"} {
		vals := sec.settings[opt]
		if len(vals) != 1 || vals[0] != "1" {
			return fmt.Errorf("%s [%s] must set %s=1", fileName, sec.name, opt)
		}
	}
	urls := sec.settings["baseurl"]
	if len(urls) != 1 || strings.IndexFunc(urls[0], isASCIIWhitespace) != -1 {
		return fmt.Errorf("%s [%s] must set one https baseurl", fileName, sec.name)
	}
	if strings.HasPrefix(urls[0], "file://") {
		return checkAirgapSectionPin(fileName, sec, urls[0], keyPath, requireRoot)
	}
	keys := sec.settings["gpgkey"]
	if len(keys) != 1 || keys[0] != wantKeyURI {
		return fmt.Errorf("%s [%s] must pin gpgkey=%s", fileName, sec.name, wantKeyURI)
	}
	origin, err := repoURLOrigin(urls[0])
	if err != nil {
		return fmt.Errorf("%s [%s] baseurl: %w", fileName, sec.name, err)
	}
	allowed := map[string]bool{
		releaseRepositoryFingerprint: true,
	}
	if origin == sandboxLicensingOrigin {
		allowed[sandboxRepositoryFingerprint] = true
		allowed[sandboxPackageFingerprint] = true
	}
	for _, fp := range fingerprints {
		if !allowed[fp] {
			return fmt.Errorf("%s holds unpinned OpenPGP key %s for %s [%s] (%s)", keyPath, fp, fileName, sec.name, origin)
		}
	}
	return nil
}

func repoURLOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("not a valid URL")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("carries credentials, query or fragment")
	}
	return entitledrepo.Origin(u.Scheme + "://" + u.Host)
}

func sectionEnabled(sec repoSection) bool {
	vals := sec.settings["enabled"]
	if len(vals) == 0 {
		return true
	}
	switch strings.ToLower(vals[len(vals)-1]) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func isASCIIWhitespace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\r' || r == '\n'
}

func readRepoSections(root *os.Root, name string, required bool) ([]repoSection, error) {
	linkInfo, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) && !required {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect repository file %s: %w", name, err)
	}
	if !linkInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("repository file %s is not a regular file", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open repository file %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect repository file %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("repository file %s is not a regular file", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read repository file %s: %w", name, err)
	}
	if len(data) > maxKeyFileBytes {
		return nil, fmt.Errorf("repository file %s exceeds size limit", name)
	}
	return parseRepoSections(name, string(data))
}

func parseRepoSections(fileName, text string) ([]repoSection, error) {
	var sections []repoSection
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			secName := strings.TrimSpace(line[1 : len(line)-1])
			if secName == "" {
				return nil, fmt.Errorf("%s holds an empty section header", fileName)
			}
			sections = append(sections, repoSection{
				name:     secName,
				settings: make(map[string][]string),
			})
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || len(sections) == 0 {
			return nil, fmt.Errorf("%s holds %q outside a section or without '='", fileName, line)
		}
		k := strings.TrimSpace(key)
		sections[len(sections)-1].settings[k] = append(sections[len(sections)-1].settings[k], strings.TrimSpace(val))
	}
	if len(sections) == 0 {
		return nil, fmt.Errorf("%s holds no repository sections", fileName)
	}
	return sections, nil
}

func readRegularKeyFile(keyPath string, requireRoot bool) ([]byte, error) {
	dir, name := filepath.Dir(keyPath), filepath.Base(keyPath)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open key directory %s: %w", dir, err)
	}
	defer func() { _ = root.Close() }()
	linkInfo, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("inspect key file %s: %w", keyPath, err)
	}
	if !linkInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("key file %s is not a regular file", keyPath)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open key file %s: %w", keyPath, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect key file %s: %w", keyPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("key file %s is not a regular file", keyPath)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("key file %s is group- or world-writable (%04o)", keyPath, info.Mode().Perm())
	}
	if requireRoot {
		if uid, ok := fileOwnerUID(info); !ok || uid != 0 {
			return nil, fmt.Errorf("key file %s is not owned by root", keyPath)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", keyPath, err)
	}
	if len(data) > maxKeyFileBytes {
		return nil, fmt.Errorf("key file %s exceeds size limit", keyPath)
	}
	return data, nil
}

// publicKeyFingerprints extracts the upper-case hexadecimal OpenPGP fingerprints of every public-key
// packet (tag 6) in data, refusing secret keys, multiple armored blocks, malformed packets, and files
// with no public key.
func publicKeyFingerprints(data []byte) ([]string, error) {
	raw, err := unarmorPublicKey(data)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("the key file holds no OpenPGP packets")
	}
	var keys []string
	pos := 0
	for pos < len(raw) {
		head := raw[pos]
		if head&0x80 == 0 {
			return nil, fmt.Errorf("not an OpenPGP packet at byte %d", pos)
		}
		var tag byte
		var length int
		if head&0x40 != 0 {
			tag = head & 0x3F
			if pos+1 >= len(raw) {
				return nil, errors.New("truncated OpenPGP packet header")
			}
			first := int(raw[pos+1])
			switch {
			case first < 192:
				length = first
				pos += 2
			case first < 224:
				if pos+2 >= len(raw) {
					return nil, errors.New("truncated two-octet OpenPGP packet length")
				}
				length = ((first - 192) << 8) + int(raw[pos+2]) + 192
				pos += 3
			case first == 255:
				if pos+5 >= len(raw) {
					return nil, errors.New("truncated five-octet OpenPGP packet length")
				}
				u := binary.BigEndian.Uint32(raw[pos+2 : pos+6])
				if int64(u) > int64(len(raw)-pos-6) {
					return nil, errors.New("OpenPGP packet length exceeds input")
				}
				length = int(u)
				pos += 6
			default:
				return nil, errors.New("partial body length in a key packet")
			}
		} else {
			tag = (head >> 2) & 0x0F
			switch head & 0x03 {
			case 0:
				if pos+1 >= len(raw) {
					return nil, errors.New("truncated old-format OpenPGP packet length")
				}
				length = int(raw[pos+1])
				pos += 2
			case 1:
				if pos+2 >= len(raw) {
					return nil, errors.New("truncated old-format OpenPGP packet length")
				}
				length = int(binary.BigEndian.Uint16(raw[pos+1 : pos+3]))
				pos += 3
			case 2:
				if pos+4 >= len(raw) {
					return nil, errors.New("truncated old-format OpenPGP packet length")
				}
				u := binary.BigEndian.Uint32(raw[pos+1 : pos+5])
				if int64(u) > int64(len(raw)-pos-5) {
					return nil, errors.New("OpenPGP packet length exceeds input")
				}
				length = int(u)
				pos += 5
			default:
				return nil, errors.New("indeterminate length in a key packet")
			}
		}
		if length < 0 || pos+length > len(raw) {
			return nil, errors.New("truncated OpenPGP packet body")
		}
		body := raw[pos : pos+length]
		pos += length
		switch tag {
		case openPGPTagSecretKey, openPGPTagSecretSubkey:
			return nil, errors.New("the key file holds a secret key")
		case openPGPTagPublicKey:
			fp, err := packetFingerprint(body)
			if err != nil {
				return nil, err
			}
			keys = append(keys, fp)
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("the key file holds no public key")
	}
	return keys, nil
}

func unarmorPublicKey(data []byte) ([]byte, error) {
	begins := armorBegin.FindAllSubmatch(data, -1)
	if len(begins) == 0 {
		return data, nil
	}
	if len(begins) != 1 || string(begins[0][1]) != "PUBLIC KEY BLOCK" {
		names := make([]string, len(begins))
		for i, m := range begins {
			names[i] = string(m[1])
		}
		return nil, fmt.Errorf("expected one PUBLIC KEY BLOCK, found %d (%s)", len(begins), strings.Join(names, ", "))
	}
	m := armorBlock.FindSubmatch(data)
	if m == nil {
		return nil, errors.New("malformed ASCII-armored public key block")
	}
	inner := strings.ReplaceAll(string(m[1]), "\r\n", "\n")
	if _, after, ok := strings.Cut(inner, "\n\n"); ok {
		inner = after
	}
	var b64 strings.Builder
	for _, raw := range strings.Split(inner, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "=") || strings.Contains(line, ":") {
			continue
		}
		b64.WriteString(line)
	}
	decoded, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return nil, fmt.Errorf("decode armored public key block: %w", err)
	}
	return decoded, nil
}

// packetFingerprint computes the upper-case hexadecimal OpenPGP fingerprint of a tag-6 public-key
// packet body (RFC 4880 §12.2 for v4; RFC 9580 §5.5.4 for v5 and v6).
func packetFingerprint(body []byte) (string, error) {
	if len(body) == 0 {
		return "", errors.New("empty OpenPGP public-key packet")
	}
	switch body[0] {
	case 4:
		if len(body) > 0xFFFF {
			return "", errors.New("v4 public-key packet exceeds 65535 bytes")
		}
		h := sha1.New()
		var hdr [3]byte
		hdr[0] = 0x99
		binary.BigEndian.PutUint16(hdr[1:], uint16(len(body)))
		_, _ = h.Write(hdr[:])
		_, _ = h.Write(body)
		return strings.ToUpper(hex.EncodeToString(h.Sum(nil))), nil
	case 5, 6:
		prefix := byte(0x9b)
		if body[0] == 5 {
			prefix = 0x9a
		}
		h := sha256.New()
		var hdr [5]byte
		hdr[0] = prefix
		binary.BigEndian.PutUint32(hdr[1:], uint32(len(body)))
		_, _ = h.Write(hdr[:])
		_, _ = h.Write(body)
		return strings.ToUpper(hex.EncodeToString(h.Sum(nil))), nil
	default:
		return "", fmt.Errorf("unsupported OpenPGP public-key version %d", body[0])
	}
}
