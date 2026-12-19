// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license/entitledrepo"
)

const (
	airgapRepoStateSchema        = "olivares.airgap.repo-state.v1"
	airgapRepoStateSchemaVersion = 1
	airgapEnvVar                 = "OLIVARES_AIRGAP"
	// defaultAirgapRepoDir is the root-owned staging directory for verified offline
	// RPM repositories. It is deliberately outside the unprivileged olivares user's
	// /var/lib/olivares data directory so a compromised service user cannot modify
	// state.json or repository metadata read by root-owned olivares-entitled-repo.
	defaultAirgapRepoDir = "/var/lib/olivares-airgap/repo"
	airgapStateFilename  = "state.json"
	airgapCurrentRelDir  = "rpm/current"
	airgapDefaultRepoMD  = "rpm/current/repodata/repomd.xml"
	airgapDefaultGPGKey  = "rpm-gpg.asc"
	maxAirgapStateBytes  = 64 << 10
)

var (
	errAirgapStateMissing     = errors.New("air-gap local repository state is missing")
	errAirgapChecksumMismatch = errors.New("air-gap repository metadata checksum mismatch")
	errAirgapSignatureMissing = errors.New("air-gap repository metadata signature is missing")
	errAirgapUnsafePath       = errors.New("air-gap repository path escapes repository root")
	errAirgapInvalidGPGKey    = errors.New("air-gap repository GPG key is invalid")
	errAirgapUnpinnedGPGKey   = errors.New("air-gap repository GPG key is not in the root-owned pinned key set")
	errAirgapUntrustedOwner   = errors.New("air-gap repository path is not root-owned or is group/world writable")
)

// airgapRepoState matches enterprise/airgap.LocalRepoState byte-for-byte with
// DisallowUnknownFields() on both reader and writer.
type airgapRepoState struct {
	Schema        string    `json:"schema"`
	SchemaVersion int       `json:"schema_version"`
	KitID         string    `json:"kit_id"`
	Version       string    `json:"version"`
	Edition       string    `json:"edition"`
	SetSlug       string    `json:"set_slug,omitempty"`
	RPMRepoPath   string    `json:"rpm_repo_path,omitempty"`
	RepomdPath    string    `json:"repomd_path,omitempty"`
	RepomdSHA256  string    `json:"repomd_sha256,omitempty"`
	RPMGPGPath    string    `json:"rpm_gpg_path,omitempty"`
	RPMGPGSHA256  string    `json:"rpm_gpg_sha256,omitempty"`
	DEBRepoPath   string    `json:"deb_repo_path,omitempty"`
	APTGPGPath    string    `json:"apt_gpg_path,omitempty"`
	APTGPGSHA256  string    `json:"apt_gpg_sha256,omitempty"`
	Suites        []string  `json:"suites,omitempty"`
	ImportedAtUTC time.Time `json:"imported_at_utc"`
}

// verifiedAirgapRepo holds the verified local filesystem paths for an offline DNF repository.
type verifiedAirgapRepo struct {
	State      airgapRepoState
	RepoRoot   string
	CurrentDir string
	GPGKeyPath string
	Suites     []string
}

func parseAirgapBool(v string) bool {
	raw := strings.TrimSpace(v)
	if raw == "" {
		return false
	}
	on, err := strconv.ParseBool(raw)
	return err == nil && on
}

// airgapModeActive reports whether air-gap mode is explicitly enabled via the
// process environment or the product's environment file.
func airgapModeActive(e env) (bool, error) {
	getenv := e.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	if parseAirgapBool(getenv(airgapEnvVar)) {
		return true, nil
	}
	return airgapFromEnvironmentFile(e.EnvFile)
}

func airgapFromEnvironmentFile(path string) (bool, error) {
	if strings.TrimSpace(path) == "" {
		return false, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the product's environment file: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		key, value, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(stripExportPrefix(strings.TrimSpace(key)))
		if key != airgapEnvVar {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		return parseAirgapBool(value), nil
	}
	return false, nil
}

func airgapRepoRootForEnv(e env) string {
	if strings.TrimSpace(e.AirgapRepoDir) != "" {
		return filepath.Clean(e.AirgapRepoDir)
	}
	return defaultAirgapRepoDir
}

func airgapPinnedKeyPath(e env) string {
	if strings.TrimSpace(e.RepoKeyPath) != "" {
		return e.RepoKeyPath
	}
	return entitledrepo.DNFKey
}

func airgapRequireRoot(e env) bool {
	if e.AirgapRequireRoot != nil {
		return *e.AirgapRequireRoot
	}
	return os.Geteuid() == 0
}

// refreshAirgap verifies the root-owned staged offline RPM repository against the
// root-owned pinned OpenPGP key and writes /etc/yum.repos.d/olivares-entitled.repo
// pointing at file://<airgap-repo-dir>/rpm/current with GPG and metadata signature
// checks enabled. It never contacts any network endpoint and fails closed on missing,
// tampered, unpinned, or non-root-owned metadata.
func refreshAirgap(e env) error {
	verified, err := verifyAirgapRepoWithOwner(airgapRepoRootForEnv(e), airgapPinnedKeyPath(e), airgapRequireRoot(e))
	if err != nil {
		return fmt.Errorf("offline air-gap repository verification failed: %w", err)
	}
	content, err := renderAirgapDNFRepo(verified)
	if err != nil {
		return err
	}
	if err := entitled.Install(e.RepoDir, content); err != nil {
		return err
	}
	if err := setPublic(e, false, "air-gap local repository is active: online public repository disabled"); err != nil {
		return fmt.Errorf("disable the online public repository in air-gap mode: %w", err)
	}
	fmt.Fprintf(e.Log, "olivares-entitled-repo: air-gap local repository active (kit %s, version %s, edition %s, suites %s)\n",
		verified.State.KitID, verified.State.Version, verified.State.Edition, strings.Join(verified.Suites, " "))
	return nil
}

func verifyAirgapRepoWithOwner(repoRoot, pinnedKeyPath string, requireRoot bool) (verifiedAirgapRepo, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return verifiedAirgapRepo{}, fmt.Errorf("%w: empty repository root", errAirgapStateMissing)
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("resolve air-gap repository root: %w", err)
	}

	// Verify the pinned appliance OpenPGP key file first (root-owned, non-writable).
	pinnedKeyBytes, err := readRegularKeyFile(pinnedKeyPath, requireRoot)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("pinned repository key: %w", err)
	}
	pinnedFingerprints, err := publicKeyFingerprints(pinnedKeyBytes)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("inspect pinned repository key %s: %w", pinnedKeyPath, err)
	}
	allowedPinned := make(map[string]bool, len(pinnedFingerprints))
	for _, fp := range pinnedFingerprints {
		if fp != releaseRepositoryFingerprint {
			return verifiedAirgapRepo{}, fmt.Errorf("%w: %s holds unpinned OpenPGP key %s", errAirgapUnpinnedGPGKey, pinnedKeyPath, fp)
		}
		allowedPinned[fp] = true
	}

	// Enforce uid-0 ownership and non-group/world-writable permissions on repoRoot.
	rootInfo, err := os.Lstat(absRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return verifiedAirgapRepo{}, fmt.Errorf("%w (%s): run sudo olivares airgap import --bundle <kit.tar.zst> --switch-edition", errAirgapStateMissing, absRoot)
	}
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("inspect air-gap repository root %s: %w", absRoot, err)
	}
	if err := checkTrustedAirgapFileInfo(absRoot, rootInfo, requireRoot, true); err != nil {
		return verifiedAirgapRepo{}, err
	}

	statePath := filepath.Join(absRoot, airgapStateFilename)
	stateBytes, err := readTrustedRegularBounded(statePath, maxAirgapStateBytes, requireRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return verifiedAirgapRepo{}, fmt.Errorf("%w (%s): run sudo olivares airgap import --bundle <kit.tar.zst> --switch-edition", errAirgapStateMissing, statePath)
	}
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("read %s: %w", statePath, err)
	}

	var st airgapRepoState
	dec := json.NewDecoder(bytes.NewReader(stateBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("parse %s: %w", statePath, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return verifiedAirgapRepo{}, fmt.Errorf("parse %s: unexpected trailing data", statePath)
	}

	if st.Schema != airgapRepoStateSchema || st.SchemaVersion != airgapRepoStateSchemaVersion {
		return verifiedAirgapRepo{}, fmt.Errorf("unsupported air-gap repository state schema %q version %d", st.Schema, st.SchemaVersion)
	}
	if strings.TrimSpace(st.KitID) == "" || strings.TrimSpace(st.Version) == "" || strings.TrimSpace(st.Edition) == "" {
		return verifiedAirgapRepo{}, errors.New("air-gap repository state requires kit_id, version, and edition")
	}
	if st.ImportedAtUTC.IsZero() {
		return verifiedAirgapRepo{}, errors.New("air-gap repository state requires imported_at_utc")
	}
	if !isLowerSHA256Hex(st.RepomdSHA256) {
		return verifiedAirgapRepo{}, errors.New("air-gap repository state has invalid repomd_sha256")
	}
	if st.RPMGPGSHA256 != "" && !isLowerSHA256Hex(st.RPMGPGSHA256) {
		return verifiedAirgapRepo{}, errors.New("air-gap repository state has invalid rpm_gpg_sha256")
	}

	rpmRepoRel := st.RPMRepoPath
	if strings.TrimSpace(rpmRepoRel) == "" {
		rpmRepoRel = airgapCurrentRelDir
	}
	currentDir, resolvedCurrentDir, err := resolveSafeUnderRoot(absRoot, rpmRepoRel)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("rpm_repo_path: %w", err)
	}
	curInfo, err := os.Lstat(resolvedCurrentDir)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("air-gap current RPM directory %s is not available: %w", currentDir, err)
	}
	if err := checkTrustedAirgapFileInfo(resolvedCurrentDir, curInfo, requireRoot, true); err != nil {
		return verifiedAirgapRepo{}, err
	}

	repoMDRel := st.RepomdPath
	if strings.TrimSpace(repoMDRel) == "" {
		repoMDRel = airgapDefaultRepoMD
	}
	repoMDPath, resolvedRepoMD, err := resolveSafeUnderRoot(absRoot, repoMDRel)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("repomd_path: %w", err)
	}
	repoMDInfo, err := os.Lstat(resolvedRepoMD)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("inspect repository metadata %s: %w", repoMDPath, err)
	}
	if err := checkTrustedAirgapFileInfo(resolvedRepoMD, repoMDInfo, requireRoot, false); err != nil {
		return verifiedAirgapRepo{}, err
	}
	actualRepoMDHash, err := sha256RegularFile(resolvedRepoMD)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("read repository metadata %s: %w", repoMDPath, err)
	}
	if actualRepoMDHash != st.RepomdSHA256 {
		return verifiedAirgapRepo{}, fmt.Errorf("%w: %s has sha256 %s, want %s", errAirgapChecksumMismatch, repoMDPath, actualRepoMDHash, st.RepomdSHA256)
	}

	sigPath := resolvedRepoMD + ".asc"
	sigInfo, err := os.Lstat(sigPath)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("%w (%s): %w", errAirgapSignatureMissing, sigPath, err)
	}
	if err := checkTrustedAirgapFileInfo(sigPath, sigInfo, requireRoot, false); err != nil {
		return verifiedAirgapRepo{}, err
	}
	if sigInfo.Size() == 0 {
		return verifiedAirgapRepo{}, fmt.Errorf("%w (%s): must be a non-empty regular file", errAirgapSignatureMissing, sigPath)
	}

	gpgRel := st.RPMGPGPath
	if strings.TrimSpace(gpgRel) == "" {
		gpgRel = airgapDefaultGPGKey
	}
	gpgPath, resolvedGPGPath, err := resolveSafeUnderRoot(absRoot, gpgRel)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("rpm_gpg_path: %w", err)
	}
	gpgBytes, err := readTrustedRegularBounded(resolvedGPGPath, maxKeyFileBytes, requireRoot)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("%w: read %s: %w", errAirgapInvalidGPGKey, gpgPath, err)
	}
	if st.RPMGPGSHA256 != "" {
		sum := sha256.Sum256(gpgBytes)
		if got := hex.EncodeToString(sum[:]); got != st.RPMGPGSHA256 {
			return verifiedAirgapRepo{}, fmt.Errorf("%w: %s has sha256 %s, want %s", errAirgapChecksumMismatch, gpgPath, got, st.RPMGPGSHA256)
		}
	}
	localFingerprints, err := publicKeyFingerprints(gpgBytes)
	if err != nil {
		return verifiedAirgapRepo{}, fmt.Errorf("%w: %s: %w", errAirgapInvalidGPGKey, gpgPath, err)
	}
	for _, fp := range localFingerprints {
		if !allowedPinned[fp] {
			return verifiedAirgapRepo{}, fmt.Errorf("%w: %s contains OpenPGP key %s not present in pinned %s", errAirgapUnpinnedGPGKey, gpgPath, fp, pinnedKeyPath)
		}
	}

	suites := st.Suites
	if len(suites) == 0 {
		suites = []string{entitled.FeatureSuite, "entitled-security"}
	}
	for _, suite := range suites {
		if suite != entitled.FeatureSuite && suite != "entitled-security" {
			return verifiedAirgapRepo{}, fmt.Errorf("unsupported air-gap suite %q", suite)
		}
	}
	suites = slices.Clone(suites)

	return verifiedAirgapRepo{
		State:      st,
		RepoRoot:   absRoot,
		CurrentDir: currentDir,
		GPGKeyPath: gpgPath,
		Suites:     suites,
	}, nil
}

func checkTrustedAirgapFileInfo(path string, info fs.FileInfo, requireRoot, wantDir bool) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s must not be a symlink", errAirgapUntrustedOwner, path)
	}
	if wantDir {
		if !info.IsDir() {
			return fmt.Errorf("%w: %s is not a directory", errAirgapUntrustedOwner, path)
		}
	} else {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", errAirgapUntrustedOwner, path)
		}
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s is group- or world-writable (%04o)", errAirgapUntrustedOwner, path, info.Mode().Perm())
	}
	if requireRoot {
		if uid, ok := fileOwnerUID(info); !ok || uid != 0 {
			return fmt.Errorf("%w: %s is not owned by root", errAirgapUntrustedOwner, path)
		}
	}
	return nil
}

func renderAirgapDNFRepo(v verifiedAirgapRepo) ([]byte, error) {
	if strings.IndexFunc(v.CurrentDir, isASCIIWhitespace) != -1 || strings.IndexFunc(v.GPGKeyPath, isASCIIWhitespace) != -1 {
		return nil, errors.New("air-gap repository path contains whitespace")
	}
	baseURL := "file://" + filepath.ToSlash(v.CurrentDir)
	gpgKeyURI := "file://" + filepath.ToSlash(v.GPGKeyPath)

	var b strings.Builder
	b.WriteString("# Generated by olivares-entitled-repo from verified local air-gap repository.\n")
	for i, suite := range v.Suites {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "[olivares-%s]\n", suite)
		fmt.Fprintf(&b, "name=Olivares AI %s (Air-Gap Local)\n", suite)
		fmt.Fprintf(&b, "baseurl=%s\n", baseURL)
		b.WriteString("enabled=1\n")
		b.WriteString("gpgcheck=1\n")
		b.WriteString("repo_gpgcheck=1\n")
		fmt.Fprintf(&b, "gpgkey=%s\n", gpgKeyURI)
		b.WriteString("metadata_expire=0\n")
	}
	return []byte(b.String()), nil
}

// checkAirgapSectionPin verifies a file:// repository section before any non-interactive DNF invocation.
// It fails closed unless the section points at a verified root-owned local air-gap RPM repository
// whose GPG key fingerprints are a subset of the root-owned pinned key file.
func checkAirgapSectionPin(fileName string, sec repoSection, baseRaw, pinnedKeyPath string, requireRoot bool) error {
	u, err := url.Parse(baseRaw)
	if err != nil || u.Scheme != "file" || u.Host != "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("%s [%s] invalid local air-gap baseurl", fileName, sec.name)
	}
	cleanBase := filepath.Clean(filepath.FromSlash(u.Path))
	suffix := string(filepath.Separator) + filepath.FromSlash(airgapCurrentRelDir)
	if !filepath.IsAbs(cleanBase) || !strings.HasSuffix(cleanBase, suffix) {
		return fmt.Errorf("%s [%s] local baseurl must target an air-gap %s directory", fileName, sec.name, airgapCurrentRelDir)
	}
	repoRoot := strings.TrimSuffix(cleanBase, suffix)
	verified, err := verifyAirgapRepoWithOwner(repoRoot, pinnedKeyPath, requireRoot)
	if err != nil {
		return fmt.Errorf("%s [%s] local air-gap repository check failed: %w", fileName, sec.name, err)
	}
	wantKeyURI := "file://" + filepath.ToSlash(verified.GPGKeyPath)
	keys := sec.settings["gpgkey"]
	if len(keys) != 1 || keys[0] != wantKeyURI {
		return fmt.Errorf("%s [%s] must pin gpgkey=%s", fileName, sec.name, wantKeyURI)
	}
	return nil
}

func resolveSafeUnderRoot(root, rel string) (joined string, resolved string, err error) {
	if strings.TrimSpace(rel) == "" || strings.ContainsRune(rel, '\x00') || strings.ContainsRune(rel, '\\') {
		return "", "", fmt.Errorf("%w: invalid path %q", errAirgapUnsafePath, rel)
	}
	if filepath.IsAbs(rel) {
		return "", "", fmt.Errorf("%w: absolute path not allowed: %q", errAirgapUnsafePath, rel)
	}
	cleaned := filepath.Clean(filepath.FromSlash(rel))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("%w: traversal in %q", errAirgapUnsafePath, rel)
	}
	joined = filepath.Join(root, cleaned)
	relCheck, err := filepath.Rel(root, joined)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("%w: %q", errAirgapUnsafePath, rel)
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", fmt.Errorf("resolve repository root: %w", err)
	}
	resolvedTarget, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return "", "", err
	}
	relResolved, err := filepath.Rel(resolvedRoot, resolvedTarget)
	if err != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("%w: symlink escapes root for %q", errAirgapUnsafePath, rel)
	}
	return joined, resolvedTarget, nil
}

func readTrustedRegularBounded(path string, limit int64, requireRoot bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := checkTrustedAirgapFileInfo(path, info, requireRoot, false); err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := checkTrustedAirgapFileInfo(path, finfo, requireRoot, false); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, limit)
	}
	return data, nil
}

func sha256RegularFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isLowerSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
