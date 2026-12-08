// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"debug/buildinfo"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// assertNoVCSBuildInfo rejects any Go binary whose embedded debug/buildinfo carries a vcs or vcs.* setting.
func assertNoVCSBuildInfo(info *buildinfo.BuildInfo) error {
	var found []string
	for _, s := range info.Settings {
		if s.Key == "vcs" || strings.HasPrefix(s.Key, "vcs.") {
			found = append(found, fmt.Sprintf("%s=%s", s.Key, s.Value))
		}
	}
	if len(found) > 0 {
		return fmt.Errorf("embedded VCS buildinfo present: %s", strings.Join(found, ", "))
	}
	return nil
}

// TestPackage_BuildScriptsPassBuildVCSFalse asserts every appliance go build invocation carries -buildvcs=false
// so shipped binaries never embed private development commit IDs or working-tree state.
func TestPackage_BuildScriptsPassBuildVCSFalse(t *testing.T) {
	goBuildLine := regexp.MustCompile(`\bgo build\b`)
	files := []string{
		"appliance/Taskfile.yml",
		"appliance/images/kiwi/qualification-delivery.sh",
		"appliance/test/native-pam-stack.sh",
	}
	for _, rel := range files {
		text := readRepo(t, rel)
		checked := 0
		for i, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			if !goBuildLine.MatchString(line) {
				continue
			}
			checked++
			if !strings.Contains(line, "-buildvcs=false") {
				t.Errorf("%s:%d invokes go build without -buildvcs=false: %s", rel, i+1, trimmed)
			}
		}
		if checked == 0 {
			t.Errorf("%s contains no go build command to verify", rel)
		}
	}
}

// TestPackage_ShippedGoBinariesCarryNoVCSBuildInfo compiles every Go binary declared in
// packaging/nfpm/olivares-appliance-base.yaml with -trimpath -buildvcs=false, reads each binary's
// debug/buildinfo, and asserts zero vcs.* keys. It also compiles a control binary with -buildvcs=true
// inside the repository to verify the assertion catches embedded vcs.* keys.
func TestPackage_ShippedGoBinariesCarryNoVCSBuildInfo(t *testing.T) {
	manifest := readManifest(t)
	var bins []string
	seen := map[string]bool{}
	for _, c := range manifest.Contents {
		if strings.HasPrefix(c.Src, "bin/") {
			name := strings.TrimPrefix(c.Src, "bin/")
			if !seen[name] {
				seen[name] = true
				bins = append(bins, name)
			}
		}
	}
	sort.Strings(bins)
	if len(bins) < 7 {
		t.Fatalf("expected at least 7 shipped appliance Go binaries in manifest, found %d (%v)", len(bins), bins)
	}

	rootAbs, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	// Assert the manifest binary set covers every Go main command under appliance/cmd/ so a new
	// shipped binary cannot skip the debug/buildinfo check.
	cmdEntries, err := os.ReadDir(filepath.Join(rootAbs, "appliance", "cmd"))
	if err != nil {
		t.Fatalf("read appliance/cmd: %v", err)
	}
	var cmdDirs []string
	for _, entry := range cmdEntries {
		if entry.IsDir() {
			cmdDirs = append(cmdDirs, entry.Name())
		}
	}
	sort.Strings(cmdDirs)
	if strings.Join(bins, ",") != strings.Join(cmdDirs, ",") {
		t.Fatalf("shipped binaries in manifest (%v) != appliance/cmd directories (%v)", bins, cmdDirs)
	}
	gowork := filepath.Join(rootAbs, "appliance", "go.work")
	if data, err := os.ReadFile(filepath.Join(rootAbs, "go.work")); err == nil {
		if regexp.MustCompile(`(?m)^\s*(use\s+)?\./appliance/?\s*(//.*)?$`).Match(data) {
			gowork = filepath.Join(rootAbs, "go.work")
		}
	}
	outDir := t.TempDir()

	buildAndRead := func(name string, clearGoFlags bool, extraFlags ...string) *buildinfo.BuildInfo {
		t.Helper()
		outPath := filepath.Join(outDir, name)
		args := append([]string{"build", "-trimpath"}, extraFlags...)
		args = append(args, "-o", outPath, "./appliance/cmd/"+name)
		cmd := exec.Command("go", args...)
		cmd.Dir = rootAbs
		var env []string
		for _, kv := range os.Environ() {
			if clearGoFlags && strings.HasPrefix(kv, "GOFLAGS=") {
				continue
			}
			env = append(env, kv)
		}
		cmd.Env = append(env, "CGO_ENABLED=0", "GOWORK="+gowork)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %s failed: %v\n%s", strings.Join(args, " "), err, output)
		}
		info, err := buildinfo.ReadFile(outPath)
		if err != nil {
			t.Fatalf("buildinfo.ReadFile(%s): %v", outPath, err)
		}
		return info
	}

	for _, name := range bins {
		t.Run(name, func(t *testing.T) {
			info := buildAndRead(name, false, "-buildvcs=false")
			if err := assertNoVCSBuildInfo(info); err != nil {
				t.Fatalf("shipped binary %s failed VCS check: %v", name, err)
			}
		})
	}

	// Positive control: inside a git checkout, building without -buildvcs=false stamps vcs.revision,
	// and assertNoVCSBuildInfo MUST fail on it.
	if _, err := os.Stat(filepath.Join(rootAbs, ".git")); err == nil {
		t.Run("control_with_buildvcs_true_fails_check", func(t *testing.T) {
			controlInfo := buildAndRead("appliance-answers", true, "-buildvcs=true")
			if err := assertNoVCSBuildInfo(controlInfo); err == nil {
				t.Fatalf("control binary built with -buildvcs=true in git repo had no vcs.* settings; check would be blind")
			}
		})
	}
}
