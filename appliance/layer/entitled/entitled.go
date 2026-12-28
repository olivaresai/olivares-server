// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// Package entitled is the appliance side of the entitled DNF channel: it reads the handoff the
// product's `license connect dnf-refresh` publishes and writes the repository file DNF reads.
//
// The product proves possession of its bound key to the licensing service and receives a download
// credential (`oad1.`, 24 hours) with the class its licence earns: `current` for both suites,
// `security-only` for an expired licence. That is the whole policy. This package copies the answer
// into the one file below and decides nothing else, so the feature suite leaves the file at the next
// successful refresh after the service stops granting it. A refresh that obtains nothing leaves the old
// credential in the file and changes only whether dnf needs the channel (core/license/entitledrepo/channeloff.go); the
// service itself refuses a credential whose licence is no longer live. The credential is written only to that file
// (mode 0600, root) and is never returned in an error. The file's format, path and key are core/license/entitledrepo's, the same the
// product writes on a plain Fedora host.
package entitled

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/olivaresai/olivares/core/license/dnfrefresh"
	"github.com/olivaresai/olivares/core/license/entitledrepo"
)

// RepoFile is the one file this package owns under /etc/yum.repos.d.
const RepoFile = entitledrepo.DNFRepoFile

// PublicRepoFile is the public product repository the image ships in /etc/yum.repos.d, enabled: it is a Community
// Server's Olivares update route, and it stays so on a licensed server still on Community. The edition step turns it off
// (SetPublic) once Olivares AI Business is installed, which reads the entitled channel alone, and on again when the
// license is removed.
const PublicRepoFile = "olivares.repo"

// Login is the user name the licensing service's DNF adapter requires with the credential.
const Login = entitledrepo.DNFLogin

// GPGKey is the preinstalled key that signs the entitled publication: a path in the image, never a URL.
const GPGKey = "file://" + entitledrepo.DNFKey

// Origin returns the scheme and authority of the licensing service the product reports, or an error.
// Only https is accepted: the credential travels as a Basic password, so a plain http origin is refused.
//
// The origin is the product's report, and the product runs as an unprivileged user, so it is the one input here that
// root takes from that user without a custody check. It cannot install anything: both signature checks and the
// preinstalled key decide what DNF accepts. What it can do is name the host that receives the credential, which the
// product user already holds.
func Origin(raw string) (string, error) { return entitledrepo.Origin(raw) }

// ReadHandoff returns the handoff of cycle that the product published into dir (entitledrepo.ReadDNFHandoff). The
// invocation is the service manager's id of the unit that started the product, so a handoff made by hand, or left
// by another run, is refused.
func ReadHandoff(dir, cycle, invocation string, uid int) (dnfrefresh.Document, error) {
	return entitledrepo.ReadDNFHandoff(dir, cycle, invocation, uid)
}

// Render returns the repository file for an issued handoff (entitledrepo.DNF): one section per suite the service
// granted, each with both signature checks on. A handoff that is not issued, or has expired, renders nothing.
func Render(origin string, d dnfrefresh.Document, now time.Time) ([]byte, error) {
	files, err := entitledrepo.DNF(origin, d, now)
	if err != nil {
		return nil, err
	}
	return files[0].Content, nil
}

// Install replaces dir/RepoFile with content, mode 0600, atomically and through no symbolic link at the target
// (entitledrepo.Replace), so DNF reads the old file or the new one and never half of one.
func Install(dir string, content []byte) error {
	return entitledrepo.Replace(dir, RepoFile, content, 0o600, -1, -1)
}

// enabledLine is the line that says whether dnf reads the public repository, in the grammar dnf itself reads (libdnf's
// IniParser and OptionBool): the key at the start of the line, blanks around `=` and after the value, the value in
// matching quotes or none, and any case of 1, yes, true, on or 0, no, false, off. That is the form an administrator may
// write by hand, and the one `dnf config-manager --set-enabled` keeps when it rewrites a line written so (it replaces the
// value and keeps the key and the blanks). anyEnabled matches every spelling of an enabled option, a line indented as a
// continuation included, so a file with a second one (dnf takes the last) is not guessed at.
var (
	enabledLine = regexp.MustCompile(`(?m)^enabled[ \t]*=[ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|([^ \t\r\n"']*))[ \t\r]*$`)
	anyEnabled  = regexp.MustCompile(`(?m)^[ \t]*enabled[ \t]*=`)
)

// enabledValue reads an option value as dnf's OptionBool does, or reports that it is none of its words.
func enabledValue(raw string) (on, ok bool) {
	switch strings.ToLower(raw) {
	case "1", "yes", "true", "on":
		return true, true
	case "0", "no", "false", "off":
		return false, true
	}
	return false, false
}

// SetPublic turns the public product repository on or off by changing the one `enabled` line of dir/PublicRepoFile,
// which it writes in its own form (`enabled=0` or `enabled=1`), and nothing else, the way Install replaces the entitled
// file: whole and atomically. A host without the file has nothing to turn (no error), and a file already in the asked
// state is not rewritten, whatever spelling says so. A file whose state it cannot read (no such line, more than one, or a
// value dnf would not read) is refused unchanged, so a file an administrator rewrote is never guessed at. It reports
// whether it changed the file, so the caller can say so.
func SetPublic(dir string, enabled bool) (bool, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, fmt.Errorf("entitled: open %s: %w", dir, err)
	}
	f, err := root.Open(PublicRepoFile)
	if errors.Is(err, fs.ErrNotExist) {
		_ = root.Close()
		return false, nil
	}
	if err != nil {
		_ = root.Close()
		return false, fmt.Errorf("entitled: open %s: %w", PublicRepoFile, err)
	}
	data, err := io.ReadAll(f) // root's own file: it is rewritten whole, so it is read whole
	_ = f.Close()
	_ = root.Close()
	if err != nil {
		return false, fmt.Errorf("entitled: read %s: %w", PublicRepoFile, err)
	}
	lines := enabledLine.FindAllSubmatchIndex(data, -1)
	if len(lines) != 1 || len(anyEnabled.FindAllIndex(data, -1)) != 1 {
		return false, fmt.Errorf("entitled: %s does not carry exactly one enabled line", PublicRepoFile)
	}
	line := lines[0]
	var value []byte
	for group := 1; group <= 3; group++ {
		if start := line[2*group]; start >= 0 {
			value = data[start:line[2*group+1]]
		}
	}
	current, ok := enabledValue(string(value))
	if !ok {
		return false, fmt.Errorf("entitled: %s has an enabled value dnf does not read: %q", PublicRepoFile, value)
	}
	if current == enabled {
		return false, nil
	}
	want := "enabled=0"
	if enabled {
		want = "enabled=1"
	}
	next := slices.Concat(data[:line[0]], []byte(want), data[line[1]:])
	if err := entitledrepo.Replace(dir, PublicRepoFile, next, 0o644, -1, -1); err != nil {
		return false, err
	}
	return true, nil
}
