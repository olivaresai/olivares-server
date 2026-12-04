// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/olivaresai/olivares/core/secure"
)

// The one-shot root helper behind a seedless appliance's host administrator (#4876). The product
// console's first run, right after the first product administrator, asks for that person's host
// account; the engine checks the gate, hashes the password and writes one request into
// /run/olivares-host-admin; olivares-host-admin.path starts this helper as root, in its own SELinux
// domain. The helper trusts nothing the engine decided: it checks the gate again from root's own
// files (the setup token against root's delivered copy, the token still unused, wheel empty, the
// path never used), then runs the distribution's useradd and chpasswd -e, and closes the path for
// good with a marker both its units and the engine read.

// HostAdminRun runs a fixed program with stdin and no shell. The helper calls exactly
// /usr/sbin/useradd, /usr/sbin/chpasswd and /usr/sbin/userdel.
type HostAdminRun func(ctx context.Context, path string, args []string, stdin []byte) error

// HostAdmin is the helper. Out is the journal.
type HostAdmin struct {
	Host Host
	Run  HostAdminRun
	Out  io.Writer
}

// hostAdminRequestMax bounds the request: an account name, a hash and a token are far below it.
const hostAdminRequestMax = 4096

// ErrHostAdminRefused is every refusal of the helper; the journal line names the reason.
var ErrHostAdminRefused = errors.New("host administrator refused")

type hostAdminRequest struct {
	Account      string `json:"account"`
	PasswordHash string `json:"password_hash"`
	SetupToken   string `json:"setup_token"`
}

func (a HostAdmin) refuse(reason string) error {
	fmt.Fprintf(a.Out, "olivares-host-admin: refused: %s\n", reason)
	return fmt.Errorf("%w: %s", ErrHostAdminRefused, reason)
}

// Apply takes the one request, creates the account only if every gate holds, and removes the
// request when it is done.
func (a HostAdmin) Apply(ctx context.Context) error {
	if a.Out == nil {
		a.Out = io.Discard
	}
	// The request goes last, whatever the outcome: the engine reads its going as the end of the
	// run and only then measures the marker and wheel, and a refused request never starts the
	// helper again.
	defer func() { _ = os.Remove(a.requestPath()) }()
	req, err := a.take()
	if err != nil {
		return err
	}
	// The gate, from root's files. Closed for good comes first: nothing reopens it.
	if _, err := os.Lstat(a.Host.path(secure.HostAdminClosedMarker)); err == nil {
		return a.refuse("the host administrator path was already used")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if administrators, err := wheelMembers(a.Host); err != nil {
		return err
	} else if administrators {
		return a.refuse("an account is already in wheel")
	}
	if _, err := os.Lstat(a.Host.path(filepath.Join(ProductDataDir, "setup.token"))); err != nil {
		return a.refuse("the setup token is used or unreadable")
	}
	delivered, err := a.deliveredSetupToken()
	if err != nil {
		return a.refuse("the delivered setup token is not root's regular 0600 file of one link")
	}
	want := bytes.TrimSuffix(delivered, []byte("\n"))
	if len(want) == 0 || subtle.ConstantTimeCompare(want, []byte(req.SetupToken)) != 1 {
		return a.refuse("the setup token does not match the one shown on the console")
	}
	if secure.ValidHostAccountName(req.Account) != nil {
		return a.refuse("the account name is not admitted")
	}
	for _, file := range []string{"/etc/passwd", "/etc/group"} {
		if taken, err := namedIn(a.Host.path(file), req.Account); err != nil {
			return err
		} else if taken {
			return a.refuse("the account name is already in " + file)
		}
	}
	if !secure.ValidHostPasswordHash(req.PasswordHash) {
		return a.refuse("the password is not a SHA-512 crypt hash")
	}
	// A stop before this point runs nothing. From here the account tools run to the end: a stop
	// that killed chpasswd, or the userdel that takes the account back, would leave an account in
	// wheel with no password, which keeps wheel non-empty and refuses the first run for good. The
	// unit's timeout still bounds the run, and systemd's SIGKILL ends it after its stop timeout.
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)

	// useradd's own defaults (/etc/login.defs): a private group, a home of HOME_MODE; wheel makes
	// the account a sudoer through AlmaLinux's own /etc/sudoers rule.
	if err := a.Run(ctx, "/usr/sbin/useradd", []string{"--create-home", "--user-group", "--groups", "wheel",
		"--shell", "/bin/bash", "--", req.Account}, nil); err != nil {
		return fmt.Errorf("useradd: %w", err)
	}
	// The hash on stdin, never in argv: chpasswd -e writes it to /etc/shadow as it is.
	if err := a.Run(ctx, "/usr/sbin/chpasswd", []string{"--encrypted"}, []byte(req.Account+":"+req.PasswordHash+"\n")); err != nil {
		// An account in wheel that nobody can sign in to would close the path for nothing: take it
		// back, so the person can try again from the first run.
		if derr := a.Run(ctx, "/usr/sbin/userdel", []string{"--remove", "--", req.Account}, nil); derr != nil {
			fmt.Fprintf(a.Out, "olivares-host-admin: userdel %s after the failed chpasswd: %v\n", req.Account, derr)
		}
		return fmt.Errorf("chpasswd: %w", err)
	}
	marker, err := os.OpenFile(a.Host.path(secure.HostAdminClosedMarker), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return fmt.Errorf("close the host administrator path: %w", err)
	}
	_, werr := marker.WriteString(req.Account + "\n")
	if serr := marker.Sync(); werr == nil {
		werr = serr
	}
	if cerr := marker.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("close the host administrator path: %w", werr)
	}
	fmt.Fprintf(a.Out, "olivares-host-admin: created %s in wheel; this path is closed\n", req.Account)
	return nil
}

// deliveredSetupToken reads root's delivered setup token only while it is the file first boot made:
// regular, 0600, one link, owned by the helper's own account (root), reached through no symlink. A
// token another account owns or can read proves nothing; a link may lead to a file someone else wrote.
func (a HostAdmin) deliveredSetupToken() ([]byte, error) {
	f, err := os.OpenFile(a.Host.path(filepath.Join(StateDir, setupTokenDeliveryFile)), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("not a regular 0600 file of one link that this account owns")
	}
	return io.ReadAll(io.LimitReader(f, hostAdminRequestMax))
}

func (a HostAdmin) requestPath() string {
	return filepath.Join(a.Host.path(secure.HostAdminSpoolDir), secure.HostAdminRequestFile)
}

// take reads the request, which must be a regular file of the product account no larger than
// hostAdminRequestMax. Apply removes it when the run is over.
func (a HostAdmin) take() (hostAdminRequest, error) {
	var req hostAdminRequest
	f, err := os.OpenFile(a.requestPath(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return req, a.refuse("no request")
	}
	if err != nil {
		return req, a.refuse("the request is not a regular file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return req, err
	}
	uid, _, known := a.Host.accountIDs(productAccount)
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Size() > hostAdminRequestMax || !known || !ok || int(st.Uid) != uid {
		return req, a.refuse("the request is not the product account's regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, hostAdminRequestMax+1))
	if err != nil {
		return req, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || decoder.More() {
		return req, a.refuse("the request is not one hand-over document")
	}
	return req, nil
}

// namedIn reports whether a colon-separated account database names name in its first field.
func namedIn(path, name string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(io.LimitReader(f, 1<<20))
	for scanner.Scan() {
		if first, _, _ := strings.Cut(scanner.Text(), ":"); first == name {
			return true, nil
		}
	}
	return false, scanner.Err()
}
