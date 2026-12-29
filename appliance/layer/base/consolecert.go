// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/olivaresai/olivares/core/secure"
)

// ConsoleTLSDir is Cockpit's certificate directory. cockpit-ws serves the last *.cert (or *.crt) file of it in
// alphabetical order, with the key in the file of the same name ending .key (cockpit-ws(8)). The product's pair is
// ConsoleCertName and ConsoleKeyName: it sorts after the 0-self-signed.cert Cockpit makes when it finds none, and
// before a name an operator would choose for a pair of their own, which then wins. The directory is the cockpit-ws
// package's, root-owned and 0755, labeled cert_t by Cockpit's SELinux policy (cockpit-ws-selinux).
const ConsoleTLSDir = "/etc/cockpit/ws-certs.d"

// The product's pair in ConsoleTLSDir.
const (
	ConsoleCertName = "50-olivares.cert"
	ConsoleKeyName  = "50-olivares.key"
)

// stagedConsoleKey is the name the key is written under, 0600 from its creation, before it is renamed into place: a
// half-written key never carries the name cockpit-ws reads. The name does not end in .cert, so cockpit-ws never takes
// it for a certificate.
const stagedConsoleKey = ConsoleKeyName + ".new"

// consoleWait is how often the step looks for the product's CA while it is still being made.
const consoleWait = 2 * time.Second

// authorityWait bounds the wait for a product that is about to write its authority's certificate again, which it does
// after it has opened its store. Cockpit starts after this step, so a product that does not start may not hold it longer.
const authorityWait = 2 * time.Minute

// ConsoleCertificate gives Cockpit (:9090) a TLS pair signed by the product's local CA, the CA the engine made at its
// first start and signs :8443 with: the operator trusts one CA for both consoles.
// It makes no CA, so it waits for the engine's, and it runs at every start of the product, so a
// changed host name or address is re-issued from the same CA and key. A pair the operator installed,
// or made on request, is left as it is.
type ConsoleCertificate struct {
	Host Host
	// Poll is how often the step looks for the product's CA; zero means consoleWait.
	Poll time.Duration
	// Rewrite bounds the wait for an authority that the product is about to write again; zero means authorityWait.
	Rewrite time.Duration
}

// Issue makes or renews the console's pair and reports whether it wrote a certificate, with the
// certificate's SHA-256 fingerprint. It returns a Pending outcome while the product has not made its CA
// by ctx's deadline, and a Refused one for a state it will not repair by overwriting.
func (c ConsoleCertificate) Issue(ctx context.Context) (created bool, fingerprint string, err error) {
	data := c.Host.path(ProductDataDir)
	// The engine makes its CA, then its leaf: the leaf's presence says the CA pair is whole.
	caCert, caKey := filepath.Join(data, "tls.crt.ca"), filepath.Join(data, "tls.key.ca")
	if err := c.waitForProductCA(ctx, filepath.Join(data, "tls.crt"), caCert, caKey); err != nil {
		return false, "", err
	}
	dir := c.Host.path(ConsoleTLSDir)
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist) || (err == nil && !info.IsDir()):
		return false, "", Refuse(ConsoleTLSDir + " does not exist; the cockpit-ws package creates it")
	case err != nil:
		return false, "", Refuse(ConsoleTLSDir + " cannot be read: " + err.Error())
	case info.Mode().Perm()&0o022 != 0 || !ownedByThisAccount(info):
		// The key is written into this directory: no other account may be able to put a file there first.
		return false, "", Refuse(ConsoleTLSDir + " is writable by group or others, or not owned by this account; first boot does not write a key into it")
	}
	cert, key := filepath.Join(dir, ConsoleCertName), filepath.Join(dir, ConsoleKeyName)
	if err := placeConsoleKey(dir, cert, key); err != nil {
		return false, "", err
	}
	created, fingerprint, err = secure.EnsureTLSCertSignedBy(cert, key, caCert, caKey)
	if err != nil {
		return false, "", Refuse("the console's certificate cannot be issued from the product's CA: " + err.Error())
	}
	return created, fingerprint, nil
}

func (c ConsoleCertificate) waitForProductCA(ctx context.Context, files ...string) error {
	poll := c.Poll
	if poll <= 0 {
		poll = consoleWait
	}
	for {
		missing := ""
		for _, f := range files {
			info, err := os.Stat(f)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				// A file that is there but cannot be read is not one the product is still making.
				return Refuse("the product's local CA cannot be read: " + err.Error())
			}
			if err != nil || !info.Mode().IsRegular() {
				missing = f
				break
			}
		}
		if missing == "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return Wait("the product has not made its local CA yet (" + filepath.Base(missing) + " is absent)")
		case <-time.After(poll):
		}
	}
}

// placeConsoleKey makes Cockpit's key when there is none, under stagedConsoleKey, 0600 from its
// creation. A key already in place is kept: it is the console's, and a re-issue certifies it again. A
// certificate with no key is refused, because making a key would replace a certificate that may be the
// operator's.
func placeConsoleKey(dir, cert, key string) error {
	if info, err := os.Lstat(key); err == nil {
		if !info.Mode().IsRegular() {
			return Refuse(ConsoleTLSDir + "/" + ConsoleKeyName + " is not a regular file; first boot does not replace it")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Refuse("the console's key cannot be measured: " + err.Error())
	}
	if _, err := os.Lstat(cert); err == nil {
		return Refuse(ConsoleTLSDir + "/" + ConsoleCertName + " exists without " + ConsoleKeyName + "; first boot does not replace a certificate it did not issue with a new key")
	}
	pemKey, err := secure.NewTLSKeyPEM()
	if err != nil {
		return Refuse("no key could be generated for the console: " + err.Error())
	}
	staged := filepath.Join(dir, stagedConsoleKey)
	// O_TRUNC reuses a leftover of a run that stopped here, which first boot may not remove; the mode
	// is checked on the descriptor before anything is written, so a leftover wider than 0600 never
	// receives the key.
	f, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return Refuse("the console's key cannot be staged: " + err.Error())
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		_ = f.Close()
		return Refuse(ConsoleTLSDir + "/" + stagedConsoleKey + " is not a private regular file; remove it")
	}
	if _, err := f.Write(pemKey); err != nil {
		_ = f.Close()
		return Refuse("the console's key cannot be written: " + err.Error())
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return Refuse("the console's key cannot be flushed: " + err.Error())
	}
	if err := f.Close(); err != nil {
		return Refuse("the console's key cannot be closed: " + err.Error())
	}
	if err := os.Rename(staged, key); err != nil {
		return Refuse(fmt.Sprintf("the console's key cannot be placed: %v", err))
	}
	// The name reaches the disk before the certificate is issued for it: a certificate that
	// survives a power cut without its key is one first boot refuses to replace.
	if err := secure.SyncDir(dir); err != nil {
		return Refuse("the console's key cannot be flushed: " + err.Error())
	}
	return nil
}

// ConsoleAuthorityIssueFile is the file in ConsoleIssueDir that shows the product's local certificate authority's
// fingerprint on the login screen. agetty reads it through the link the base package ships as
// /etc/issue.d/olivares-ca.issue, which sorts after the static banner; tty1's agetty reads the setup token after
// /etc/issue.d.
const ConsoleAuthorityIssueFile = "ca.issue"

// ShowAuthority writes the SHA-256 fingerprint of the product's local certificate authority to the login screen, in
// the colon form a browser's certificate viewer shows, and returns it. The authority signs :8443 and :9090, so the
// person compares this before trusting it. It runs after Issue, which waited for the authority, and waits for one the
// product is about to write again. Issue does not wait for that: the pair it has stays valid, because the authority
// keeps its key and name, and a new pair restarts a running Cockpit, where the update may be running in a terminal; the
// next start issues it. It writes only its one file, 0600, into the unit's private runtime directory, and holds no
// secret.
func (c ConsoleCertificate) ShowAuthority(ctx context.Context) (string, error) {
	c.waitForRewrittenCA(ctx, filepath.Join(c.Host.path(ProductDataDir), "tls.crt"))
	data, err := os.ReadFile(filepath.Join(c.Host.path(ProductDataDir), "tls.crt.ca"))
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("the product's CA file holds no certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	fingerprint := strings.Join(parts, ":")
	dir := c.Host.path(ConsoleIssueDir)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 || !ownedByThisAccount(info) {
		return "", errors.New(ConsoleIssueDir + " is not a directory private to this account; its unit creates it")
	}
	text := "Trust the product's certificate authority from /trust on port 8443 (ports 8443 and 9090), and\n" +
		"compare its SHA-256 fingerprint with the one shown here:\n  " + fingerprint + "\n"
	if err := writeAtomic(dir, ConsoleAuthorityIssueFile, []byte(text), 0o600); err != nil {
		return "", err
	}
	return fingerprint, nil
}

// waitForRewrittenCA waits while the product still has to write its authority's certificate again: the first start of a
// version that does it, after an update or a restore. This step starts with the product, so without the wait the login
// screen shows, until the next start, the fingerprint of the certificate the product was about to replace. A product
// that does not get there in time is no failure: the screen shows the certificate there is.
func (c ConsoleCertificate) waitForRewrittenCA(ctx context.Context, leaf string) {
	poll, bound := c.Poll, c.Rewrite
	if poll <= 0 {
		poll = consoleWait
	}
	if bound <= 0 {
		bound = authorityWait
	}
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	for secure.LocalCAToRewrite(leaf) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}
