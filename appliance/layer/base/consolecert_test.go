// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/core/secure"
)

// engineStarted makes the pair the product creates at its first start in root's data directory, with
// its local CA beside it, and returns the host that holds it.
func engineStarted(t *testing.T) Host {
	t.Helper()
	host := Host{Root: t.TempDir()}
	dir := host.path(ProductDataDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, _, err := secure.EnsureTLSCert(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	return host
}

func consoleDir(t *testing.T, host Host) string {
	t.Helper()
	dir := host.path(ConsoleTLSDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// selfSignedPair is the pair `olivares-portal-cert generate` makes, or an operator installs: a
// certificate no local CA signed.
func selfSignedPair(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "operator.example"},
		DNSNames: []string{"operator.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The pair is where cockpit-ws reads one (cockpit-ws(8)): the last *.cert of /etc/cockpit/ws-certs.d in alphabetical
// order, its key in the file of the same name ending .key. It sorts after the self-signed pair Cockpit makes when it
// finds none, and its staging name is never taken for a certificate.
func TestConsoleCertificateIsWhereCockpitReadsIt(t *testing.T) {
	if ConsoleTLSDir != "/etc/cockpit/ws-certs.d" {
		t.Fatalf("the pair is written to %s, not Cockpit's certificate directory", ConsoleTLSDir)
	}
	stem, ok := strings.CutSuffix(ConsoleCertName, ".cert")
	if !ok || ConsoleKeyName != stem+".key" {
		t.Fatalf("cockpit-ws reads the key of %s from %s.key, not %s", ConsoleCertName, stem, ConsoleKeyName)
	}
	if ConsoleCertName <= "0-self-signed.cert" {
		t.Errorf("%s sorts before Cockpit's own self-signed pair, which would win", ConsoleCertName)
	}
	for _, suffix := range []string{".cert", ".crt"} {
		if strings.HasSuffix(stagedConsoleKey, suffix) {
			t.Errorf("the staging name %s would be read as a certificate", stagedConsoleKey)
		}
	}
}

// Cockpit's certificate is signed by the product's own local CA, for the names the product's certificate
// carries, so the operator trusts one CA for :8443 and :9090.
func TestConsoleCertificateIsSignedByTheProductsLocalCA(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	created, fingerprint, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	if err != nil || !created || fingerprint == "" {
		t.Fatalf("created=%v fingerprint=%q: %v", created, fingerprint, err)
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, ConsoleCertName), filepath.Join(dir, ConsoleKeyName))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read(t, host.path(ProductDataDir+"/tls.crt.ca"))) {
		t.Fatal("no product CA")
	}
	names := []string{"localhost", "127.0.0.1", "::1"}
	if name, err := os.Hostname(); err == nil && name != "" {
		names = append(names, name)
	}
	for _, name := range names {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Errorf("the product's CA does not verify %q: %v", name, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != ConsoleCertName && e.Name() != ConsoleKeyName {
			t.Errorf("first boot left %s beside the pair", e.Name())
		}
	}
	if info, err := os.Stat(filepath.Join(dir, ConsoleKeyName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the console's key: %v, %v", info, err)
	}
}

// Running again with the same host names changes nothing: the pair is kept, not re-issued at each start.
func TestConsoleCertificateIsKeptWhenNothingChanged(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	if _, _, err := (ConsoleCertificate{Host: host}).Issue(context.Background()); err != nil {
		t.Fatal(err)
	}
	cert, key := read(t, filepath.Join(dir, ConsoleCertName)), read(t, filepath.Join(dir, ConsoleKeyName))
	created, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	if err != nil || created {
		t.Fatalf("created=%v: %v", created, err)
	}
	if !bytes.Equal(cert, read(t, filepath.Join(dir, ConsoleCertName))) || !bytes.Equal(key, read(t, filepath.Join(dir, ConsoleKeyName))) {
		t.Error("an unchanged host was re-issued")
	}
}

// The key is written under its fixed staging name and renamed into place, so cockpit-ws never reads a half-written
// key. A leftover of a run that stopped there is overwritten, never certified.
func TestConsoleKeyIsStagedUnderItsLabeledName(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	if err := os.WriteFile(filepath.Join(dir, stagedConsoleKey), []byte("half a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (ConsoleCertificate{Host: host}).Issue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, stagedConsoleKey)); !os.IsNotExist(err) {
		t.Errorf("the staged key was not renamed into place: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, ConsoleCertName), filepath.Join(dir, ConsoleKeyName)); err != nil {
		t.Errorf("the pair does not load: %v", err)
	}
}

// A leftover that is not private to its owner is refused: the key must never exist wider than 0600.
func TestConsoleKeyRefusesAWideStagingFile(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	staged := filepath.Join(dir, stagedConsoleKey)
	if err := os.WriteFile(staged, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(staged, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Refused {
		t.Fatalf("want a refusal, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, ConsoleKeyName)); !os.IsNotExist(err) {
		t.Errorf("a key was installed from a wide staging file: %v", err)
	}
	if len(read(t, staged)) != 0 {
		t.Error("the wide staging file received the key")
	}
}

// The staging name is opened without following a link: a link there is refused and its target is left alone.
func TestConsoleKeyDoesNotFollowALinkAtItsStagingName(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("not the key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, stagedConsoleKey)); err != nil {
		t.Fatal(err)
	}
	_, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Refused {
		t.Fatalf("want a refusal, got %v", err)
	}
	if string(read(t, target)) != "not the key" {
		t.Error("the link's target was written through")
	}
}

// A key that is not a regular file is not a key first boot replaces: the operator's certificate stays.
func TestConsoleCertificateRefusesAKeyThatIsNotARegularFile(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	certPEM, _ := selfSignedPair(t)
	if err := os.WriteFile(filepath.Join(dir, ConsoleCertName), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nowhere"), filepath.Join(dir, ConsoleKeyName)); err != nil {
		t.Fatal(err)
	}
	_, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Refused {
		t.Fatalf("want a refusal, got %v", err)
	}
	if !bytes.Equal(certPEM, read(t, filepath.Join(dir, ConsoleCertName))) {
		t.Error("the operator's certificate was overwritten")
	}
}

// A key already in place with no certificate (a run that stopped between the two) is the key certified.
func TestConsoleCertificateCertifiesAKeyAlreadyInPlace(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	keyPEM, err := secure.NewTLSKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ConsoleKeyName), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	created, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	if err != nil || !created {
		t.Fatalf("created=%v: %v", created, err)
	}
	if !bytes.Equal(keyPEM, read(t, filepath.Join(dir, ConsoleKeyName))) {
		t.Error("the key in place was replaced")
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, ConsoleCertName), filepath.Join(dir, ConsoleKeyName)); err != nil {
		t.Errorf("the pair does not load: %v", err)
	}
}

// A certificate with a key that is not its own, or a key others can read, is refused and nothing is replaced.
func TestConsoleCertificateRefusesAKeyThatDoesNotFitOrIsTooOpen(t *testing.T) {
	for _, tc := range []struct {
		name    string
		withCrt bool
		mode    os.FileMode
	}{
		{"another key than the certificate's", true, 0o600},
		{"a key others can read", false, 0o644},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := engineStarted(t)
			dir := consoleDir(t, host)
			certPEM, _ := selfSignedPair(t)
			_, otherKey := selfSignedPair(t)
			if tc.withCrt {
				if err := os.WriteFile(filepath.Join(dir, ConsoleCertName), certPEM, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, ConsoleKeyName), otherKey, tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dir, ConsoleKeyName), tc.mode); err != nil {
				t.Fatal(err)
			}
			_, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
			var outcome *Outcome
			if !errors.As(err, &outcome) || outcome.State != Refused {
				t.Fatalf("want a refusal, got %v", err)
			}
			if tc.withCrt && !bytes.Equal(certPEM, read(t, filepath.Join(dir, ConsoleCertName))) {
				t.Error("the certificate was overwritten")
			}
			if !tc.withCrt {
				if _, err := os.Stat(filepath.Join(dir, ConsoleCertName)); !os.IsNotExist(err) {
					t.Errorf("a certificate was written for a key others can read: %v", err)
				}
			}
		})
	}
}

// The CA is whole only when its certificate, its key and the leaf the engine makes last are all there.
func TestConsoleCertificateWaitsForEachFileOfTheProductsCA(t *testing.T) {
	for _, missing := range []string{"tls.crt", "tls.crt.ca", "tls.key.ca"} {
		t.Run(missing, func(t *testing.T) {
			host := engineStarted(t)
			dir := consoleDir(t, host)
			if err := os.Remove(host.path(ProductDataDir + "/" + missing)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			_, _, err := ConsoleCertificate{Host: host, Poll: 10 * time.Millisecond}.Issue(ctx)
			var outcome *Outcome
			if !errors.As(err, &outcome) || outcome.State != Pending {
				t.Fatalf("want pending, got %v", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatalf("files written before the CA was whole: %v, %v", entries, err)
			}
		})
	}
}

// A CA file that is there but cannot be read is a refusal naming the cause, not four minutes of waiting.
func TestConsoleCertificateRefusesACAItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory its mode closes")
	}
	host := engineStarted(t)
	consoleDir(t, host)
	data := host.path(ProductDataDir)
	if err := os.Chmod(data, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(data, 0o750) })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, _, err := ConsoleCertificate{Host: host, Poll: 10 * time.Millisecond}.Issue(ctx)
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Refused {
		t.Fatalf("want a refusal, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("the refusal came after %v: it waited", time.Since(start))
	}
}

// The key is written into the console's directory: one another account can write is not used.
func TestConsoleCertificateRefusesADirectoryOthersCanWrite(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	_, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Refused {
		t.Fatalf("want a refusal, got %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("files written into the open directory: %v, %v", entries, err)
	}
}

// A pair the operator installed, or made on request, is not replaced.
func TestConsoleCertificateLeavesAnOperatorsPairIntact(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	certPEM, keyPEM := selfSignedPair(t)
	if err := os.WriteFile(filepath.Join(dir, ConsoleCertName), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ConsoleKeyName), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, key := read(t, filepath.Join(dir, ConsoleCertName)), read(t, filepath.Join(dir, ConsoleKeyName))
	created, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	if err != nil || created {
		t.Fatalf("created=%v: %v", created, err)
	}
	if !bytes.Equal(cert, read(t, filepath.Join(dir, ConsoleCertName))) || !bytes.Equal(key, read(t, filepath.Join(dir, ConsoleKeyName))) {
		t.Error("the operator's pair was replaced")
	}
}

// A certificate without its key is a state first boot does not repair by overwriting the certificate.
func TestConsoleCertificateRefusesACertificateWithoutItsKey(t *testing.T) {
	host := engineStarted(t)
	dir := consoleDir(t, host)
	cert := []byte("an installed certificate")
	if err := os.WriteFile(filepath.Join(dir, ConsoleCertName), cert, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Refused {
		t.Fatalf("want a refusal, got %v", err)
	}
	if !bytes.Equal(cert, read(t, filepath.Join(dir, ConsoleCertName))) {
		t.Error("the certificate was overwritten")
	}
}

// First boot waits for the product's first start, which makes the CA, and writes nothing before it.
func TestConsoleCertificateWaitsForTheProductsCA(t *testing.T) {
	host := Host{Root: t.TempDir()}
	dir := consoleDir(t, host)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, _, err := ConsoleCertificate{Host: host, Poll: 10 * time.Millisecond}.Issue(ctx)
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Pending {
		t.Fatalf("want pending, got %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("files written before the CA existed: %v, %v", entries, err)
	}
}

func TestConsoleCertificateIssuesOnceTheProductHasStarted(t *testing.T) {
	started := engineStarted(t)
	host := Host{Root: t.TempDir()}
	dir := consoleDir(t, host)
	go func() {
		time.Sleep(60 * time.Millisecond)
		// The product's first start lands in the data directory the step watches.
		src := started.path(ProductDataDir)
		dst := host.path(ProductDataDir)
		_ = os.MkdirAll(dst, 0o750)
		// Each file lands whole, as the product's own writes do, the leaf last.
		for _, name := range []string{"tls.key.ca", "tls.crt.ca", "tls.key", "tls.crt"} {
			if data, err := os.ReadFile(filepath.Join(src, name)); err == nil {
				_ = os.WriteFile(filepath.Join(dst, name+".part"), data, 0o600)
				_ = os.Rename(filepath.Join(dst, name+".part"), filepath.Join(dst, name))
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	created, _, err := ConsoleCertificate{Host: host, Poll: 10 * time.Millisecond}.Issue(ctx)
	if err != nil || !created {
		t.Fatalf("created=%v: %v", created, err)
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, ConsoleCertName), filepath.Join(dir, ConsoleKeyName)); err != nil {
		t.Errorf("the pair does not load: %v", err)
	}
}

// First boot does not create the console's directory: the package does, and the unit may not.
func TestConsoleCertificateRefusesWithoutTheConsolesDirectory(t *testing.T) {
	host := engineStarted(t)
	_, _, err := ConsoleCertificate{Host: host}.Issue(context.Background())
	var outcome *Outcome
	if !errors.As(err, &outcome) || outcome.State != Refused {
		t.Fatalf("want a refusal, got %v", err)
	}
	if _, err := os.Stat(host.path(ConsoleTLSDir)); !os.IsNotExist(err) {
		t.Errorf("the directory was created: %v", err)
	}
}

// consoleRunDir makes the console's runtime directory as PID 1 does for the unit: root's, 0700.
func consoleRunDir(t *testing.T, host Host) string {
	t.Helper()
	dir := host.path(ConsoleIssueDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The login screen shows the SHA-256 fingerprint of the product's local certificate authority, the one a browser's
// certificate viewer shows for :8443 and :9090, so the person compares it before trusting the authority. It is the
// authority's, not the leaf's, read apart from what the step reads, in the colon form browsers print.
func TestConsoleAuthority_TheLoginScreenShowsTheAuthoritysFingerprint(t *testing.T) {
	host := engineStarted(t)
	consoleDir(t, host)
	run := consoleRunDir(t, host)
	if _, _, err := (ConsoleCertificate{Host: host}).Issue(context.Background()); err != nil {
		t.Fatal(err)
	}
	shown, err := ConsoleCertificate{Host: host}.ShowAuthority(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(read(t, filepath.Join(host.path(ProductDataDir), "tls.crt.ca")))
	if block == nil {
		t.Fatal("the product's CA file holds no certificate")
	}
	sum := sha256.Sum256(block.Bytes)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	want := strings.Join(parts, ":")
	if shown != want {
		t.Fatalf("the step reports %s, the authority's SHA-256 is %s", shown, want)
	}
	issue := filepath.Join(run, ConsoleAuthorityIssueFile)
	text := string(read(t, issue))
	if !strings.Contains(text, want) {
		t.Fatalf("the login screen does not show the authority's fingerprint:\n%s", text)
	}
	// agetty rewrites a backslash escape; the text must print as written.
	if strings.Contains(text, `\`) {
		t.Fatalf("the screen text holds an agetty escape:\n%s", text)
	}
	if info, err := os.Stat(issue); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the screen file is %v (%v), not 0600", info, err)
	}
}

// The directory is the unit's own, private to root; a directory others can write is not trusted with the file.
func TestConsoleAuthority_RefusesADirectoryOthersCanReach(t *testing.T) {
	host := engineStarted(t)
	consoleDir(t, host)
	run := consoleRunDir(t, host)
	if err := os.Chmod(run, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (ConsoleCertificate{Host: host}).Issue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := (ConsoleCertificate{Host: host}).ShowAuthority(context.Background()); err == nil {
		t.Fatal("the step wrote into a directory group and others can reach")
	}
	if _, err := os.Stat(filepath.Join(run, ConsoleAuthorityIssueFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a screen file exists: %v", err)
	}
}

// agetty reads the file through the link the package ships; it sorts after the static banner, and tty1's agetty reads
// the setup token after /etc/issue.d.
func TestConsoleAuthority_TheLinkAgettyReadsIsTheFileItWrites(t *testing.T) {
	const link = "/etc/issue.d/olivares-ca.issue"
	if !("olivares-appliance.issue" < "olivares-ca.issue") {
		t.Fatal("the fingerprint would not print after the banner")
	}
	for _, c := range readManifest(t).Contents {
		if c.Dst == link {
			if c.Type != "symlink" || c.Src != ConsoleIssueDir+"/"+ConsoleAuthorityIssueFile {
				t.Fatalf("the link is %+v, not a symlink to %s/%s", c, ConsoleIssueDir, ConsoleAuthorityIssueFile)
			}
			return
		}
	}
	t.Fatal("the package ships no " + link)
}

// authorityUpTo105 makes the product's files as a version up to 1.0.5 left them: an authority that excludes the empty
// email address and the empty URI name, which Java does not read, and the certificate it signed.
func authorityUpTo105(t *testing.T) Host {
	t.Helper()
	host := engineStarted(t)
	dir := host.path(ProductDataDir)
	parse := func(name string) *x509.Certificate {
		block, _ := pem.Decode(read(t, filepath.Join(dir, name)))
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	signer := func(name string) crypto.Signer {
		block, _ := pem.Decode(read(t, filepath.Join(dir, name)))
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return key.(crypto.Signer)
	}
	ca, leaf, caKey := parse("tls.crt.ca"), parse("tls.crt"), signer("tls.key.ca")
	ca.PermittedEmailAddresses, ca.PermittedURIDomains = nil, nil
	ca.ExcludedEmailAddresses, ca.ExcludedURIDomains = []string{""}, []string{""}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, signer("tls.key").Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
	for name, data := range map[string][]byte{"tls.crt.ca": caPEM, "tls.crt": bundle} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return host
}

// After an update from 1.0.5 the product writes its authority's certificate again at its first start, and this step
// starts with the product. The login screen waits for that and shows the authority in use. Cockpit's pair does not: a new
// one restarts Cockpit, where the update may be running, and the pair of before stays valid. The next start issues it.
func TestConsoleAuthority_TheFirstStartAfterAnUpdateShowsTheAuthorityInUse(t *testing.T) {
	host := authorityUpTo105(t)
	dir := consoleDir(t, host)
	consoleRunDir(t, host)
	data := host.path(ProductDataDir)
	step := ConsoleCertificate{Host: host, Poll: 10 * time.Millisecond, Rewrite: 5 * time.Second}
	if _, _, err := step.Issue(context.Background()); err != nil { // an earlier start of the version of before
		t.Fatal(err)
	}
	before, pair := read(t, filepath.Join(data, "tls.crt.ca")), read(t, filepath.Join(dir, ConsoleCertName))
	if created, _, err := step.Issue(context.Background()); err != nil || created {
		t.Fatalf("the step issued a pair during the update: created=%v, %v", created, err)
	}
	started := make(chan error, 1)
	go func() {
		time.Sleep(60 * time.Millisecond) // the product opens its store first
		_, _, err := secure.EnsureTLSCert(filepath.Join(data, "tls.crt"), filepath.Join(data, "tls.key"))
		started <- err
	}()
	shown, showErr := step.ShowAuthority(context.Background())
	if err := errors.Join(<-started, showErr); err != nil {
		t.Fatal(err)
	}
	inUse := read(t, filepath.Join(data, "tls.crt.ca"))
	if bytes.Equal(before, inUse) {
		t.Fatal("the fixture is not an authority the product writes again")
	}
	block, _ := pem.Decode(inUse)
	if sum := sha256.Sum256(block.Bytes); strings.ReplaceAll(shown, ":", "") != fmt.Sprintf("%X", sum) {
		t.Errorf("the login screen shows %s, the authority in use has %X", shown, sum)
	}
	if !bytes.Equal(pair, read(t, filepath.Join(dir, ConsoleCertName))) {
		t.Error("Cockpit's pair changed during the update")
	}
	if created, _, err := step.Issue(context.Background()); err != nil || !created {
		t.Fatalf("the next start: created=%v, %v; want the pair issued again", created, err)
	}
	if !bytes.HasSuffix(read(t, filepath.Join(dir, ConsoleCertName)), inUse) {
		t.Error("after the next start Cockpit's pair does not carry the authority in use")
	}
}

// A product that does not start may not keep Cockpit, which starts after this step, from the person who repairs it.
func TestConsoleAuthority_AProductThatDoesNotStartHoldsTheStepForABoundedTime(t *testing.T) {
	host := authorityUpTo105(t)
	run := consoleRunDir(t, host)
	step := ConsoleCertificate{Host: host, Poll: 10 * time.Millisecond, Rewrite: 50 * time.Millisecond}
	shown, err := step.ShowAuthority(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(read(t, filepath.Join(run, ConsoleAuthorityIssueFile))), shown) {
		t.Error("the login screen does not show the authority there is")
	}
}
