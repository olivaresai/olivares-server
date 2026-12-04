// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The Anaconda kickstarts of the ISOs before 1.0 declared https://<host name>:9443 as
// product.public_console_url. 9443 was the Appliance Console's port (removed, #4876), never the product's, so that
// address never served the product: passkeys failed its origin check on :8443, and the portal
// refuses to change an address the deployment sets. The package upgrade rewrites that one default.
const (
	oldInstallerConsolePort = "9443"
	productConsolePort      = "8443"
	hostnameFile            = "/etc/hostname"
	// kernelHostnameFile is the kernel's host name, the one first boot's domain may read (FBOOT-25).
	kernelHostnameFile = "/proc/sys/kernel/hostname"
	// productUnitFile is an administrator's copy of the product unit, which takes precedence
	// over the package's.
	productUnitFile = "/etc/systemd/system/olivares.service"
	publicURLKey    = "OLIVARES_PUBLIC_URL"
)

// ConsoleAddressMigration is the audit entry of the rewrite: what the drop-in declared, what it
// declares now, when and by which step. It is additive within record schema v1.
type ConsoleAddressMigration struct {
	From string `json:"from"`
	To   string `json:"to"`
	At   string `json:"at"`
	By   string `json:"by"`
}

const consoleAddressStep = "appliance-firstboot migrate-console-address (package upgrade)"

// productDropInContent is the drop-in first boot writes for an address; ProductConfig.Apply and
// the upgrade step write the same bytes.
func productDropInContent(address string) string {
	return "# Written by the appliance first boot from product.public_console_url.\n" +
		"[Service]\nEnvironment=" + publicURLKey + "=" + address + "\n"
}

func dropInSum(content []byte) string {
	s := sha256.Sum256(content)
	return fmt.Sprintf("%x", s[:8])
}

// MigrateConsoleAddress rewrites the product's address to https://<host name>:8443 when, and only
// when, it is exactly the old kickstart default for this host and nobody changed it: first boot is
// ready, its record shows generate-product-config wrote the drop-in with that default, the drop-in
// still holds those bytes, and no other file declares the address. Anything else is an
// administrator's address and is left as it is, record included. The rewrite is recorded in the
// first-boot record, and the product is restarted if it runs, so it takes the address now.
//
// It reports whether it rewrote and, when it did not, why. The caller holds Store.Lock.
func MigrateConsoleAddress(ctx context.Context, store Store, host Host, now func() time.Time) (bool, string, error) {
	rec, found, err := store.Load()
	if err != nil {
		return false, "", err
	}
	if !found || rec.State != Ready {
		return false, "first boot is not ready; the address is first boot's to write", nil
	}
	index := -1
	for i, c := range rec.Completed {
		if c.Stage == StageProductConfig {
			index = i
		}
	}
	if index < 0 {
		return false, "first boot recorded no product configuration", nil
	}
	name, err := os.ReadFile(host.path(hostnameFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, "", err
	}
	hostname := strings.ToLower(strings.TrimSpace(string(name)))
	if hostname == "" || strings.ContainsAny(hostname, " \t/:[]") {
		return false, "this host has no static name to compare with", nil
	}
	from := "https://" + hostname + ":" + oldInstallerConsolePort
	to := "https://" + hostname + ":" + productConsolePort
	legacy, current := []byte(productDropInContent(from)), []byte(productDropInContent(to))

	effect := string(rec.Completed[index].Effect)
	recorded := " drop-in=" + dropInSum(legacy)
	if !strings.HasSuffix(effect, recorded) && !strings.Contains(effect, recorded+" ") {
		return false, "first boot did not write the old installer default for this host name; the address is left as it is", nil
	}
	data, err := os.ReadFile(host.path(productDropIn))
	if errors.Is(err, os.ErrNotExist) {
		return false, "the product drop-in is gone; the address is left as it is", nil
	}
	if err != nil {
		return false, "", err
	}
	rewrite := bytes.Equal(data, legacy)
	if !rewrite && !bytes.Equal(data, current) {
		return false, "the product drop-in changed after first boot wrote it; the address is left as it is", nil
	}
	declared, err := publicURLDeclaredElsewhere(host)
	if err != nil {
		return false, "", err
	}
	if declared {
		return false, "another file declares " + publicURLKey + "; the address is left as it is", nil
	}

	// The drop-in first, then the record: a run stopped between the two finds the drop-in it wrote
	// and the default the record names, and records it (the !rewrite path above).
	if rewrite {
		if err := writeAtomic(filepath.Dir(host.path(productDropIn)), filepath.Base(productDropIn), current, 0o644); err != nil {
			return false, "", err
		}
	}
	rec.Completed[index].Effect = Effect(strings.Replace(effect, recorded, " drop-in="+dropInSum(current), 1))
	rec.ConsoleAddressMigration = &ConsoleAddressMigration{From: from, To: to, At: now().UTC().Format(time.RFC3339), By: consoleAddressStep}
	if err := store.Save(rec); err != nil {
		return false, "", err
	}
	if _, err := host.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return true, "", Refuse("the address was rewritten and systemd could not reload its unit files; the product takes it at its next start")
	}
	if _, err := host.Run(ctx, "systemctl", "try-restart", productUnit); err != nil {
		return true, "", Refuse("the address was rewritten and the product could not be restarted; it takes it at its next start")
	}
	return true, "", nil
}

// publicURLDeclaredElsewhere reports whether a file other than the appliance's drop-in declares
// the address: another drop-in of the product unit (systemctl edit writes override.conf), an
// administrator's copy of the unit, or an uncommented line of the product's environment file.
func publicURLDeclaredElsewhere(host Host) (bool, error) {
	dir := filepath.Dir(productDropIn)
	entries, err := os.ReadDir(host.path(dir))
	if err != nil {
		return false, err
	}
	files := []string{productUnitFile}
	for _, e := range entries {
		if e.Name() != filepath.Base(productDropIn) && strings.HasSuffix(e.Name(), ".conf") {
			files = append(files, filepath.Join(dir, e.Name()))
		}
	}
	for _, name := range files {
		found, err := declares(host.path(name), func(line string) bool {
			return line[0] != '#' && line[0] != ';' && strings.Contains(line, publicURLKey)
		})
		if err != nil || found {
			return found, err
		}
	}
	return declares(host.path(productEnvFile), func(line string) bool {
		return strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(line, "export ")), publicURLKey+"=")
	})
}

// declares reports whether a non-empty line of the file matches. A missing file declares nothing.
func declares(path string, match func(line string) bool) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	lines := bufio.NewScanner(bytes.NewReader(data))
	for lines.Scan() {
		if line := strings.TrimSpace(lines.Text()); line != "" && match(line) {
			return true, nil
		}
	}
	return false, lines.Err()
}
