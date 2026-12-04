// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package answers

import (
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

func validate(d *document) error {
	if d.SchemaVersion != "appliance-answers/v1" {
		return invalid("$.schema_version", "expected appliance-answers/v1")
	}
	switch d.Source {
	case "file", "nocloud", "guestinfo", "systemd-credential", "local-assistant":
	default:
		return invalid("$.source", "select exactly one supported provenance label")
	}
	switch d.Host.Owner {
	case "cloud-init":
	case "local":
		// The installer writes these answers as a file; every other carrier implies cloud-init.
		if d.Source != "file" {
			return invalid("$.source", "expected file when host.owner is local")
		}
		// Olivares applies no SSH key on a host it owns; keys come only through cloud-init.
		if len(d.Host.SSHAuthorizedKeys) != 0 {
			return invalid("$.host.ssh_authorized_keys", "expected none when host.owner is local")
		}
	default:
		return invalid("$.host.owner", "expected cloud-init or local")
	}
	if !kernelHostname(d.Host.Hostname) {
		return invalid("$.host.hostname", "expected a DNS-shaped kernel hostname of at most 64 ASCII bytes with a nonnumeric final label")
	}
	d.Host.Hostname = strings.ToLower(d.Host.Hostname)
	if err := validateNetwork(&d.Host.Network); err != nil {
		return err
	}
	if !timeZoneName(d.Host.Time.Timezone) {
		return invalid("$.host.time.timezone", "expected UTC or a time zone database name such as Europe/Madrid")
	}
	if len(d.Host.Time.Servers) < 1 || len(d.Host.Time.Servers) > 8 {
		return invalid("$.host.time.servers", "expected 1 to 8 distinct time servers")
	}
	for i, value := range d.Host.Time.Servers {
		normal, ok := endpointHost(value)
		if !ok {
			return invalid("$.host.time.servers["+strconv.Itoa(i)+"]", "expected a DNS name or unicast IP")
		}
		d.Host.Time.Servers[i] = normal
	}
	if sortAndHasDuplicate(d.Host.Time.Servers) {
		return invalid("$.host.time.servers", "duplicate time server")
	}
	if a := d.Host.Administrator; a != nil {
		// deferred: no administrator yet, first boot creates one. installed: the installer created it
		// and holds its credentials. Only the installer states either, in the document it labels source file.
		if *a != "deferred" && *a != "installed" {
			return invalid("$.host.administrator", "expected deferred or installed when present")
		}
		if d.Source != "file" {
			return invalid("$.host.administrator", "deferred or installed only in a document labelled source file")
		}
		if *a == "deferred" && len(d.Host.SSHAuthorizedKeys) != 0 {
			return invalid("$.host.ssh_authorized_keys", "expected none when host.administrator is deferred")
		}
	}
	// No key means no SSH login until the console creates the deferred administrator, or none
	// through these answers when the installer created the administrator. A local owner applies no key.
	if len(d.Host.SSHAuthorizedKeys) < 1 && d.Host.Administrator == nil && d.Host.Owner == "cloud-init" {
		return invalid("$.host.ssh_authorized_keys", "expected 1 to 16 SSH public keys")
	}
	for i, key := range d.Host.SSHAuthorizedKeys {
		if !sshPublicKey(key) {
			return invalid("$.host.ssh_authorized_keys["+strconv.Itoa(i)+"]", "expected an ssh-ed25519 public key without options or comment")
		}
	}
	if sortAndHasDuplicate(d.Host.SSHAuthorizedKeys) {
		return invalid("$.host.ssh_authorized_keys", "duplicate SSH public key")
	}
	// The decoder yields a non-nil slice for any array present, empty or not.
	if d.Host.ManagementInterfaces != nil {
		if len(d.Host.ManagementInterfaces) < 1 {
			return invalid("$.host.management_interfaces", "expected 1 to 16 interface names when present")
		}
		for i, name := range d.Host.ManagementInterfaces {
			if !interfaceName(name) {
				return invalid("$.host.management_interfaces["+strconv.Itoa(i)+"]", "expected an interface name of 1 to 15 ASCII letters, digits, dots, hyphens or underscores, beginning with a letter or digit")
			}
		}
		if sortAndHasDuplicate(d.Host.ManagementInterfaces) {
			return invalid("$.host.management_interfaces", "duplicate interface name")
		}
	}
	// Vocabulary follows cmd/olivares/cmd_config.go. Supporting postgres-prod also
	// requires protected DSN and signing-key references, which are not implemented here.
	if d.Product.StorageProfile != "single-node-prod" {
		return invalid("$.product.storage_profile", "only single-node-prod (SQLite) is supported")
	}
	// An empty address declares none: the product names this machine's own names and addresses (the recipes write
	// that for a single-label host name, which no browser's DNS resolves).
	if d.Product.PublicConsoleURL != "" {
		console, ok := ConsoleURL(d.Product.PublicConsoleURL)
		if !ok {
			return invalid("$.product.public_console_url", "expected an HTTPS origin without credentials, query or fragment, or empty")
		}
		d.Product.PublicConsoleURL = console
	}
	// These are the public update channels in core/release/manifest.go. This module
	// deliberately has no engine dependency or runtime configuration generator.
	switch d.Product.UpdateChannel {
	case "stable", "security", "lts":
	default:
		return invalid("$.product.update_channel", "expected stable, security or lts")
	}
	if d.Product.NodeRole != "control" {
		return invalid("$.product.node_role", "only control is supported; inference is not implemented")
	}
	// portal.* is the removed Appliance Console's exposure (#4876). A document that
	// still carries it is accepted with the values it always took; first boot selects
	// the management interfaces from it as the console listened on them.
	if d.Portal != nil && d.Portal.Listen != nil {
		switch *d.Portal.Listen {
		case "local":
		case "management":
			if len(d.Host.ManagementInterfaces) == 0 {
				return invalid("$.portal.listen", "management requires host.management_interfaces")
			}
		default:
			return invalid("$.portal.listen", "expected local or management")
		}
	}
	return nil
}

// interfaceName accepts the Linux interface names this schema supports: at most 15 bytes
// (IFNAMSIZ less its terminator), ASCII, beginning with a letter or digit. Names are
// case-sensitive and are not normalized.
func interfaceName(name string) bool {
	if len(name) < 1 || len(name) > 15 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '-' || c == '_'):
		default:
			return false
		}
	}
	return true
}

// Set-valued prerequisites have no ordering significance. Sorting after normalization
// makes the plan stable; duplicate refusal avoids hiding contradictory repeated inputs.
func sortAndHasDuplicate(values []string) bool {
	sort.Strings(values)
	for i := 1; i < len(values); i++ {
		if values[i] == values[i-1] {
			return true
		}
	}
	return false
}

func localhost(name string) bool {
	name = strings.ToLower(name)
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

// The complete static kernel hostname is a narrower contract than a DNS endpoint.
// No FQDN preference, first-label extraction or truncation is inferred here.
func kernelHostname(name string) bool {
	if len(name) > 64 || !dnsName(name) || localhost(name) {
		return false
	}
	lastLabel := name[strings.LastIndexByte(name, '.')+1:]
	return strings.Trim(lastLabel, "0123456789") != ""
}

func dnsName(name string) bool {
	if len(name) < 1 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return true
}

func endpointHost(value string) (string, bool) {
	if address, err := netip.ParseAddr(value); err == nil {
		// Unmap discards the zone of an IPv4-mapped address. Refuse the original
		// scoped input before any normalization can erase that restriction.
		if address.Zone() != "" {
			return "", false
		}
		address = address.Unmap()
		return address.String(), address.IsGlobalUnicast() && !address.IsLoopback()
	}
	if !dnsName(value) || localhost(value) {
		return "", false
	}
	name := strings.ToLower(value)
	// Reject malformed numeric IP lookalikes instead of reinterpreting them as DNS.
	if strings.Trim(name, "0123456789.") == "" {
		return "", false
	}
	return name, true
}

func sshPublicKey(key string) bool {
	parts := strings.Split(key, " ")
	if len(parts) != 2 || parts[0] != "ssh-ed25519" {
		return false
	}
	if strings.ContainsAny(parts[1], "\t\r\n") {
		return false
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(blob) != 51 {
		return false
	}
	return binary.BigEndian.Uint32(blob[:4]) == 11 && string(blob[4:15]) == "ssh-ed25519" && binary.BigEndian.Uint32(blob[15:19]) == 32
}

// ConsoleURL is the canonical form of a product console address (https, no credentials, query, fragment or
// percent-encoding, an empty or "/" path, a valid host and port; 443 is dropped), or false. The answers' public console URL
// and the login-screen banner hold an address to this one rule.
func ConsoleURL(value string) (string, bool) {
	if strings.ContainsAny(value, " \t\r\n%?#") {
		return "", false
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return "", false
	}
	hostname, ok := endpointHost(u.Hostname())
	if !ok {
		return "", false
	}
	port := u.Port()
	if port == "" && strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	if port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return "", false
		}
		if number == 443 {
			port = ""
		} else {
			port = strconv.Itoa(number)
		}
	}
	authority := hostname
	if port != "" {
		authority = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		authority = "[" + hostname + "]"
	}
	return "https://" + authority, true
}

// timeZoneName reports whether name has the shape of a time zone database name: UTC, a name such as
// EST5EDT, or an area and up to two locations (Europe/Madrid, America/Argentina/Buenos_Aires,
// Etc/GMT+5). Each part starts with a letter or digit and holds letters, digits, _, + and -, so
// no part is . or .. and the name never leaves the zone database. First boot verifies that the
// host's /etc/localtime is that zone.
func timeZoneName(name string) bool {
	parts := strings.Split(name, "/")
	if len(name) > 64 || len(parts) > 3 {
		return false
	}
	for i, part := range parts {
		if part == "" || len(part) > 32 {
			return false
		}
		for j, r := range part {
			letter := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z')
			digit := r >= '0' && r <= '9'
			switch {
			case j == 0 && i == 0 && !letter:
				return false
			case j == 0 && !letter && !digit:
				return false
			case !letter && !digit && r != '_' && r != '+' && r != '-':
				return false
			}
		}
	}
	return true
}
