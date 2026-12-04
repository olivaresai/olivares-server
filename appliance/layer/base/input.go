// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/olivaresai/olivares/appliance/answers"
	"github.com/olivaresai/olivares/appliance/answers/carriers"
)

// Answers holds the validated public settings first boot verifies and applies. The answers
// module normalizes them; this package reads its canonical plan and never re-validates.
type Answers struct {
	Owner             string // host.owner: cloud-init, or local when the appliance owns the host settings
	Network           answers.Network
	Hostname          string
	Timezone          string
	SSHAuthorizedKeys []string
	StorageProfile    string
	PublicConsoleURL  string
	// host.management_interfaces: the interfaces bound to olivares-management, where Cockpit's
	// 9090 is open; empty when the document omits them, or when it still carries the removed
	// console's fields and they did not expose it on them (managementSelection).
	ManagementInterfaces []string
}

// Input is one validated answers document with the digest first boot compares on restart.
type Input struct {
	Source  string // the delivery's carrier and reference, never its content
	Digest  string
	Answers Answers
}

const digestDomain = "olivares-appliance-firstboot/input/v1\n"

// NewInput validates document with the answers module. The digest covers the canonical plan
// without its advisory source label (schema version and normalized public answers; the schema
// accepts no secret) and, when one carrier was selected explicitly, its name.
func NewInput(source, selected string, document []byte) (Input, error) {
	plan, err := answers.Build(bytes.NewReader(document))
	if err != nil {
		var invalid *answers.ValidationError
		if errors.As(err, &invalid) {
			return Input{}, Refuse("the answers were refused at " + invalid.Error())
		}
		return Input{}, Refuse("the answers could not be read")
	}
	canonical, err := plan.JSON()
	if err != nil {
		return Input{}, Refuse("the answers could not be encoded")
	}
	var view struct {
		Answers struct {
			Host struct {
				Owner    string          `json:"owner"`
				Hostname string          `json:"hostname"`
				Network  answers.Network `json:"network"`
				Time     struct {
					Timezone string `json:"timezone"`
				} `json:"time"`
				SSHAuthorizedKeys    []string `json:"ssh_authorized_keys"`
				ManagementInterfaces []string `json:"management_interfaces"`
			} `json:"host"`
			Product struct {
				StorageProfile   string `json:"storage_profile"`
				PublicConsoleURL string `json:"public_console_url"`
			} `json:"product"`
			Portal *legacyPortal `json:"portal"`
		} `json:"answers"`
	}
	if err := json.Unmarshal(canonical, &view); err != nil {
		return Input{}, Refuse("the answers plan could not be decoded")
	}
	form, err := carriers.Comparable(document)
	if err != nil {
		return Input{}, Refuse("the answers could not be encoded")
	}
	sum := sha256.Sum256([]byte(digestDomain + selected + "\n" + string(form)))
	host, product := view.Answers.Host, view.Answers.Product
	in := Input{
		Source: source,
		Digest: hex.EncodeToString(sum[:]),
		Answers: Answers{
			Owner:                host.Owner,
			Network:              host.Network,
			Hostname:             host.Hostname,
			Timezone:             host.Time.Timezone,
			SSHAuthorizedKeys:    host.SSHAuthorizedKeys,
			StorageProfile:       product.StorageProfile,
			PublicConsoleURL:     product.PublicConsoleURL,
			ManagementInterfaces: managementSelection(view.Answers.Portal, host.ManagementInterfaces),
		},
	}
	return in, nil
}

// legacyPortal is the removed Appliance Console's exposure (#4876), still accepted so an answers file
// written for it boots.
type legacyPortal struct {
	Enabled *bool   `json:"enabled"`
	Listen  *string `json:"listen"`
}

// managementSelection is host.management_interfaces. A document that still carries the removed
// console's fields keeps their meaning: the interfaces are selected only when portal.enabled is true
// and portal.listen is management, as the console listened on them only then.
func managementSelection(portal *legacyPortal, interfaces []string) []string {
	if portal != nil && (portal.Enabled == nil || !*portal.Enabled || portal.Listen == nil || *portal.Listen != "management") {
		return nil
	}
	return interfaces
}
