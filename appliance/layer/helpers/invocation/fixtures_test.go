// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package invocation

import "github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"

// The power and support-bundle helpers' documents and rules and the repair console's invoker row, removed with those
// helpers and that console (#4876), are kept here as test fixtures only: they exercise Serve, Attest and the admission
// the Cockpit sessions helper still uses.

// The removed helpers' socket names.
const (
	helperPower         = "power"
	helperSupportBundle = "support-bundle"
)

// RepairConsole is the removed repair console on tty1's invoker row: root, in its own unit, on the first virtual console.
var RepairConsole = helperschema.Invoker{Name: "the repair console on tty1", Account: "root",
	Unit: "olivares-repair-console.service", TTY: "/dev/tty1"}

// PowerRules was olivares-portal-power's admission: reboot and shut down, for the repair console on tty1 alone.
func PowerRules() []helperschema.Rule {
	return []helperschema.Rule{
		{Subcommand: PowerReboot, Mutating: true, Invokers: []helperschema.Invoker{RepairConsole}},
		{Subcommand: PowerShutdown, Mutating: true, Invokers: []helperschema.Invoker{RepairConsole}},
	}
}

// SupportBundleRules was the support-bundle helper's admission: no invoker.
func SupportBundleRules() []helperschema.Rule {
	return []helperschema.Rule{
		{Subcommand: SupportBundleProduce, Mutating: true},
		{Subcommand: SupportBundleFetch, Mutating: false},
	}
}

// refuse is helperschema's input refusal, as the removed documents' Validate returned it.
func refuse(field, reason string) error {
	return &helperschema.InputError{Field: field, Reason: reason}
}

// operationIDBytes is the size of an operation id: 128 random bits.
const operationIDBytes = 16

// operationIDShape reports whether s has an operation id's shape: 32 lowercase hexadecimal
// digits.
func operationIDShape(s string) bool { return lowerHex(s, 2*operationIDBytes) }

// requireOperationID refuses a mutating document whose operation id is missing or malformed.
func requireOperationID(id string) error {
	switch {
	case id == "":
		return refuse("$.operation_id", "required: the operation id the client minted")
	case !operationIDShape(id):
		return refuse("$.operation_id", "expected 32 lowercase hexadecimal digits")
	}
	return nil
}

// Power's closed set: reboot and shut down this host. Nothing else.
const (
	PowerReboot   = "reboot"
	PowerShutdown = "shutdown"
)

// PowerRequest is olivares-portal-power's document:
// {"verb": "reboot" | "shutdown", "operation_id": "<32 hex>"}. Both acts are mutating.
type PowerRequest struct {
	Verb        string `json:"verb"`
	OperationID string `json:"operation_id"`
}

// Subcommand implements helperschema.Request.
func (r PowerRequest) Subcommand() string { return r.Verb }

// Operation implements helperschema.Request.
func (r PowerRequest) Operation() string { return r.OperationID }

// Validate implements helperschema.Request.
func (r PowerRequest) Validate() error {
	switch r.Verb {
	case PowerReboot, PowerShutdown:
		return requireOperationID(r.OperationID)
	case "":
		return refuse("$.verb", "required: reboot or shutdown")
	}
	return refuse("$.verb", "expected reboot or shutdown")
}

// The support-bundle helper's closed set. produce writes a bundle into the helper's own spool
// and answers the nonce it issued for it; fetch answers the bundle of a nonce it issued.
const (
	SupportBundleProduce = "produce"
	SupportBundleFetch   = "fetch"
)

// SupportBundleRequest is the support-bundle helper's document:
// {"op": "produce", "operation_id": "<32 hex>"} or {"op": "fetch", "nonce": "<a nonce the helper
// issued>"}. produce is mutating and carries its operation id; fetch changes nothing and
// carries none.
type SupportBundleRequest struct {
	Op          string `json:"op"`
	Nonce       string `json:"nonce,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
}

// Subcommand implements helperschema.Request.
func (r SupportBundleRequest) Subcommand() string { return r.Op }

// Operation implements helperschema.Request.
func (r SupportBundleRequest) Operation() string { return r.OperationID }

// Validate implements helperschema.Request. A nonce is a nonce's shape or it is refused: a file name, a path
// or anything else never reaches the helper's spool.
func (r SupportBundleRequest) Validate() error {
	switch r.Op {
	case SupportBundleProduce:
		if r.Nonce != "" {
			return refuse("$.nonce", "produce takes no nonce: the helper issues it")
		}
		return requireOperationID(r.OperationID)
	case SupportBundleFetch:
		if !nonceShape(r.Nonce) {
			return refuse("$.nonce", "expected a nonce this helper issued: 64 lowercase hexadecimal digits")
		}
		if r.OperationID != "" {
			return refuse("$.operation_id", "fetch changes nothing, so it carries no operation id")
		}
		return nil
	case "":
		return refuse("$.op", "required: produce or fetch")
	}
	return refuse("$.op", "expected produce or fetch")
}

// nonceBytes is the random half of a nonce; the other half is its tag.
const nonceBytes = 16

// nonceShape reports whether s has a nonce's shape: 64 lowercase hexadecimal digits.
func nonceShape(s string) bool { return lowerHex(s, 4*nonceBytes) }

// lowerHex reports whether s is exactly n lowercase hexadecimal digits.
func lowerHex(s string, n int) bool {
	if len(s) != n {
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
