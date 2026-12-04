// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only

package base

import (
	"slices"
	"strings"
	"testing"
)

const (
	cockpitSessionsSocketUnit   = "appliance/layer/base/units/olivares-cockpit-sessions.socket"
	cockpitSessionsTemplateUnit = "appliance/layer/base/units/olivares-cockpit-sessions@.service"
	cockpitSessionsDropIn       = "appliance/layer/base/units/olivares.service.d/50-cockpit-sessions.conf"
)

// The product's start pulls in the Cockpit sessions helper's socket; nothing enables it, and a missing helper never
// stops the product.
func TestCockpitSessionsUnits_TheProductPullsInTheSocketWithoutNeedingIt(t *testing.T) {
	drop, _ := readUnit(t, cockpitSessionsDropIn)
	if !slices.Equal(drop["Wants"], []string{"olivares-cockpit-sessions.socket"}) || len(drop["Requires"]) != 0 ||
		len(drop["BindsTo"]) != 0 {
		t.Fatalf("the drop-in on olivares.service is %v, want Wants= of the socket alone", drop)
	}
	socket, _ := readUnit(t, cockpitSessionsSocketUnit)
	for key, want := range map[string]string{
		"ListenStream": "/run/olivares-helpers/cockpit-sessions.sock",
		"Accept":       "yes",
		"SocketUser":   "root",
		"SocketGroup":  "olivares",
		"SocketMode":   "0660",
	} {
		if !slices.Equal(socket[key], []string{want}) {
			t.Errorf("socket %s=%v, want %s", key, socket[key], want)
		}
	}
	if len(socket["WantedBy"]) != 0 || len(socket["After"]) != 0 {
		t.Errorf("the socket is enabled or ordered: %v", socket)
	}
}

// One instance per connection, as root with no capability, no network and a read-only system: it reads the journal
// and its connection, and nothing decides its inputs but the unit.
func TestCockpitSessionsUnits_EachInstanceRunsTheHelperConfinedAndReadOnly(t *testing.T) {
	service, text := readUnit(t, cockpitSessionsTemplateUnit)
	for key, want := range map[string]string{
		"ExecStart":               "/usr/libexec/olivares/olivares-cockpit-sessions",
		"User":                    "root",
		"StandardInput":           "socket",
		"StandardOutput":          "socket",
		"NoNewPrivileges":         "yes",
		"ProtectSystem":           "strict",
		"PrivateNetwork":          "yes",
		"RestrictAddressFamilies": "AF_UNIX",
		"CapabilityBoundingSet":   "",
		"AmbientCapabilities":     "",
	} {
		if got, ok := service.last(key); !ok || got != want {
			t.Errorf("service %s=%q (present %t), want %q", key, got, ok, want)
		}
	}
	for _, key := range []string{"ReadWritePaths", "BindPaths", "Environment", "EnvironmentFile", "Group",
		"SupplementaryGroups", "DynamicUser", "WantedBy", "ExecStartPre", "ExecStartPost"} {
		if len(service[key]) != 0 {
			t.Errorf("service %s=%v: the helper's inputs are its connection and the journal alone", key, service[key])
		}
	}
	if strings.Contains(text, "ProtectProc=invisible") {
		t.Error("ProtectProc=invisible hides the engine's process from the attestation of the peer")
	}
}
