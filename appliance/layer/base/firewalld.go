// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"slices"
	"strings"

	"github.com/olivaresai/olivares/appliance/answers/carriers"
)

// The firewall units first boot measures.
const (
	// FirewalldUnit is the host firewall's owner on the AlmaLinux images: the images enable it and make the olivares
	// zone its default (firewalld/zone-olivares.xml), which admits SSH and the product's ports.
	FirewalldUnit = "firewalld.service"
	// nftablesUnit flushes every table when it starts, firewalld's included, so it must stay disabled and stopped.
	nftablesUnit = "nftables.service"
	// ManagementZone is the zone that admits Cockpit (firewalld/zone-olivares-management.xml).
	ManagementZone = "olivares-management"
)

// ZoneBinder reads and sets the firewalld zone of an interface where it is kept: the connection.zone of the interface's
// active NetworkManager profile, which NetworkManager hands to firewalld (NetworkManagerZones).
type ZoneBinder interface {
	// Zone is the zone the interface's profile names; "" is firewalld's default zone.
	Zone(ctx context.Context, iface string) (string, error)
	// Bind names zone in the interface's profile, on disk, and applies it to the running interface.
	Bind(ctx context.Context, iface, zone string) error
}

// Firewalld is first boot's firewall stage on a host whose firewall is firewalld. The image enables firewalld and sets
// its default zone, and the base package ships the zones and the product's service. The stage completes only while
// firewalld is enabled and running and nftables.service is neither, so the product is never started on a host whose
// firewall is off or about to be flushed. Its one change is the management zone: the interfaces the answers expose the
// host's administration on (host.management_interfaces) are bound to olivares-management, permanently, and an answer
// that selects none binds nothing, so Cockpit's 9090 stays closed. It runs systemctl with fixed arguments.
type Firewalld struct {
	// Run runs systemctl.
	Run carriers.Runner
	// Zones binds the management interfaces; it is used only when the answers select some.
	Zones ZoneBinder
}

// Apply measures the firewall's units, binds the selected management interfaces and records what it found.
func (f Firewalld) Apply(ctx context.Context, in Input) (Effect, error) {
	return f.measure(ctx, in, true)
}

// Verify measures again, binding nothing, and compares with the recorded stage.
func (f Firewalld) Verify(ctx context.Context, in Input, recorded Effect) error {
	got, err := f.measure(ctx, in, false)
	if err != nil {
		return err
	}
	if got != recorded {
		return Refuse("the host firewall is not the one first boot recorded")
	}
	return nil
}

func (f Firewalld) measure(ctx context.Context, in Input, bind bool) (Effect, error) {
	switch f.state(ctx, "is-enabled", nftablesUnit) {
	case "disabled", "masked", "masked-runtime", "not-found":
	case "":
		return "", Refuse("the enablement of nftables.service could not be read; its start would flush firewalld's tables")
	default:
		return "", Refuse("nftables.service is enabled: it flushes every table when it starts, firewalld's included; disable or mask it")
	}
	switch f.state(ctx, "is-active", nftablesUnit) {
	case "inactive", "failed":
	case "":
		return "", Refuse("whether nftables.service is running could not be read; it flushes firewalld's tables")
	default:
		return "", Refuse("nftables.service is running: it flushes firewalld's tables; stop and disable it")
	}
	if got := f.state(ctx, "is-enabled", FirewalldUnit); got != "enabled" {
		return "", Refuse("firewalld.service is " + quotedState(got) + ", not enabled; the product is not started on a host whose firewall is off")
	}
	if got := f.state(ctx, "is-active", FirewalldUnit); got != "active" {
		return "", Refuse("firewalld.service is " + quotedState(got) + ", not active; the product is not started on a host whose firewall is off")
	}
	selected := ManagementInterfaces(in.Answers)
	if len(selected) == 0 {
		return Effect("firewalld enabled and active; nftables.service disabled and stopped; " + ManagementZone + " holds no interface the answers select"), nil
	}
	if f.Zones == nil {
		return "", Refuse("the answers select management interfaces and no zone binder is installed")
	}
	for _, iface := range selected {
		if bind {
			if err := f.Zones.Bind(ctx, iface, ManagementZone); err != nil {
				return "", Refuse("the management interface " + iface + " could not be bound to " + ManagementZone + ": " + err.Error())
			}
		}
		zone, err := f.Zones.Zone(ctx, iface)
		if err != nil {
			return "", Refuse("the zone of the management interface " + iface + " cannot be read: " + err.Error())
		}
		if zone != ManagementZone {
			if zone == "" {
				zone = "the default zone"
			}
			return "", Refuse("the management interface " + iface + " is in " + zone + ", not " + ManagementZone)
		}
	}
	return Effect("firewalld enabled and active; nftables.service disabled and stopped; " + ManagementZone + ": " +
		strings.Join(selected, " ")), nil
}

// ManagementInterfaces are the interfaces the answers expose the host's administration on, sorted and without
// repeats: host.management_interfaces (NewInput applies the removed console's fields to them).
func ManagementInterfaces(a Answers) []string {
	if len(a.ManagementInterfaces) == 0 {
		return nil
	}
	names := slices.Clone(a.ManagementInterfaces)
	slices.Sort(names)
	return slices.Compact(names)
}

// state is the first line of systemctl's answer, trimmed; "" when it gave none.
func (f Firewalld) state(ctx context.Context, verb, unit string) string {
	out, _ := f.Run(ctx, "systemctl", verb, unit)
	line, _, _ := strings.Cut(string(out), "\n")
	return strings.TrimSpace(line)
}

func quotedState(state string) string {
	if state == "" {
		return "unreadable"
	}
	return "\"" + state + "\""
}
