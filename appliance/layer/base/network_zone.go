// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"errors"
	"time"

	"github.com/godbus/dbus/v5"
)

// NetworkManagerZones keeps an interface's firewalld zone where NetworkManager keeps it: connection.zone of the
// interface's active profile. NetworkManager hands that zone to firewalld whenever it activates or reapplies the
// profile, so the binding is permanent (the keyfile on disk) and survives a firewalld reload. It is the same change
// `firewall-cmd --permanent --zone=Z --change-interface=IFACE` makes for an interface NetworkManager manages.
type NetworkManagerZones struct{}

const (
	nmSettingsConnection = "org.freedesktop.NetworkManager.Settings.Connection"
	nmDevice             = "org.freedesktop.NetworkManager.Device"
	// nmUpdateToDisk is NM_SETTINGS_UPDATE2_FLAG_TO_DISK: the change is written to the profile's keyfile.
	nmUpdateToDisk = uint32(0x1)
)

// nmSession is one private system-bus connection to NetworkManager's current owner.
type nmSession struct {
	conn  *dbus.Conn
	owner string
	ctx   context.Context
}

func openNetworkManager(ctx context.Context) (*nmSession, error) {
	conn, err := dbus.SystemBusPrivate(dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	if err := conn.Auth(nil); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := conn.Hello(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var owner string
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", dbus.FlagNoAutoStart, "org.freedesktop.NetworkManager").Store(&owner); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &nmSession{conn: conn, owner: owner, ctx: ctx}, nil
}

func (s *nmSession) call(path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	return s.conn.Object(s.owner, path).CallWithContext(s.ctx, method, dbus.FlagNoAutoStart, args...)
}

// profile returns the interface's device and the settings path of its active profile.
func (s *nmSession) profile(iface string) (dbus.ObjectPath, dbus.ObjectPath, error) {
	var device dbus.ObjectPath
	if err := s.call("/org/freedesktop/NetworkManager", "org.freedesktop.NetworkManager.GetDeviceByIpIface", iface).Store(&device); err != nil {
		return "", "", err
	}
	var active dbus.Variant
	if err := s.call(device, "org.freedesktop.DBus.Properties.Get", nmDevice, "ActiveConnection").Store(&active); err != nil {
		return "", "", err
	}
	activePath, ok := active.Value().(dbus.ObjectPath)
	if !ok || activePath == "/" {
		return "", "", errors.New("it has no active NetworkManager profile to carry the zone")
	}
	var connection dbus.Variant
	if err := s.call(activePath, "org.freedesktop.DBus.Properties.Get", "org.freedesktop.NetworkManager.Connection.Active", "Connection").Store(&connection); err != nil {
		return "", "", err
	}
	settingsPath, ok := connection.Value().(dbus.ObjectPath)
	if !ok || settingsPath == "/" {
		return "", "", errors.New("its active profile is unavailable")
	}
	return device, settingsPath, nil
}

func (s *nmSession) settings(path dbus.ObjectPath) (map[string]map[string]dbus.Variant, error) {
	var settings map[string]map[string]dbus.Variant
	if err := s.call(path, nmSettingsConnection+".GetSettings").Store(&settings); err != nil {
		return nil, err
	}
	if settings["connection"] == nil {
		return nil, errors.New("the profile has no connection settings")
	}
	return settings, nil
}

// Zone reads connection.zone of the interface's active profile.
func (NetworkManagerZones) Zone(ctx context.Context, iface string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s, err := openNetworkManager(ctx)
	if err != nil {
		return "", err
	}
	defer s.conn.Close()
	_, path, err := s.profile(iface)
	if err != nil {
		return "", err
	}
	settings, err := s.settings(path)
	if err != nil {
		return "", err
	}
	zone, present := settings["connection"]["zone"]
	if !present {
		return "", nil
	}
	name, ok := zone.Value().(string)
	if !ok {
		return "", errors.New("connection.zone is not a string")
	}
	return name, nil
}

// Bind writes connection.zone into the interface's active profile, on disk, and reapplies the profile so the running
// interface moves to the zone without going down. The deprecated address and route forms GetSettings also returns are
// left out: NetworkManager would take them over address-data and route-data.
func (NetworkManagerZones) Bind(ctx context.Context, iface, zone string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	s, err := openNetworkManager(ctx)
	if err != nil {
		return err
	}
	defer s.conn.Close()
	device, path, err := s.profile(iface)
	if err != nil {
		return err
	}
	settings, err := s.settings(path)
	if err != nil {
		return err
	}
	if current, ok := settings["connection"]["zone"].Value().(string); ok && current == zone {
		return nil
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		delete(settings[family], "addresses")
		delete(settings[family], "routes")
	}
	settings["connection"]["zone"] = dbus.MakeVariant(zone)
	var result map[string]dbus.Variant
	if err := s.call(path, nmSettingsConnection+".Update2", settings, nmUpdateToDisk, map[string]dbus.Variant{}).Store(&result); err != nil {
		return err
	}
	return s.call(device, nmDevice+".Reapply", map[string]map[string]dbus.Variant{}, uint64(0), uint32(0)).Store()
}
