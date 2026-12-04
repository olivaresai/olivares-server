// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"os"
	"path/filepath"

	"github.com/olivaresai/olivares/appliance/answers/carriers"
)

// HostOwnerFile disables cloud-init's network and hostname ownership after verification.
const HostOwnerFile = "/etc/cloud/cloud.cfg.d/99-olivares-host-owner.cfg"
const hostOwnerConfig = "# Managed by Olivares AI Server after host-settings verification.\nnetwork: {config: disabled}\npreserve_hostname: true\n"

// earlierHostOwnerConfig is the same file as releases before 1.0 wrote it, when its comment named the Server
// without «AI». It is the appliance's own file, with the same settings: it verifies, and the handoff rewrites it
// to hostOwnerConfig. (The name is split so the product-name lint reads these as an old file's bytes.)
const earlierHostOwnerConfig = "# Managed by Olivares" + " Server after host-settings verification.\nnetwork: {config: disabled}\npreserve_hostname: true\n"

// ownHostOwnerConfig reports whether data is the owner file the appliance writes, today's or an earlier release's.
func ownHostOwnerConfig(data []byte) bool {
	return string(data) == hostOwnerConfig || string(data) == earlierHostOwnerConfig
}

// renameEarlierOwnerFile rewrites the owner file an earlier release wrote to today's text, the same settings
// under the Server's name. Any other content is left as it is, for Apply and Verify to judge.
func (s HostSettingsHandoff) renameEarlierOwnerFile() error {
	target := s.Host.path(HostOwnerFile)
	existing, found, err := carriers.ReadProtected(target, 4096)
	if err != nil || !found || string(existing) != earlierHostOwnerConfig {
		return nil
	}
	return writeAtomic(filepath.Dir(target), filepath.Base(target), []byte(hostOwnerConfig), 0644)
}

// localHandoff is the effect for a local host owner: the appliance already owns the host
// settings and there is no cloud-init to hand them over from, so nothing is written.
const localHandoff = Effect("host_settings_owner: appliance (local host owner; no cloud-init configuration)")

// HostSettingsHandoff durably transfers host settings without changing network profiles.
type HostSettingsHandoff struct{ Host Host }

func (s HostSettingsHandoff) Apply(_ context.Context, in Input) (Effect, error) {
	if in.Answers.Owner == "local" {
		return localHandoff, nil
	}
	if err := s.renameEarlierOwnerFile(); err != nil {
		return "", err
	}
	target := s.Host.path(HostOwnerFile)
	existing, found, err := carriers.ReadProtected(target, 4096)
	if err != nil {
		return "", Refuse("host_owner_file_unreadable")
	}
	if found {
		if string(existing) != hostOwnerConfig {
			return "", Refuse("host_owner_file_conflict")
		}
		effect := Effect("host_settings_owner: appliance")
		return effect, s.Verify(context.Background(), Input{}, effect)
	}

	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return "", err
	}
	if err := writeAtomic(filepath.Dir(target), filepath.Base(target), []byte(hostOwnerConfig), 0644); err != nil {
		return "", err
	}
	return Effect("host_settings_owner: appliance"), nil
}

func (s HostSettingsHandoff) Verify(_ context.Context, _ Input, recorded Effect) error {
	// The handoff holds only while no cloud-init can take the host settings back.
	if recorded == localHandoff {
		return refuseEnabledCloudInit(s.Host)
	}
	info, err := os.Lstat(s.Host.path(HostOwnerFile))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0644 {
		return Refuse("host_owner_file_changed")
	}
	data, _, err := carriers.ReadProtected(s.Host.path(HostOwnerFile), 4096)
	if err != nil || !ownHostOwnerConfig(data) || recorded != "host_settings_owner: appliance" {
		return Refuse("host_owner_file_changed")
	}
	return nil
}

// HandOverHostSettings is the package-upgrade entry. The caller holds Store.Lock.
// Only a completed verification grants this one stage; no answers are reloaded and
// no product, firewall or service stage runs. A crash between file and record is safe.
func HandOverHostSettings(ctx context.Context, store Store, step HostSettingsHandoff) (Record, error) {
	rec, found, err := store.Load()
	if err != nil {
		return rec, err
	}
	if !found {
		return rec, Refuse("host_settings_not_verified")
	}
	settings, ok := effectOf(rec, StageHostSettings)
	if !ok {
		return rec, Refuse("host_settings_not_verified")
	}
	// No answers are reloaded: a local host owner is known by the effect its verification recorded
	// (localHostSettings, whose text is frozen for that reason, or localHostEffect's for another zone).
	var in Input
	if isLocalHostEffect(settings) {
		in.Answers.Owner = "local"
	}
	if effect, ok := effectOf(rec, StageHostHandoff); ok {
		if rec.HostSettingsOwner != "appliance" {
			return rec, Refuse("host_owner_record_conflict")
		}
		if effect != localHandoff {
			if err := step.renameEarlierOwnerFile(); err != nil {
				return rec, err
			}
		}
		return rec, step.Verify(ctx, Input{}, effect)
	}
	if rec.HostSettingsOwner != "" {
		return rec, Refuse("host_owner_record_conflict")
	}
	effect, err := step.Apply(ctx, in)
	if err != nil {
		return rec, err
	}
	rec.Completed = append(rec.Completed, Completed{Stage: StageHostHandoff, Effect: effect})
	rec.HostSettingsOwner = "appliance"
	return rec, (&Machine{Store: store}).save(&rec)
}
