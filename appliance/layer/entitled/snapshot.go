// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package entitled

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/olivaresai/olivares/core/license/activation"
)

// RestoreTimeout bounds the post-transaction restoration and verification of the product unit.
const RestoreTimeout = 5 * time.Minute

// UnitState is what systemd's is-enabled and is-active report for the product unit.
type UnitState struct {
	Enabled string
	Active  string
}

// WasEnabled reports whether the unit is persistently enabled to start at boot.
func (u UnitState) WasEnabled() bool { return u.Enabled == "enabled" }

// IsMasked reports whether the unit is masked against enabling or starting.
func (u UnitState) IsMasked() bool { return u.Enabled == "masked" || u.Enabled == "masked-runtime" }

// WasActive reports whether the product was running, starting or reloading when measured.
func (u UnitState) WasActive() bool {
	return u.Active == "active" || u.Active == "activating" || u.Active == "reloading"
}

func isRunningActiveState(state string) bool {
	return state == "active" || state == "reloading"
}

const snapshotRequestPrefix = "upgrade-snapshot."

// packageSuffix names the directory beside a restore point where the update keeps the Olivares packages it replaces.
const packageSuffix = ".package"

// rollbackMarkerName is the file a rollback writes beside the restore points before it restores the data volume, and
// removes once the data and its packages are whole. The product unit refuses to start while it exists.
const rollbackMarkerName = "rollback-in-progress"

var (
	snapshotDigest  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	partialSnapshot = regexp.MustCompile(`^\.[0-9a-f]{32}\.partial$`)
)

// DataVolume is the appliance's product data subvolume and the host actions a
// product package transaction needs. The three paths are fixed by
// LiveDataVolume in production; tests use private temporary directories.
type DataVolume struct {
	DataDir, SnapshotsDir, RequestPath       string
	Run                                      func(context.Context, []string, int64) ([]byte, error)
	UnitState                                func(context.Context) (UnitState, error)
	StopProduct, EnableProduct, StartProduct func(context.Context) error
	// VerifyPackages and InstallPackages are a rollback's check of the kept packages, before anything stops, and
	// their reinstall as one transaction.
	VerifyPackages, InstallPackages func(context.Context, []string) error
	Log                             io.Writer
	Relabel                         bool
	// LockWait is how long a transaction waits for another one that holds the lock (an update whose package transaction
	// started this one, say) before it refuses; zero refuses at once.
	LockWait time.Duration
	// Statfs measures the data volume (its blocks, and those available); nil reads the filesystem the data directory
	// is on. Tests give a fixed answer, so the 95% refusal they meet is the one they stage, never the build host's disk.
	Statfs func(string) (blocks, available uint64, err error)
}

// DataSnapshot is one completed read-only restore point. Prior holds the unit's
// enablement and activity recorded before the product was stopped, and Restart
// restores that state and verifies is-enabled and is-active after the transaction.
type DataSnapshot struct {
	Digest, Path string
	Prior        UnitState
	restore      func(context.Context) error
	lock         *os.File
}

func (s *DataSnapshot) Close() error {
	if s == nil || s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

// PackageDir is where the update keeps, beside this point, the Olivares packages it replaces.
func (s *DataSnapshot) PackageDir() string { return s.Path + packageSuffix }

func (s *DataSnapshot) Restart(ctx context.Context) error {
	var err error
	if s != nil && s.restore != nil {
		restore := s.restore
		s.restore = nil
		err = restore(ctx)
	}
	return errors.Join(err, s.Close())
}

// LiveDataVolume returns the fixed appliance paths and the native btrfs and
// restorecon adapter; the caller supplies the product unit's actions.
// Snapshots live beside, not inside, the source subvolume, on the same btrfs
// filesystem.
func LiveDataVolume(run func(context.Context, []string, int64) ([]byte, error)) DataVolume {
	return DataVolume{
		DataDir:      "/var/lib/olivares",
		SnapshotsDir: "/var/lib/olivares-snapshots",
		RequestPath:  "/var/lib/olivares-package/upgrade-snapshot",
		Run:          run,
		Relabel:      true,
		LockWait:     30 * time.Minute,
	}
}

// Before quiesces the product and takes a read-only snapshot before any package
// mutation. A capacity refusal happens before the product is stopped. It
// publishes the database-snapshot request with the snapshot's digest; %post
// keeps that request only while this lock is held and the matching completed
// data snapshot exists.
//
// The returned point holds the product transaction lock until Close or
// Restart: the caller holds it through the package mutation and the product
// restart. On failure the lock is released and a product that was stopped is
// started again. The lock is on the snapshot directory, which only root can
// open; the package state directory is world-readable, so any local user could
// hold a lock there.
func (v DataVolume) Before(ctx context.Context) (DataSnapshot, error) {
	if v.DataDir == "" || v.SnapshotsDir == "" || v.RequestPath == "" || v.Run == nil || v.UnitState == nil || v.StopProduct == nil || v.EnableProduct == nil || v.StartProduct == nil {
		return DataSnapshot{}, errors.New("data snapshot is unavailable")
	}
	lock, err := v.lock(ctx)
	if err != nil {
		return DataSnapshot{}, err
	}
	point := DataSnapshot{lock: lock}
	if err := v.take(ctx, &point); err != nil {
		return DataSnapshot{}, errors.Join(err, point.Restart(context.WithoutCancel(ctx)))
	}
	return point, nil
}

// lock takes the product transaction lock on the root-only snapshot directory.
func (v DataVolume) lock(ctx context.Context) (*os.File, error) {
	if err := v.prepareSnapshotsDir(); err != nil {
		return nil, err
	}
	lock, err := os.Open(v.SnapshotsDir)
	if err != nil {
		return nil, fmt.Errorf("open the product transaction lock: %w", err)
	}
	err = lockDirectory(lock)
	if err != nil && v.LockWait > 0 {
		if v.Log != nil {
			fmt.Fprintf(v.Log, "olivares-entitled-repo: another product transaction is running; waiting for it to finish (at most %s)\n", v.LockWait)
		}
		deadline := time.NewTimer(v.LockWait)
		tick := time.NewTicker(lockPoll)
	wait:
		for err != nil {
			select {
			case <-ctx.Done():
				err = errors.Join(err, ctx.Err())
				break wait
			case <-deadline.C:
				break wait
			case <-tick.C:
				err = lockDirectory(lock)
			}
		}
		deadline.Stop()
		tick.Stop()
	}
	if err != nil {
		return nil, errors.Join(fmt.Errorf("another product transaction is running: %w", err), lock.Close())
	}
	return lock, nil
}

// lockPoll is how often a waiting transaction tries the lock again.
var lockPoll = time.Second

// Rollback returns the product to the restore point the last product transaction's request names: it stops the
// product, replaces the data volume's content with the point's, reinstalls the packages the update kept beside it
// and starts the product. Every refusal (no request, a request no appliance transaction published, a point that is
// gone, no kept package, or kept packages that do not verify or cannot go back together) comes before the product
// is stopped. A failure after the stop leaves the product stopped, and the same rollback can run again: the point
// and the packages stay until the reinstall succeeds. Then they are used up, so a second rollback cannot wipe what
// was written since.
func (v DataVolume) Rollback(ctx context.Context) error {
	if v.DataDir == "" || v.SnapshotsDir == "" || v.RequestPath == "" || v.Run == nil || v.UnitState == nil || v.StopProduct == nil || v.EnableProduct == nil || v.StartProduct == nil || v.VerifyPackages == nil || v.InstallPackages == nil {
		return errors.New("rollback is unavailable")
	}
	lock, err := v.lock(ctx)
	if err != nil {
		return fmt.Errorf("%w; nothing was stopped", err)
	}
	defer lock.Close()
	point, packages, err := v.rollbackInputs(ctx)
	if err != nil {
		return fmt.Errorf("%w; nothing was stopped", err)
	}
	prior, err := v.ReadUnitState(ctx)
	if err != nil {
		return fmt.Errorf("ask for the product unit state: %w; nothing was stopped", err)
	}
	if prior.WasActive() {
		if err := v.StopProduct(ctx); err != nil {
			return fmt.Errorf("stop the product: %w", err)
		}
	}
	if err := v.markRollback(point); err != nil {
		return fmt.Errorf("mark the rollback of %s: %w; the product is left stopped: run the rollback again", point, err)
	}
	if err := v.restore(ctx, point); err != nil {
		return fmt.Errorf("restore the data of %s: %w; the product is left stopped: run the rollback again", point, err)
	}
	if err := v.InstallPackages(ctx, packages); err != nil {
		return fmt.Errorf("reinstall the packages kept beside %s: %w; the data is restored and the product is left stopped: run the rollback again", point, err)
	}
	// The data is whole again. The marker goes before the packages: a failure here leaves the point and the packages
	// for the rollback run again, and the product start, which the marker blocks, happens only after the marker is gone.
	if err := v.unmarkRollback(); err != nil {
		return fmt.Errorf("finish the rollback of %s: %w; the product is left stopped: run the rollback again", point, err)
	}
	usedUp := os.RemoveAll(point + packageSuffix)
	if usedUp != nil {
		usedUp = fmt.Errorf("remove the used packages beside %s: %w", point, usedUp)
	}
	// Rollback returns the product to service unless the unit is masked, even when a broken update left it
	// failed or a prior interrupted rollback left it inactive.
	return errors.Join(usedUp, v.restoreUnitState(context.WithoutCancel(ctx), prior, true))
}

// rollbackInputs reads the request the last product transaction published and returns its completed point and the
// packages kept beside it, verified together. A request whose point is gone is not trusted.
func (v DataVolume) rollbackInputs(ctx context.Context) (point string, packages []string, err error) {
	info, err := os.Lstat(v.RequestPath)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, fmt.Errorf("no product transaction has published a data snapshot request (%s)", v.RequestPath)
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128 {
		return "", nil, fmt.Errorf("the data snapshot request %s is not a regular file", v.RequestPath)
	}
	request, err := os.ReadFile(v.RequestPath)
	if err != nil {
		return "", nil, fmt.Errorf("read the data snapshot request: %w", err)
	}
	digest, ok := strings.CutPrefix(strings.TrimSuffix(string(request), "\n"), snapshotRequestPrefix)
	if !ok || !snapshotDigest.MatchString(digest) {
		return "", nil, errors.New("the last package transaction took no data snapshot (an upgrade outside the appliance update or the edition swap)")
	}
	point = filepath.Join(v.SnapshotsDir, digest)
	if info, err := os.Lstat(point); err != nil || !info.IsDir() {
		return "", nil, fmt.Errorf("the restore point %s the last transaction named is gone", point)
	}
	entries, err := os.ReadDir(point + packageSuffix)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", nil, fmt.Errorf("read the packages kept beside %s: %w", point, err)
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".rpm") {
			packages = append(packages, filepath.Join(point+packageSuffix, entry.Name()))
		}
	}
	if len(packages) == 0 {
		return "", nil, fmt.Errorf("no previous package is kept beside %s (an edition swap keeps none, a rollback uses them up, and an update keeps none when the channel no longer offered the installed versions)", point)
	}
	if err := v.VerifyPackages(ctx, packages); err != nil {
		return "", nil, fmt.Errorf("the packages kept beside %s cannot go back: %w", point, err)
	}
	return point, packages, nil
}

// rollbackPreservedNames are the activation and lock files in DataDir that a rollback never deletes
// or lets cp -a overwrite. The lock files keep their live inodes so activation.Serialize remains
// coherent across processes; the activation files follow the license service rather than an older
// restore point (causal ancestry: point was always taken before the update being rolled back).
var rollbackPreservedNames = map[string]bool{
	activation.ActivationLockFile:      true,
	activation.RequestLockFile:         true,
	activation.RefreshStateFile:        true,
	activation.LicenseFile:             true,
	activation.ChannelCredentialFile:   true,
	activation.InstanceFingerprintFile: true,
}

func hasAnyActivationFile(dir string) bool {
	for _, name := range []string{activation.RefreshStateFile, activation.LicenseFile, activation.ChannelCredentialFile} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// restore replaces the data volume's content with the point's, serialized under the activation
// request lock (activation.Serialize). The copy shares the point's extents on btrfs and keeps
// owners, modes, times and SELinux labels. The server's current license activation (refresh token,
// license.key, channel credential and instance fingerprint) is kept whenever the server holds one
// — because point is always an earlier causal snapshot, never by a clock alone — and is restored
// from point through activation.Update only when the server holds none.
func (v DataVolume) restore(ctx context.Context, point string) error {
	release, err := activation.Serialize(ctx, v.DataDir, nil)
	if err != nil {
		return fmt.Errorf("take activation request lock before restoring %s: %w", point, err)
	}
	defer release()

	hadCurrent := hasAnyActivationFile(v.DataDir)
	pointHasActivation := hasAnyActivationFile(point)

	entries, err := os.ReadDir(v.DataDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if rollbackPreservedNames[entry.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(v.DataDir, entry.Name())); err != nil {
			return err
		}
	}

	pointEntries, err := os.ReadDir(point)
	if err != nil {
		return err
	}
	pointHasPreserved := false
	var copySrcs []string
	for _, entry := range pointEntries {
		if rollbackPreservedNames[entry.Name()] {
			pointHasPreserved = true
			continue
		}
		copySrcs = append(copySrcs, filepath.Join(point, entry.Name()))
	}
	if !pointHasPreserved {
		if _, err = v.Run(ctx, []string{"/usr/bin/cp", "-a", "--reflink=auto", "--", point + "/.", v.DataDir}, 4096); err != nil {
			return err
		}
	} else if len(copySrcs) > 0 {
		slices.Sort(copySrcs)
		argv := append(append([]string{"/usr/bin/cp", "-a", "--reflink=auto", "--"}, copySrcs...), v.DataDir)
		if _, err = v.Run(ctx, argv, 4096); err != nil {
			return err
		}
	}

	if !hadCurrent && pointHasActivation {
		if err := restoreActivationFromPoint(v.DataDir, point); err != nil {
			return fmt.Errorf("restore activation from %s: %w", point, err)
		}
		if v.Log != nil {
			fmt.Fprintln(v.Log, "olivares-entitled-repo: rollback restored the license activation from the restore point because this server held none")
		}
	} else if hadCurrent {
		if v.Log != nil {
			fmt.Fprintln(v.Log, "olivares-entitled-repo: rollback kept this server's current license activation (it was not replaced from the restore point)")
		}
	}

	// Restore instance-fingerprint from point only if the server has none: write atomically with
	// v.DataDir's owner and sync both the file and directory so a root rollback never leaves a
	// root-owned or truncated fingerprint file.
	fpDst := filepath.Join(v.DataDir, activation.InstanceFingerprintFile)
	if _, err := os.Lstat(fpDst); errors.Is(err, fs.ErrNotExist) {
		raw, rerr := os.ReadFile(filepath.Join(point, activation.InstanceFingerprintFile))
		if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return fmt.Errorf("read %s from restore point %s: %w", activation.InstanceFingerprintFile, point, rerr)
		}
		if rerr == nil && len(strings.TrimSpace(string(raw))) > 0 {
			if err := writeFileAtomicWithDirOwner(v.DataDir, fpDst, raw, 0o600); err != nil {
				return fmt.Errorf("restore %s: %w", activation.InstanceFingerprintFile, err)
			}
		}
	}
	return nil
}

func writeFileAtomicWithDirOwner(dir, dst string, data []byte, perm fs.FileMode) error {
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dst)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := chownToDirOwner(tmp, dir); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return syncDirectory(dir)
}

// restoreActivationFromPoint writes the point's activation state, license and channel credential
// into dataDir through activation.Update (under activation.lock, atomic and preserving owner).
func restoreActivationFromPoint(dataDir, point string) error {
	st, hasState, err := activation.ReadRefreshState(point)
	if err != nil {
		return err
	}
	licRaw, licErr := os.ReadFile(filepath.Join(point, activation.LicenseFile))
	if licErr != nil && !errors.Is(licErr, fs.ErrNotExist) {
		return licErr
	}
	cred, hasCred, credErr := activation.ReadChannelCredential(point)
	if credErr != nil {
		return credErr
	}
	return activation.Update(dataDir, func(tx *activation.Tx) error {
		if hasState && st != nil {
			if err := tx.WriteState(st); err != nil {
				return err
			}
		}
		if licErr == nil && strings.TrimSpace(string(licRaw)) != "" {
			if err := tx.WriteLicense(string(licRaw)); err != nil {
				return err
			}
		}
		if hasCred && cred != "" {
			if err := tx.WriteChannelCredential(cred); err != nil {
				return err
			}
		}
		return nil
	})
}

// rollbackMarker is the rollback's in-progress marker. It sits in the snapshot directory, which the restore never
// touches; the product unit's ExecCondition tests for it (packaging/service/systemd.service).
func (v DataVolume) rollbackMarker() string { return filepath.Join(v.SnapshotsDir, rollbackMarkerName) }

// markRollback makes the marker durable before the restore touches the data volume.
func (v DataVolume) markRollback(point string) error {
	file, err := os.OpenFile(v.rollbackMarker(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.WriteString(filepath.Base(point) + "\n")
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close(), syncDirectory(v.SnapshotsDir))
}

// unmarkRollback removes the marker once the data volume and its packages are whole, durably.
func (v DataVolume) unmarkRollback() error {
	if err := os.Remove(v.rollbackMarker()); err != nil {
		return err
	}
	return syncDirectory(v.SnapshotsDir)
}

// take measures capacity, stops the product and publishes the snapshot and its
// request. It records the product's start in point before stopping it, so the
// caller's one Restart covers every failure after the stop.
func (v DataVolume) take(ctx context.Context, point *DataSnapshot) error {
	// A point taken from a half-restored data volume would replace the last good point at the next prune.
	if _, err := os.Lstat(v.rollbackMarker()); err == nil {
		return errors.New("a rollback is in progress: run the rollback again before updating")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("check for a rollback in progress: %w", err)
	}
	capacity := v.Statfs
	if capacity == nil {
		capacity = filesystemCapacity
	}
	blocks, available, err := capacity(v.DataDir)
	if err != nil {
		return fmt.Errorf("measure data volume capacity: %w", err)
	}
	if blocks == 0 {
		return errors.New("measure data volume capacity: zero-sized filesystem")
	}
	if available <= blocks/20 {
		// The kept points hold the blocks of data deleted since they were taken.
		return fmt.Errorf("data volume is 95%% full or more; free space before upgrading (the restore points in %s keep deleted data: btrfs subvolume delete the oldest)", v.SnapshotsDir)
	}
	prior, err := v.ReadUnitState(ctx)
	if err != nil {
		return fmt.Errorf("ask whether the product runs: %w", err)
	}
	point.Prior = prior
	point.restore = func(rctx context.Context) error {
		return v.restoreUnitState(rctx, prior, false)
	}
	if prior.WasActive() {
		if err := v.StopProduct(ctx); err != nil {
			return fmt.Errorf("stop the product before the data snapshot: %w", err)
		}
	}
	random := make([]byte, 10)
	if _, err := rand.Read(random); err != nil {
		return fmt.Errorf("mint snapshot request: %w", err)
	}
	// Twelve hexadecimal digits of epoch milliseconds make request identities
	// sortable; eighty random bits keep concurrent transactions distinct.
	digest := fmt.Sprintf("%012x%s", time.Now().UnixMilli(), hex.EncodeToString(random))
	stage := filepath.Join(v.SnapshotsDir, "."+digest+".partial")
	path := filepath.Join(v.SnapshotsDir, digest)
	published, requestPublished := false, false
	defer func() {
		if published {
			return
		}
		if requestPublished {
			_ = os.Remove(v.RequestPath)
		}
		// Best effort: a leftover partial or unpublished point is never selected as a restore point.
		for _, leftover := range []string{stage, path} {
			if _, statErr := os.Lstat(leftover); statErr == nil {
				_, _ = v.Run(context.WithoutCancel(ctx), []string{"/usr/sbin/btrfs", "subvolume", "delete", leftover}, 4096)
			}
		}
	}()
	if _, err := v.Run(ctx, []string{"/usr/sbin/btrfs", "filesystem", "sync", v.DataDir}, 4096); err != nil {
		return fmt.Errorf("sync the data volume before the snapshot: %w", err)
	}
	if _, err := v.Run(ctx, []string{"/usr/sbin/btrfs", "subvolume", "snapshot", "-r", v.DataDir, stage}, 4096); err != nil {
		return fmt.Errorf("take the read-only data snapshot: %w", err)
	}
	if err := os.Rename(stage, path); err != nil {
		return fmt.Errorf("publish the data snapshot: %w", err)
	}
	if err := syncDirectory(v.SnapshotsDir); err != nil {
		return fmt.Errorf("persist the data snapshot: %w", err)
	}
	if err := publishSnapshotRequest(v.RequestPath, digest); err != nil {
		return err
	}
	requestPublished = true
	if v.Relabel {
		if _, err := v.Run(ctx, []string{"/usr/sbin/restorecon", v.RequestPath}, 4096); err != nil {
			return fmt.Errorf("relabel the snapshot request: %w", err)
		}
	}
	if err := v.prune(ctx, digest); err != nil {
		return err
	}
	published = true
	point.Digest, point.Path = digest, path
	return nil
}

func (v DataVolume) prepareSnapshotsDir() error {
	if err := os.Mkdir(v.SnapshotsDir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create the snapshot directory: %w", err)
	}
	info, err := os.Lstat(v.SnapshotsDir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
		return errors.New("snapshot directory is not a private real directory")
	}
	return nil
}

// prune runs after the new point is complete and keeps it plus the newest two
// others; a clock stepped back cannot make it delete the point just taken. A
// partial left by a transaction that crashed is never a restore point, and it
// goes too: under the lock no other transaction is taking one. Unrelated
// entries are left alone.
func (v DataVolume) prune(ctx context.Context, keep string) error {
	if err := v.prepareSnapshotsDir(); err != nil {
		return err
	}
	entries, err := os.ReadDir(v.SnapshotsDir)
	if err != nil {
		return fmt.Errorf("list data snapshots: %w", err)
	}
	names, partials := []string{}, []string{}
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case !entry.IsDir() || name == keep:
		case snapshotDigest.MatchString(name):
			names = append(names, name)
		case partialSnapshot.MatchString(name):
			partials = append(partials, name)
		}
	}
	slices.Sort(names)
	for _, name := range append(partials, names[:max(0, len(names)-2)]...) {
		path := filepath.Join(v.SnapshotsDir, name)
		if _, err := v.Run(ctx, []string{"/usr/sbin/btrfs", "subvolume", "delete", path}, 4096); err != nil {
			return fmt.Errorf("remove the old data snapshot %s: %w", path, err)
		}
		if err := os.RemoveAll(path + packageSuffix); err != nil {
			return fmt.Errorf("remove the package kept beside %s: %w", path, err)
		}
	}
	return nil
}

func publishSnapshotRequest(path, digest string) error {
	stage, err := os.CreateTemp(filepath.Dir(path), ".upgrade-snapshot-")
	if err != nil {
		return fmt.Errorf("stage the snapshot request: %w", err)
	}
	name := stage.Name()
	defer os.Remove(name)
	if err = stage.Chmod(0o644); err == nil {
		_, err = stage.WriteString(snapshotRequestPrefix + digest + "\n")
	}
	if err == nil {
		err = stage.Sync()
	}
	if closeErr := stage.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write the snapshot request: %w", err)
	}
	if err = os.Rename(name, path); err != nil {
		return fmt.Errorf("publish the snapshot request: %w", err)
	}
	if err = syncDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("persist the snapshot request: %w", err)
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// ReadUnitState asks systemd for the product unit's current is-enabled and is-active states.
func (v DataVolume) ReadUnitState(ctx context.Context) (UnitState, error) {
	if v.UnitState == nil {
		return UnitState{}, errors.New("product unit state reader is unavailable")
	}
	return v.UnitState(ctx)
}

// restoreUnitState brings olivares.service back to the enablement and activity recorded in prior:
// enable only when it was persistently enabled beforehand and is neither already enabled nor masked,
// start when it was active beforehand (or startUnlessMasked is true, as on rollback) and is not masked,
// never enable what was disabled beforehand, and re-query is-enabled and is-active afterwards so the
// final state is verified and written to the log.
func (v DataVolume) restoreUnitState(ctx context.Context, prior UnitState, startUnlessMasked bool) error {
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), RestoreTimeout)
	defer cancel()

	current, err := v.UnitState(restoreCtx)
	if err != nil {
		return fmt.Errorf("read the product unit state before restore: %w", err)
	}
	wantStart := (prior.WasActive() || startUnlessMasked) && !prior.IsMasked()
	var enableErr, startErr error
	if prior.WasEnabled() && !current.IsMasked() && !current.WasEnabled() {
		if err := v.EnableProduct(restoreCtx); err != nil {
			enableErr = fmt.Errorf("enable the product: %w", err)
		}
	}
	if wantStart && !current.IsMasked() {
		if err := v.StartProduct(restoreCtx); err != nil {
			startErr = fmt.Errorf("start the product: %w", err)
		}
	}

	after, verifyErr := v.UnitState(restoreCtx)
	if verifyErr != nil {
		return errors.Join(enableErr, startErr, fmt.Errorf("verify the product unit state after restore: %w", verifyErr))
	}
	v.logRestoredUnitState(prior, after, wantStart)

	var mismatchErr error
	if enableErr == nil && prior.WasEnabled() && !after.IsMasked() && !after.WasEnabled() {
		mismatchErr = errors.Join(mismatchErr, fmt.Errorf("olivares.service reports is-enabled=%s after enable, want enabled", after.Enabled))
	}
	if startErr == nil && wantStart && !after.IsMasked() && !isRunningActiveState(after.Active) {
		mismatchErr = errors.Join(mismatchErr, fmt.Errorf("olivares.service reports is-active=%s after start, want active", after.Active))
	}
	return errors.Join(enableErr, startErr, mismatchErr)
}

func (v DataVolume) logRestoredUnitState(prior, after UnitState, wantStart bool) {
	if v.Log == nil {
		return
	}
	if (prior.WasEnabled() || prior.WasActive() || wantStart) && after.IsMasked() {
		fmt.Fprintf(v.Log, "olivares-entitled-repo: olivares.service: is-enabled=%s, is-active=%s (before: %s/%s; masked unit was not enabled or started)\n",
			after.Enabled, after.Active, prior.Enabled, prior.Active)
		return
	}
	fmt.Fprintf(v.Log, "olivares-entitled-repo: olivares.service: is-enabled=%s, is-active=%s (before: %s/%s)\n",
		after.Enabled, after.Active, prior.Enabled, prior.Active)
}
