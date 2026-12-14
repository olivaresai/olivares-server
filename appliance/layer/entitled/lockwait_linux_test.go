// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

//go:build linux

package entitled

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

// An edition step that the package transaction of an update started finds that update still holding the lock: it waits
// for it, says so, and goes on once it is released, instead of failing and leaving the next try to a timer hours later.
func TestDataVolumeWaitsForAnotherTransactionWithinLockWait(t *testing.T) {
	previous := lockPoll
	lockPoll = 10 * time.Millisecond
	t.Cleanup(func() { lockPoll = previous })
	h := newSnapshotHost(t)
	if err := os.Mkdir(h.snapshotsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	owner, err := os.Open(h.snapshotsDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := lockDirectory(owner); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	v := h.volume()
	v.Log = &log
	v.LockWait = 10 * time.Second
	released := make(chan struct{})
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = owner.Close()
		close(released)
	}()
	point, err := v.Before(t.Context())
	<-released
	if err != nil {
		t.Fatalf("the transaction did not wait for the lock: %v", err)
	}
	if err := point.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "waiting for it to finish") {
		t.Fatalf("log %q: the wait is not said", log.String())
	}
}

func TestDataVolumeRefusesOnceLockWaitHasPassed(t *testing.T) {
	previous := lockPoll
	lockPoll = 10 * time.Millisecond
	t.Cleanup(func() { lockPoll = previous })
	h := newSnapshotHost(t)
	if err := os.Mkdir(h.snapshotsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	owner, err := os.Open(h.snapshotsDir)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := lockDirectory(owner); err != nil {
		t.Fatal(err)
	}
	v := h.volume()
	v.LockWait = 50 * time.Millisecond
	if _, err := v.Before(t.Context()); err == nil || !strings.Contains(err.Error(), "another product transaction") {
		t.Fatalf("err = %v, want the running transaction named", err)
	}
	if len(h.calls) != 0 {
		t.Fatalf("calls %q: something ran while another transaction held the lock", h.calls)
	}
}

func TestLiveDataVolumeWaitsForAnotherTransaction(t *testing.T) {
	if got := LiveDataVolume(nil).LockWait; got <= 0 {
		t.Fatalf("LiveDataVolume LockWait = %s: an overlapping transaction would fail at once", got)
	}
}
