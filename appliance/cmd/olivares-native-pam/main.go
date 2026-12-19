// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// olivares-native-pam is the fixed, no-argument, per-connection native PAM worker the product engine's OS-account
// binding asks (core/auth/os_account.go through core/nativepam.CheckAccount). The base package ships it with its
// socket, olivares-native-pam.socket (/run/olivares-helpers/pam.sock, root:olivares 0660, Accept=yes), which the
// product unit's drop-in 30-native-pam.conf pulls in. Each accepted connection starts one instance as root with only
// CAP_DAC_READ_SEARCH; the worker admits the engine's main process alone and checks the host's sshd account policy.
// It is built with cgo and the olivares_pam tag; any other build selects the refusing stub.
package main

import (
	"context"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/olivaresai/olivares/core/nativepam"
)

type workerConfig struct {
	args     []string
	geteuid  func() int
	file     func() *os.File
	lifetime time.Duration
	serve    func(context.Context, *net.UnixConn, context.CancelFunc) error
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := run(ctx, workerConfig{
		args:     os.Args,
		geteuid:  os.Geteuid,
		file:     func() *os.File { return os.NewFile(0, "accepted-pam-connection") },
		lifetime: nativepam.WorkerLifetime,
		serve:    nativepam.ServeWorker,
	})
	stop()
	if code != 0 {
		os.Exit(code)
	}
}

func run(ctx context.Context, cfg workerConfig) int {
	if len(cfg.args) != 1 || cfg.geteuid() != 0 {
		return 1
	}
	file := cfg.file()
	if file == nil {
		return 1
	}
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		return 1
	}
	c, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return 1
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.lifetime)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cfg.serve(ctx, c, cancel) }()
	select {
	case err := <-done:
		if err != nil {
			return 1
		}
		return 0
	case <-ctx.Done():
		// Terminate even a blocked native PAM call. The unit's KillMode and
		// finite RuntimeMaxSec reap the worker and all PAM children; memory
		// belongs to this one disposable process, never the engine.
		_ = c.Close()
		return 1
	}
}
