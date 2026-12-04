// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only

package base

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/olivaresai/olivares/core/serverhandover"
	"golang.org/x/sys/unix"
)

// RunManaged runs once for a product start. PID 1 passes the root-written
// approval to the engine. The old port is released only after the engine's
// unit and service account hold the listening socket on the approved port.
func (c ConsolePort) RunManaged(ctx context.Context) (int, bool, string, error) {
	operation := os.Getenv("INVOCATION_ID")
	if len(operation) != 32 || strings.Trim(operation, "0123456789abcdef") != "" {
		return 0, false, "", errors.New("missing systemd console port invocation ID")
	}
	ready := false
	release := func(previous, target int, reason string) error {
		content := fmt.Sprintf("OLIVARES_CONSOLE_PREVIOUS_PORT=%d\nOLIVARES_CONSOLE_APPROVED_PORT=%d\nOLIVARES_CONSOLE_PORT_OPERATION=%s\nOLIVARES_CONSOLE_PORT_REFUSAL=%s\n",
			previous, target, operation, base64.RawStdEncoding.EncodeToString([]byte(reason)))
		if err := writeAtomic(c.Host.path(consolePortStateDir), "console-port.env", []byte(content), 0o600); err != nil {
			return err
		}
		if err := consolePortNotify(fmt.Sprintf("READY=1\nSTATUS=%s %d preparing", operation, target)); err != nil {
			return err
		}
		ready = true
		return nil
	}
	c.confirmBinding = func(ctx context.Context, previous, target int) error {
		if err := release(previous, target, ""); err != nil {
			return err
		}
		manager, err := serverhandover.OpenImagePortManager(ctx)
		if err != nil {
			return err
		}
		defer manager.Close()
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		uid, _, ok := c.Host.accountIDs(productAccount)
		if !ok || uid < 0 {
			return errors.New("cannot identify the engine account")
		}
		for {
			group, err := manager.EngineControlGroup(ctx)
			if err != nil {
				return fmt.Errorf("identify the engine control group: %w", err)
			}
			if group != 0 {
				bound, err := serviceListensOn(ctx, group, uint32(uid), target)
				if err != nil {
					return err
				}
				if bound {
					confirmed, err := manager.EngineControlGroup(ctx)
					if err != nil {
						return err
					}
					if confirmed == group {
						return nil
					}
				}
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("the engine did not bind port %d: %w", target, ctx.Err())
			case <-ticker.C:
			}
		}
	}
	port, changed, reason, err := c.Apply(ctx)
	if errors.Is(err, errPortRecovery) {
		// PID 1 retries until the previous port is restored. Do not publish
		// a final port while its rollback is still incomplete.
		return port, false, "", err
	}
	if err != nil {
		reason = err.Error()
	}
	if !ready {
		if err := release(port, port, reason); err != nil {
			return port, false, reason, err
		}
	}
	status := "committed"
	if reason != "" {
		status = "refused " + base64.RawStdEncoding.EncodeToString([]byte(reason))
	}
	if err := consolePortNotify(fmt.Sprintf("STATUS=%s %d %s", operation, port, status)); err != nil {
		return port, changed, reason, err
	}
	return port, changed, reason, nil
}

func consolePortNotify(message string) error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return errors.New("systemd notification socket is missing")
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Sendto(fd, []byte(message), 0, &unix.SockaddrUnix{Name: path})
}
