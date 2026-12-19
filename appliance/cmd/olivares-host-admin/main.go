// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// olivares-host-admin creates a seedless appliance's host administrator, once. It is started
// by olivares-host-admin.path, as root, in the olivares_host_admin_t SELinux domain, when the engine
// hands over a request after the product console's first run. It takes no argument. It checks the
// gate again from root's files, runs /usr/sbin/useradd and /usr/sbin/chpasswd -e (the hash on
// stdin), and closes the path for good (base.HostAdmin). Exit 0: created; 2: refused; 1: failed.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/olivaresai/olivares/appliance/layer/base"
)

// programs is the helper's closed list: the distribution's own account tools, entered through
// their own SELinux domains (useradd_t, passwd_t).
var programs = map[string]bool{"/usr/sbin/useradd": true, "/usr/sbin/chpasswd": true, "/usr/sbin/userdel": true}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := execute(ctx, os.Args[1:], func(ctx context.Context) error {
		return base.HostAdmin{Host: base.Host{Root: "/"}, Run: run, Out: os.Stdout}.Apply(ctx)
	}, os.Stderr)
	stop()
	if code != 0 {
		os.Exit(code)
	}
}

func execute(ctx context.Context, args []string, apply func(context.Context) error, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: olivares-host-admin")
		return 1
	}
	err := apply(ctx)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, base.ErrHostAdminRefused):
		return 2
	default:
		fmt.Fprintln(stderr, "olivares-host-admin:", err)
		return 1
	}
}

// run executes one program of the closed list, with a fixed environment and no shell. A program
// given stdin (chpasswd, which reads the hash) has its stderr withheld from the error, so no part
// of its input can reach the journal.
func run(ctx context.Context, path string, args []string, stdin []byte) error {
	if !programs[path] {
		return fmt.Errorf("%s is not on the helper's list", path)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LC_ALL=C"}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if stdin != nil {
			return err
		}
		text := strings.TrimSpace(stderr.String())
		if len(text) > 512 {
			text = text[:512]
		}
		return fmt.Errorf("%w: %s", err, strings.ToValidUTF8(text, "?"))
	}
	return nil
}
