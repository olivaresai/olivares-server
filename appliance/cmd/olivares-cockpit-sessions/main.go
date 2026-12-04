// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// olivares-cockpit-sessions answers the product engine with the Cockpit sessions opened and closed on this host after
// a journal cursor, read from the system journal (appliance/layer/hostsessions).
//
// Its socket unit, olivares-cockpit-sessions.socket, listens on /run/olivares-helpers/cockpit-sessions.sock
// (root:olivares 0660) with Accept=yes and starts one instance per connection, as root with no capability, with the
// connection as its standard input and output. It reads one document, {"op": "read"} with an optional "after"
// cursor, admits the invoker from the connection (the engine's account in olivares.service, by the unit of the process
// the peer's pidfd names), runs journalctl with a fixed argument vector and no shell, and answers at most
// hostsessions.MaxEvents events. It writes nothing and keeps no state: the cursor is the engine's.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/olivaresai/olivares/appliance/layer/helpers/helperschema"
	"github.com/olivaresai/olivares/appliance/layer/helpers/invocation"
	"github.com/olivaresai/olivares/appliance/layer/hostsessions"
)

// helperName is the socket's name under helperschema.SocketDir.
const helperName = "cockpit-sessions"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	code := invocation.Serve(ctx, helper(run), invocation.Linux{}, os.Args[1:], 0, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// helper is the helper over run, journalctl's starter.
func helper(run hostsessions.Command) invocation.Helper {
	return invocation.Helper{
		Name:       helperName,
		Rules:      hostsessions.Rules(),
		NewRequest: func() helperschema.Request { return &hostsessions.Request{} },
		Perform: func(ctx context.Context, _ helperschema.Peer, request helperschema.Request) helperschema.Response {
			page, err := hostsessions.Read(ctx, request.(*hostsessions.Request).After, run)
			if err != nil {
				return helperschema.Response{Result: helperschema.ResultFailed, Code: helperschema.CodeEffectFailed,
					Detail: "the system journal could not be read"}
			}
			data, err := json.Marshal(page)
			if err != nil {
				return helperschema.Response{Result: helperschema.ResultFailed, Code: helperschema.CodeEffectFailed}
			}
			return helperschema.Response{Result: helperschema.ResultAnswered, Sessions: data}
		},
	}
}

// run starts argv with no shell and one environment variable; its standard error is dropped.
func run(ctx context.Context, argv []string) (io.ReadCloser, func() error, error) {
	// #nosec G204 -- The sole caller is hostsessions.Read: argv is hostsessions.Args, a fixed vector whose one variable
	// part is a cursor the request validated against the journal cursor's shape.
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	// systemd's log setup in a process with no controlling terminal reads the kernel command line, and PID 1's when it
	// believes it runs in a container (log_parse_environment, proc_cmdline_strv_internal); an empty
	// SYSTEMD_PROC_CMDLINE stands in for both, so journalctl reads the journal and nothing else.
	cmd.Env = []string{"SYSTEMD_PROC_CMDLINE="}
	cmd.Stdin = bytes.NewReader(nil)
	cmd.Stderr = io.Discard
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, cmd.Wait, nil
}
