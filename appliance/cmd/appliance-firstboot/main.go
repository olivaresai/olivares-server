// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// appliance-firstboot applies an appliance's first boot, reports its recorded status,
// reconciles changed answers before the product starts, prints the plan of the answers its
// carriers deliver, and checks that an image root is a clean template.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/olivaresai/olivares/appliance/answers"
	"github.com/olivaresai/olivares/appliance/answers/carriers"
	"github.com/olivaresai/olivares/appliance/layer/base"
)

const usage = "usage: appliance-firstboot apply | status | reconcile | plan | hand-over-host-settings | migrate-console-address | console-banner | console-certificate | console-port | console-setup | desktop-setup | static-net-prompt | check-template ROOT"

// applyTimeout ends a run before the units' TimeoutStartSec=15min, so a slow run records why
// it stopped instead of being killed.
const applyTimeout = 10 * time.Minute

// consoleCertificateTimeout ends the wait for the product's CA before the console-certificate unit's
// TimeoutStartSec=5min, so the unit fails with the reason instead of being killed.
const consoleCertificateTimeout = 4 * time.Minute

// staticNetPromptTimeout bounds a pre-setup interactive static-network prompt session on tty1.
const staticNetPromptTimeout = 5 * time.Minute

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 1 && args[0] == "apply":
		return apply(stdout, stderr)
	case len(args) == 1 && args[0] == "hand-over-host-settings":
		return handOverHostSettings(base.Store{Dir: base.StateDir}, base.HostSettingsHandoff{Host: base.Host{Root: "/"}}, stdout, stderr)
	case len(args) == 1 && args[0] == "migrate-console-address":
		return migrateConsoleAddress(context.Background(), base.Store{Dir: base.StateDir}, base.Host{Root: "/", Run: carriers.ExecRunner}, stdout, stderr)
	case len(args) == 1 && args[0] == "console-banner":
		return consoleBanner(base.ConsoleBanner{Host: base.Host{Root: "/"}}, stdout, stderr)
	case len(args) == 1 && args[0] == "console-certificate":
		ctx, cancel := context.WithTimeout(context.Background(), consoleCertificateTimeout)
		defer cancel()
		return consoleCertificate(ctx, base.ConsoleCertificate{Host: base.Host{Root: "/"}}, stdout, stderr)
	case len(args) == 1 && args[0] == "console-port":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		return consolePort(ctx, base.ConsolePort{Host: base.Host{Root: "/", Run: runPortTool}}, stdout, stderr)
	case len(args) == 1 && args[0] == "console-setup":
		return consoleSetup(base.ConsoleSetup{Host: base.Host{Root: "/"}}, stdout, stderr)
	case len(args) == 1 && args[0] == "desktop-setup":
		return desktopSetup(base.DesktopSetup{Host: base.Host{Root: "/"}}, stdout, stderr)
	case len(args) == 1 && args[0] == "static-net-prompt":
		ctx, cancel := context.WithTimeout(context.Background(), staticNetPromptTimeout)
		defer cancel()
		return staticNetPrompt(ctx, base.StaticNetPrompt{Host: base.Host{Root: "/"}}, os.Stdin, stdout, stderr)
	case len(args) == 1 && args[0] == "status":
		return status(stdout, stderr)
	case len(args) == 1 && args[0] == "reconcile":
		return reconcile(stdout, stderr)
	case len(args) == 1 && args[0] == "plan":
		return plan(stdout, stderr)
	case len(args) == 2 && args[0] == "check-template" && args[1] != "":
		return checkTemplate(args[1], stdout, stderr)
	}
	_, _ = fmt.Fprintln(stderr, usage)
	return 2
}

// resolve reads the installed carriers. Their errors name carriers, references and
// schema paths only.
func resolve(ctx context.Context) (carriers.Delivery, string, error) {
	selected, err := carriers.Selection(carriers.SelectionPath)
	if err != nil {
		return carriers.Delivery{}, "", err
	}
	installed := carriers.Installed(os.Getenv("CREDENTIALS_DIRECTORY"), carriers.ExecRunner)
	d, err := carriers.Resolve(ctx, selected, installed...)
	return d, selected, err
}

// load resolves the carriers and validates the answers they deliver.
func load(ctx context.Context) (base.Input, error) {
	d, selected, err := resolve(ctx)
	switch {
	case errors.Is(err, carriers.ErrNoCarrier):
		return base.Input{}, base.Wait(err.Error())
	case err != nil:
		return base.Input{}, base.Refuse(err.Error())
	}
	return base.NewInput(d.String(), selected, d.Document)
}

// refusedRecord reports a record this version refuses to read: another schema.
func refusedRecord(err error) bool {
	var schema *base.SchemaError
	return errors.As(err, &schema)
}

// apply exits 0 when first boot is ready or pending, 1 when it is refused (a record of
// another schema included), and 2 when it could not run or record its state.
func apply(stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	store := base.Store{Dir: base.StateDir}
	unlock, err := store.Lock()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "first boot cannot take its lock:", err)
		return 2
	}
	defer unlock()
	host := base.Host{Root: "/", Run: carriers.ExecRunner}
	m := &base.Machine{
		Store:      store,
		Load:       load,
		Identities: func() ([]string, error) { return base.ProductIdentities("/") },
		Seams: base.Seams{
			Identity:      base.OSIdentity{Host: host},
			HostSettings:  base.HostByOwner{Cloud: base.CloudInitHost{Host: host}, Local: base.LocalHost{Host: host}},
			HostHandoff:   base.HostSettingsHandoff{Host: host},
			ProductConfig: base.ProductConfig{Host: host},
			Storage:       base.Storage{Host: host},
			SetupDelivery: base.SetupTokenDelivery{Host: host},
			Firewall:      base.Firewalld{Run: carriers.ExecRunner, Zones: base.NetworkManagerZones{}},
			StartServices: base.ProductService{Host: host},
			Readiness:     base.ProductReadiness{Host: host, Poll: 2 * time.Second},
		},
		Log: stdout,
	}
	rec, err := m.Run(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "first boot cannot record its state:", err)
		if refusedRecord(err) {
			return 1
		}
		return 2
	}
	if rec.State == base.Refused {
		return 1
	}
	return 0
}

// status prints the record and exits 0 only when it says ready, 1 when refused and 2
// otherwise: pending, applying or no record is not a measured ready state.
func status(stdout, stderr io.Writer) int {
	rec, found, err := base.Store{Dir: base.StateDir}.Load()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cannot read the first-boot record:", err)
		if refusedRecord(err) {
			return 1
		}
		return 2
	}
	if !found {
		_, _ = fmt.Fprintln(stderr, "first boot has recorded no state yet")
		return 2
	}
	out, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return 2
	}
	_, _ = fmt.Fprintf(stdout, "%s\n", out)
	// The delivered setup token outlives setup: it is single-use, so once the first
	// administrator exists the file is spent and grants nothing — but it stays on the
	// machine until somebody removes it, and the operator reading this output is the one
	// holding root. Name the file and its removal while it may still matter.
	if rec.State == base.Ready {
		if _, err := os.Stat(filepath.Join(base.StateDir, "setup-token")); err == nil {
			_, _ = fmt.Fprintf(stdout, "The one-time setup token is at %s. Once setup is complete it is\n"+
				"spent: remove it with `sudo rm %s`.\n",
				filepath.Join(base.StateDir, "setup-token"), filepath.Join(base.StateDir, "setup-token"))
		}
	}
	switch rec.State {
	case base.Ready:
		return 0
	case base.Refused:
		return 1
	}
	return 2
}

// reconcile recovers from changed answers, or from a recorded effect the host no longer
// matches, before the product starts: it forgets the recorded stages that depend on the
// answers so first boot applies them again. It exits 0 when it reconciled, 1 when refused
// (the product may have started, nothing is recorded, or the record has another schema), and
// 2 when it could not run.
func reconcile(stdout, stderr io.Writer) int {
	store := base.Store{Dir: base.StateDir}
	unlock, err := store.Lock()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "first boot cannot take its lock:", err)
		return 2
	}
	defer unlock()
	code, line := reconcileOutcome((&base.Machine{Store: store, Log: stdout, Seams: base.Seams{HostHandoff: base.HostSettingsHandoff{Host: base.Host{Root: "/"}}}}).Reconcile())
	out := stdout
	if code != 0 {
		out = stderr
	}
	_, _ = fmt.Fprintln(out, line)
	return code
}

// reconcileNext runs first boot again inside its unit: with the credentials the unit imports
// and the unit's hardening, which `appliance-firstboot apply` run from a shell has neither of.
const reconcileNext = "sudo systemctl start olivares-appliance-firstboot.service"

// reconcileOutcome maps Reconcile's result to the exit code and the line the operator reads.
func reconcileOutcome(_ base.Record, err error) (int, string) {
	var outcome *base.Outcome
	switch {
	case refusedRecord(err), errors.As(err, &outcome) && outcome.State == base.Refused:
		return 1, "first boot cannot reconcile: " + err.Error()
	case err != nil:
		return 2, "first boot cannot reconcile: " + err.Error()
	}
	return 0, "first boot reconciled: the stages that depend on the answers apply again; run `" + reconcileNext +
		"` so they run with the unit's credentials and hardening"
}

// plan resolves the carriers read-only and prints the answers module's plan.
func plan(stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	d, _, err := resolve(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		if errors.Is(err, carriers.ErrNoCarrier) {
			return 2
		}
		return 1
	}
	p, err := answers.Build(bytes.NewReader(d.Document))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	out, err := p.JSON()
	if err != nil {
		return 2
	}
	_, _ = fmt.Fprintln(stderr, "answers from", d)
	if _, err := stdout.Write(out); err != nil {
		return 2
	}
	return 0
}

// consoleCertificate gives Cockpit its TLS pair from the product's local CA. It runs in
// its own unit each time the product starts, outside first boot's record, so a changed host name or
// address is re-issued. It exits 0 when the pair was issued or is current, and 1 with the reason when
// the product has not made its CA in time or a file is in a state it will not overwrite.
func consoleCertificate(ctx context.Context, step base.ConsoleCertificate, stdout, stderr io.Writer) int {
	created, fingerprint, err := step.Issue(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "console certificate:", err)
		return 1
	}
	state := "unchanged"
	if created {
		state = "issued"
	}
	_, _ = fmt.Fprintf(stdout, "console certificate: %s sha256:%s\n", state, fingerprint)
	authority, err := step.ShowAuthority(ctx)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "console certificate: the login screen cannot show the authority's fingerprint:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "console certificate: the login screen shows the authority's SHA-256 %s\n", authority)
	return 0
}

// consolePort makes the saved console port one the engine may bind and the network may reach, before each start of the
// product (base.ConsolePort; olivares.service.d/40-console-port.conf). It exits 0 when the console's port is in place
// (changed or not), and 1 with the reason when it refused: the console then keeps the port it has, 8443 at the least,
// and the engine's start says it serves that one.
func consolePort(ctx context.Context, step base.ConsolePort, stdout, stderr io.Writer) int {
	port, changed, note, err := step.RunManaged(ctx)
	if note != "" {
		_, _ = fmt.Fprintln(stderr, "console port:", note)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "console port:", err)
		return 1
	}
	state := "unchanged"
	if changed {
		state = "labeled and opened"
	}
	_, _ = fmt.Fprintf(stdout, "console port: %d %s\n", port, state)
	return 0
}

// consoleBanner writes the rendered LAN IPv4 address and console name URL for the login screen
// (base.ConsoleBanner), excluding container bridges such as docker0 and avoiding <fqdn>.local.
func consoleBanner(step base.ConsoleBanner, stdout, stderr io.Writer) int {
	lanIP, nameURL, err := step.Write()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "console banner:", err)
		return 1
	}
	if lanIP != "" {
		_, _ = fmt.Fprintf(stdout, "console banner: LAN %s, name %s\n", lanIP, nameURL)
	} else {
		_, _ = fmt.Fprintf(stdout, "console banner: no LAN link, name %s\n", nameURL)
	}
	return 0
}

// consoleSetup shows the one-time setup token on the login screen while no administrator can read it, and removes it
// otherwise (base.ConsoleSetup). It prints whether it shows it, never the token, and exits 1 with the reason when it
// cannot decide or write.
func consoleSetup(step base.ConsoleSetup, stdout, stderr io.Writer) int {
	shown, err := step.Show()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "console setup:", err)
		return 1
	}
	if shown {
		_, _ = fmt.Fprintln(stdout, "console setup: no administrator exists; the setup token is on the login screen")
	} else {
		_, _ = fmt.Fprintln(stdout, "console setup: the login screen shows no setup token")
	}
	return 0
}

// desktopSetup writes or clears the GNOME login-screen banner and first-login setup address (base.DesktopSetup).
func desktopSetup(step base.DesktopSetup, stdout, stderr io.Writer) int {
	shown, err := step.Sync()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "desktop setup:", err)
		return 1
	}
	if shown {
		_, _ = fmt.Fprintln(stdout, "desktop setup: first setup is pending; the setup address is enabled for gdm and desktop login")
	} else {
		_, _ = fmt.Fprintln(stdout, "desktop setup: first setup is complete; the setup address is cleared")
	}
	return 0
}

// staticNetPrompt runs the pre-setup-only interactive static IPv4 prompt on tty1 (base.StaticNetPrompt).
// It exits 0 on success, clean cancellation, or when an IPv4 address is already assigned, and 1 when
// refused (post-setup, administrator present, missing setup token, or non-tty1) or on failure.
func staticNetPrompt(ctx context.Context, step base.StaticNetPrompt, stdin io.Reader, stdout, stderr io.Writer) int {
	err := step.Run(ctx, stdin, stdout)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, base.ErrStaticNetCancelled):
		_, _ = fmt.Fprintln(stdout, "static network prompt: canceled; no changes were written")
		return 0
	case errors.Is(err, base.ErrStaticNetAlreadyAssigned):
		_, _ = fmt.Fprintln(stdout, "static network prompt: a LAN IPv4 address is already assigned; no changes were written")
		return 0
	case errors.Is(err, base.ErrStaticNetSetupComplete),
		errors.Is(err, base.ErrStaticNetAdminExists),
		errors.Is(err, base.ErrStaticNetTokenMissing),
		errors.Is(err, base.ErrStaticNetNotTTY1):
		_, _ = fmt.Fprintln(stderr, "static network prompt refused:", err)
		return 1
	default:
		_, _ = fmt.Fprintln(stderr, "static network prompt:", err)
		return 1
	}
}

// checkTemplate exits 0 when root holds no instance identity, 1 naming each one it holds.
func checkTemplate(root string, stdout, stderr io.Writer) int {
	found, err := base.TemplateFindings(root)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cannot inspect", root+":", err)
		return 2
	}
	for _, name := range found {
		_, _ = fmt.Fprintln(stdout, "instance identity present:", name)
	}
	if len(found) > 0 {
		return 1
	}
	_, _ = fmt.Fprintln(stdout, "clean template: no instance identity")
	return 0
}

// migrateConsoleAddress is the package-upgrade entry that rewrites the old installer's :9443
// address to :8443 (base.MigrateConsoleAddress). It exits 0 when it rewrote the address or left it,
// 1 when the rewrite is recorded but systemd could not apply it now, or the record has another
// schema, and 2 when it could not run.
func migrateConsoleAddress(ctx context.Context, store base.Store, host base.Host, stdout, stderr io.Writer) int {
	unlock, err := store.Lock()
	if err != nil {
		fmt.Fprintln(stderr, "console address step cannot take its lock")
		return 2
	}
	defer unlock()
	migrated, reason, err := base.MigrateConsoleAddress(ctx, store, host, time.Now)
	var outcome *base.Outcome
	switch {
	case err == nil && migrated:
		fmt.Fprintln(stdout, "console address: the old installer default on :9443 was rewritten to :8443 and recorded in the first-boot record")
		return 0
	case err == nil:
		fmt.Fprintln(stdout, "console address left as it is:", reason)
		return 0
	case errors.As(err, &outcome) || refusedRecord(err):
		fmt.Fprintln(stderr, "console address:", err)
		return 1
	}
	fmt.Fprintln(stderr, "console address step could not run:", err)
	return 2
}

// handOverHostSettings is also used by postinstall; it runs only the verified handoff.
func handOverHostSettings(store base.Store, step base.HostSettingsHandoff, stdout, stderr io.Writer) int {
	unlock, err := store.Lock()
	if err != nil {
		fmt.Fprintln(stderr, "host handoff cannot take its lock")
		return 2
	}
	defer unlock()
	_, err = base.HandOverHostSettings(context.Background(), store, step)
	if err == nil {
		fmt.Fprintln(stdout, "host settings handed over to appliance")
		return 0
	}
	var outcome *base.Outcome
	if errors.As(err, &outcome) || refusedRecord(err) {
		fmt.Fprintln(stderr, "host handoff refused:", err)
		return 1
	}
	fmt.Fprintln(stderr, "host handoff could not be recorded")
	return 2
}

// A policy transaction starts setfiles in its own domain. Give it the unit's
// journal streams. Only the read-only listing needs a captured output pipe.
func runPortTool(ctx context.Context, name string, args ...string) ([]byte, error) {
	if len(args) < 2 || args[0] != "port" || (args[1] != "-a" && args[1] != "-d") {
		return carriers.ExecRunner(ctx, name, args...)
	}
	// #nosec G204 -- the port step selects the fixed native policy helper and constructs its validated TCP operation.
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return nil, cmd.Run()
}
