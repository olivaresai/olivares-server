// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/core/secure"
)

type ranCommand struct {
	path  string
	args  []string
	stdin string
	// pending: the engine's request was still in the spool when the program ran.
	pending bool
}

// hostAdminFixture is a seedless machine after the product's first administrator: the setup
// token delivered to root and still unused, wheel empty, and the engine's request in the spool.
type hostAdminFixture struct {
	host     Host
	token    string
	hash     string
	ran      []ranCommand
	failPath string
}

func randomText(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

func newHostAdminFixture(t *testing.T, wheel string) *hostAdminFixture {
	t.Helper()
	hash, err := secure.HashHostPassword("pw-" + randomText(t))
	if err != nil {
		t.Fatal(err)
	}
	f := &hostAdminFixture{host: Host{Root: t.TempDir()}, token: "olst_" + randomText(t), hash: hash}
	uid := strconv.Itoa(os.Getuid())
	for path, content := range map[string]string{
		"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nolivares:x:" + uid + ":" + uid + "::/var/lib/olivares:/sbin/nologin\n",
		"/etc/group":  "root:x:0:\nwheel:x:10:" + wheel + "\nolivares:x:990:\n",
		filepath.Join(ProductDataDir, "setup.token"):    "record\n",
		filepath.Join(StateDir, setupTokenDeliveryFile): f.token + "\n",
	} {
		if err := os.MkdirAll(filepath.Dir(f.host.path(path)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.host.path(path), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{secure.HostAdminSpoolDir, filepath.Dir(secure.HostAdminClosedMarker)} {
		if err := os.MkdirAll(f.host.path(dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *hostAdminFixture) request(t *testing.T, account, hash, token string) {
	t.Helper()
	data, _ := json.Marshal(map[string]string{"account": account, "password_hash": hash, "setup_token": token})
	if err := os.WriteFile(f.requestPath(), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *hostAdminFixture) requestPath() string {
	return filepath.Join(f.host.path(secure.HostAdminSpoolDir), secure.HostAdminRequestFile)
}

func (f *hostAdminFixture) helper() HostAdmin {
	return HostAdmin{Host: f.host, Run: func(_ context.Context, path string, args []string, stdin []byte) error {
		_, err := os.Lstat(f.requestPath())
		f.ran = append(f.ran, ranCommand{path, args, string(stdin), err == nil})
		if path == f.failPath {
			return errors.New("failed")
		}
		return nil
	}}
}

func (f *hostAdminFixture) closed() bool {
	_, err := os.Lstat(f.host.path(secure.HostAdminClosedMarker))
	return err == nil
}

// The helper receives a hash and applies it with chpasswd -e on stdin; it creates the account in
// wheel with useradd and closes the path for good.
func TestHostAdmin_CreatesTheAccountInWheelAndClosesThePath(t *testing.T) {
	f := newHostAdminFixture(t, "")
	f.request(t, "ana", f.hash, f.token)
	if err := f.helper().Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.ran) != 2 || f.ran[0].path != "/usr/sbin/useradd" || f.ran[1].path != "/usr/sbin/chpasswd" {
		t.Fatalf("ran %+v, want useradd then chpasswd", f.ran)
	}
	if got := strings.Join(f.ran[0].args, " "); got != "--create-home --user-group --groups wheel --shell /bin/bash -- ana" {
		t.Fatalf("useradd %s", got)
	}
	if strings.Join(f.ran[1].args, " ") != "--encrypted" || f.ran[1].stdin != "ana:"+f.hash+"\n" {
		t.Fatalf("chpasswd %v with stdin %q", f.ran[1].args, f.ran[1].stdin)
	}
	for _, c := range f.ran {
		if strings.Contains(strings.Join(c.args, " "), f.hash) || strings.Contains(strings.Join(c.args, " "), f.token) {
			t.Fatalf("%s carries a secret in argv: %v", c.path, c.args)
		}
	}
	// The engine reads the request's going as the end of the run: it stays while the account
	// tools run and goes only after the marker, so the engine never measures before the outcome.
	for _, c := range f.ran {
		if !c.pending {
			t.Fatalf("%s ran after the request was gone: the engine would answer before the account exists", c.path)
		}
	}
	if !f.closed() {
		t.Fatal("the path was not closed")
	}
	if _, err := os.Lstat(f.requestPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the request was left in the spool")
	}

	// Closed for good: a second request, even with wheel empty again, runs nothing.
	f.ran = nil
	f.request(t, "bob", f.hash, f.token)
	if err := f.helper().Apply(context.Background()); !errors.Is(err, ErrHostAdminRefused) || len(f.ran) != 0 {
		t.Fatalf("after closing: %v, ran %+v", err, f.ran)
	}
}

// Any account in wheel (a seed, Anaconda's spoke, an administrator's own) refuses the helper.
func TestHostAdmin_RefusesWhileWheelHasAMember(t *testing.T) {
	f := newHostAdminFixture(t, "seeded")
	f.request(t, "ana", f.hash, f.token)
	if err := f.helper().Apply(context.Background()); !errors.Is(err, ErrHostAdminRefused) {
		t.Fatalf("with a wheel member: %v", err)
	}
	if len(f.ran) != 0 || f.closed() {
		t.Fatalf("ran %+v, closed %v", f.ran, f.closed())
	}
	if _, err := os.Lstat(f.requestPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused request was left to start the helper again")
	}
}

// An account with wheel as its primary group is already an administrator, even when wheel's
// member list is empty. The helper must refuse to create a second administrator.
func TestHostAdmin_RefusesWhileAnAccountHasWheelAsItsPrimaryGroup(t *testing.T) {
	f := newHostAdminFixture(t, "")
	passwd, err := os.ReadFile(f.host.path("/etc/passwd"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.host.path("/etc/passwd"), append(passwd, "alice:x:1000:10::/home/alice:/bin/bash\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	f.request(t, "ana", f.hash, f.token)
	if err := f.helper().Apply(context.Background()); !errors.Is(err, ErrHostAdminRefused) {
		t.Fatalf("with alice in wheel by her primary group: %v", err)
	}
	if len(f.ran) != 0 || f.closed() {
		t.Fatalf("ran %+v, closed %v", f.ran, f.closed())
	}
}

// The helper checks the gate itself, from root's files: an engine that skipped a check gets nothing.
func TestHostAdmin_RefusesWhatTheEngineShouldHaveRefused(t *testing.T) {
	cases := map[string]func(*testing.T, *hostAdminFixture){
		"wrong token": func(t *testing.T, f *hostAdminFixture) { f.request(t, "ana", f.hash, f.token+"x") },
		"no token":    func(t *testing.T, f *hostAdminFixture) { f.request(t, "ana", f.hash, "") },
		"used token": func(t *testing.T, f *hostAdminFixture) {
			_ = os.Remove(f.host.path(filepath.Join(ProductDataDir, "setup.token")))
			f.request(t, "ana", f.hash, f.token)
		},
		"system name":     func(t *testing.T, f *hostAdminFixture) { f.request(t, "root", f.hash, f.token) },
		"existing name":   func(t *testing.T, f *hostAdminFixture) { f.request(t, "olivares", f.hash, f.token) },
		"existing group":  func(t *testing.T, f *hostAdminFixture) { f.request(t, "wheel", f.hash, f.token) },
		"plaintext":       func(t *testing.T, f *hostAdminFixture) { f.request(t, "ana", "pw-"+strings.Repeat("x", 20), f.token) },
		"locked password": func(t *testing.T, f *hostAdminFixture) { f.request(t, "ana", "!!", f.token) },
		"two lines": func(t *testing.T, f *hostAdminFixture) {
			f.request(t, "ana", f.hash+"\nroot:"+f.hash, f.token)
		},
		"unknown field": func(t *testing.T, f *hostAdminFixture) {
			_ = os.WriteFile(f.requestPath(), []byte(`{"account":"ana","password_hash":"`+f.hash+`","setup_token":"`+f.token+`","groups":"root"}`), 0o600)
		},
		"not the product account's file": func(t *testing.T, f *hostAdminFixture) {
			_ = os.WriteFile(f.host.path("/etc/passwd"), []byte("olivares:x:4242:4242::/var/lib/olivares:/sbin/nologin\n"), 0o600)
			f.request(t, "ana", f.hash, f.token)
		},
		"a link": func(t *testing.T, f *hostAdminFixture) {
			other := filepath.Join(f.host.Root, "elsewhere")
			data, _ := json.Marshal(map[string]string{"account": "ana", "password_hash": f.hash, "setup_token": f.token})
			_ = os.WriteFile(other, data, 0o600)
			_ = os.Symlink(other, f.requestPath())
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHostAdminFixture(t, "")
			setup(t, f)
			if err := f.helper().Apply(context.Background()); !errors.Is(err, ErrHostAdminRefused) {
				t.Fatalf("Apply: %v, want a refusal", err)
			}
			if len(f.ran) != 0 || f.closed() {
				t.Fatalf("ran %+v, closed %v", f.ran, f.closed())
			}
		})
	}
}

// A failed chpasswd takes the account back and leaves the path open, so the first run can try again.
func TestHostAdmin_AFailedPasswordTakesTheAccountBack(t *testing.T) {
	f := newHostAdminFixture(t, "")
	f.failPath = "/usr/sbin/chpasswd"
	f.request(t, "ana", f.hash, f.token)
	if err := f.helper().Apply(context.Background()); err == nil {
		t.Fatal("a failed chpasswd was reported as done")
	}
	if len(f.ran) != 3 || f.ran[2].path != "/usr/sbin/userdel" || strings.Join(f.ran[2].args, " ") != "--remove -- ana" {
		t.Fatalf("ran %+v, want useradd, chpasswd, userdel", f.ran)
	}
	if f.closed() {
		t.Fatal("the path closed although no usable account exists")
	}
}

// The helper's own proof that the person was at the console is root's delivered token, the file
// first boot made: regular, 0600, one link, and owned by the account the helper runs as (root). A
// token others can read proves nothing, a link may lead to a file someone else wrote, and a token
// another account owns (the product's) is one the engine could read: the helper refuses each before
// it runs anything, whatever the engine checked.
func TestHostAdmin_RefusesUnlessTheDeliveredTokenIsARegular0600File(t *testing.T) {
	cases := map[string]func(*testing.T, *hostAdminFixture){
		"readable by others": func(t *testing.T, f *hostAdminFixture) {
			if err := os.Chmod(f.host.path(filepath.Join(StateDir, setupTokenDeliveryFile)), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"readable by its group": func(t *testing.T, f *hostAdminFixture) {
			if err := os.Chmod(f.host.path(filepath.Join(StateDir, setupTokenDeliveryFile)), 0o640); err != nil {
				t.Fatal(err)
			}
		},
		"a link": func(t *testing.T, f *hostAdminFixture) {
			delivered := f.host.path(filepath.Join(StateDir, setupTokenDeliveryFile))
			other := filepath.Join(f.host.Root, "elsewhere")
			if err := os.WriteFile(other, []byte(f.token+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(delivered); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(other, delivered); err != nil {
				t.Fatal(err)
			}
		},
		"a hard link": func(t *testing.T, f *hostAdminFixture) {
			delivered := f.host.path(filepath.Join(StateDir, setupTokenDeliveryFile))
			if err := os.Link(delivered, filepath.Join(f.host.Root, "elsewhere")); err != nil {
				t.Fatal(err)
			}
		},
		"another account's": func(t *testing.T, f *hostAdminFixture) {
			// Only root can give a file to another account; elsewhere this case cannot be built.
			if os.Geteuid() != 0 {
				t.Skip("making a file another account owns needs root")
			}
			if err := os.Chown(f.host.path(filepath.Join(StateDir, setupTokenDeliveryFile)), 65534, 65534); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newHostAdminFixture(t, "")
			setup(t, f)
			f.request(t, "ana", f.hash, f.token)
			if err := f.helper().Apply(context.Background()); !errors.Is(err, ErrHostAdminRefused) {
				t.Fatalf("Apply: %v, want a refusal", err)
			}
			if len(f.ran) != 0 || f.closed() {
				t.Fatalf("ran %+v, closed %v", f.ran, f.closed())
			}
		})
	}
}

// A SIGTERM or SIGINT the helper receives cancels its context (main.go). Once useradd has made the
// account, the run must still end with a password and the path closed, never with an account in
// wheel nobody can sign in to: such an account would keep wheel non-empty and refuse the first run
// for good. A cancel before the gate opens runs nothing.
//
// This covers the helper's own reaction only: that exec.CommandContext no longer kills useradd or
// chpasswd on the cancel. That systemd's stop signal reaches the helper alone, and never useradd or
// chpasswd directly, is the unit's KillMode=mixed (TestHostAdminUnit_AStopSignalsOnlyTheHelper).
// Neither covers a SIGKILL: systemd's after TimeoutStopSec, or one sent by hand.
func TestHostAdmin_ACancelNeverLeavesAHalfCreatedAccount(t *testing.T) {
	t.Run("cancel during useradd", func(t *testing.T) {
		f := newHostAdminFixture(t, "")
		f.request(t, "ana", f.hash, f.token)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		var ran []string
		h := HostAdmin{Host: f.host, Run: stoppableRun(&ran, func(path string) {
			if path == "/usr/sbin/useradd" {
				stop() // the helper's context is cancelled while useradd makes the account
			}
		})}
		err := h.Apply(ctx)
		if strings.Join(ran, " ") != "/usr/sbin/useradd /usr/sbin/chpasswd" || !f.closed() || err != nil {
			t.Fatalf("Apply: %v, ran %v, closed %v: the account was left without a password or the path open", err, ran, f.closed())
		}
	})
	t.Run("cancel before the gate", func(t *testing.T) {
		f := newHostAdminFixture(t, "")
		f.request(t, "ana", f.hash, f.token)
		ctx, stop := context.WithCancel(context.Background())
		stop()
		var ran []string
		if err := (HostAdmin{Host: f.host, Run: stoppableRun(&ran, nil)}).Apply(ctx); err == nil {
			t.Fatal("a cancelled run was reported as done")
		}
		if len(ran) != 0 || f.closed() {
			t.Fatalf("ran %v, closed %v", ran, f.closed())
		}
		if _, err := os.Lstat(f.requestPath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a cancelled run left the request to start the helper again")
		}
	})
}

// stoppableRun runs nothing once ctx is done, as exec.CommandContext starts no program then; it
// records each program it runs and calls after(path) once the program has run.
func stoppableRun(ran *[]string, after func(path string)) HostAdminRun {
	return func(ctx context.Context, path string, _ []string, _ []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		*ran = append(*ran, path)
		if after != nil {
			after(path)
		}
		return nil
	}
}

// systemd's default KillMode=control-group sends the stop signal of a stop job, or of the
// TimeoutStartSec= expiry, to every process of the unit: useradd or chpasswd would die mid-create,
// before the helper could finish or take the account back. KillMode=mixed sends that SIGTERM to the
// helper alone, which finishes the account tools once the gate holds; the SIGKILL to the whole unit
// after TimeoutStopSec= still bounds the run, so it must stay on.
func TestHostAdminUnit_AStopSignalsOnlyTheHelper(t *testing.T) {
	unit, _ := readUnit(t, "appliance/layer/base/units/olivares-host-admin.service")
	if got, _ := unit.last("KillMode"); got != "mixed" {
		t.Fatalf("KillMode=%q, want mixed: a stop would signal useradd and chpasswd directly", got)
	}
	if got, ok := unit.last("KillSignal"); ok && got != "SIGTERM" {
		t.Fatalf("KillSignal=%q: the helper defers only SIGTERM and SIGINT", got)
	}
	if got, ok := unit.last("SendSIGKILL"); ok && got != "yes" {
		t.Fatalf("SendSIGKILL=%q: nothing would bound a run that never ends", got)
	}
}
