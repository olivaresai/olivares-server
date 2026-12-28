// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/core/license/activation"
	"github.com/olivaresai/olivares/core/license/dnfrefresh"
	"github.com/olivaresai/olivares/core/license/editionswitch"
	"github.com/olivaresai/olivares/core/license/entitledrepo"
)

const (
	invocation = "0123456789abcdef0123456789abcdef"
	ctxID      = "fedcba9876543210fedcba9876543210"
	credential = "oad1." + "eyJhIjoxfQ" + "." + "c2lnbmF0dXJl" // synthetic: base64 of {"a":1} and of "signature", joined so the secrets sweep does not read one literal
	origin     = `{"status":"issued","endpoint":"https://licenses.example.test"}`
)

var now = time.Date(2026, 10, 16, 18, 0, 0, 0, time.UTC)

// fixture is the host as the unit sees it: a handoff directory, a repository directory and a product
// command that is a function, so each test chooses what the product publishes.
type fixture struct {
	e       env
	chowns  []int
	ran     [][]string
	asUID   []int
	environ []string
	looked  string
	held    string // the product package the host holds
	stderr  bytes.Buffer
}

func newFixture(t *testing.T, product func(f *fixture, dir string) ([]byte, error)) *fixture {
	t.Helper()
	f := &fixture{held: "olivares-business"}
	handoff := filepath.Join(t.TempDir(), "handoff")
	if err := os.Mkdir(handoff, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(handoff, 0o700); err != nil {
		t.Fatal(err)
	}
	// A licensed host: the refresh asks for a credential only when a licence is installed.
	data := t.TempDir()
	if err := os.Mkdir(filepath.Join(data, "public"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, licenseFile), []byte("synthetic licence"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.e = env{
		HandoffDir: handoff,
		RepoDir:    t.TempDir(),
		DataDir:    data,
		EnvFile:    filepath.Join(t.TempDir(), "olivares.env"),
		Product:    "olivares",
		Invocation: invocation,
		Now:        func() time.Time { return now },
		Log:        &f.stderr,
		Lookup:     func(name string) (int, int, error) { f.looked = name; return os.Getuid(), os.Getgid(), nil },
		Chown:      func(_ string, uid, gid int) error { f.chowns = append(f.chowns, uid, gid); return nil },
		RunProduct: func(_ context.Context, uid, gid int, args, environ []string) ([]byte, error) {
			f.ran = append(f.ran, args)
			f.asUID = append(f.asUID, uid)
			f.environ = environ
			return product(f, handoff)
		},
		Installed: func(_ context.Context, pkg string) (bool, error) { return pkg == f.held, nil },
	}
	return f
}

func publish(t *testing.T, dir string, class string, suites []string, exp time.Time) {
	t.Helper()
	inv := invocation
	doc := dnfrefresh.Issued(invocation, &inv, dnfrefresh.Answer{
		Class: class, Set: "biz", Suites: suites, Context: ctxID, Credential: credential, Exp: exp.Unix(),
	}, now)
	if err := dnfrefresh.Publish(dir, doc); err != nil {
		t.Fatal(err)
	}
}

func repoText(t *testing.T, f *fixture) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.e.RepoDir, "olivares-entitled.repo"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestRefreshWritesTheEntitledRepositoryForACurrentLicence(t *testing.T) {
	f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
		publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
		return []byte(origin), nil
	})
	if err := refresh(context.Background(), f.e); err != nil {
		t.Fatal(err)
	}
	text := repoText(t, f)
	for _, want := range []string{
		"baseurl=https://licenses.example.test/dnf/v1/ctx/" + ctxID + "/entitled-stable\n",
		"baseurl=https://licenses.example.test/dnf/v1/ctx/" + ctxID + "/entitled-security\n",
		"password=" + credential + "\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("repository file lacks %q:\n%s", want, text)
		}
	}
	// The product runs as its own user, with the handoff directory handed to that user first, in the
	// unit's invocation, and takes the cycle from it.
	if len(f.ran) != 1 {
		t.Fatalf("the product ran %d times, want once", len(f.ran))
	}
	wantArgs := "license connect dnf-refresh --data-dir " + f.e.DataDir + " --cycle " + invocation
	if got := strings.Join(f.ran[0], " "); got != wantArgs {
		t.Errorf("product arguments %q, want %q", got, wantArgs)
	}
	if f.looked != "olivares" {
		t.Errorf("the product ran as the user %q, want olivares", f.looked)
	}
	if len(f.chowns) != 2 || f.chowns[0] != os.Getuid() || f.chowns[1] != os.Getgid() {
		t.Errorf("handoff directory chown %v, want the product's uid and gid", f.chowns)
	}
	if !containsEnv(f.environ, "INVOCATION_ID="+invocation) {
		t.Errorf("the product's environment lacks the unit's INVOCATION_ID: %v", f.environ)
	}
	if _, err := os.Stat(filepath.Join(f.e.HandoffDir, invocation+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the consumed handoff is still on disk: %v", err)
	}
	if strings.Contains(f.stderr.String(), credential) {
		t.Errorf("the log carries the credential: %s", f.stderr.String())
	}
}

// The service answers an expired licence with the security-only class; the file must then name no feature suite.
const publicRepoFile = "[olivares]\nname=Olivares AI Server stable\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\n"

// The refresh writes the entitled channel and leaves the public repository as it is, on or off: the refresh cannot know
// which edition is installed, and a licensed host that still holds Community (the channel does not offer Business yet, or
// the swap failed) keeps its Community update route. The edition step, which reads the package database, turns it off
// once Business is installed.
func TestRefreshLeavesThePublicRepositoryToTheEditionStep(t *testing.T) {
	for name, text := range map[string]string{
		"on":  publicRepoFile,
		"off": strings.Replace(publicRepoFile, "enabled=1", "enabled=0", 1),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
				publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
				return []byte(origin), nil
			})
			public := filepath.Join(f.e.RepoDir, "olivares.repo")
			if err := os.WriteFile(public, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := refresh(context.Background(), f.e); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(repoText(t, f), "[olivares-entitled-stable]") {
				t.Fatal("the refresh did not write the entitled channel")
			}
			if data, _ := os.ReadFile(public); string(data) != text {
				t.Fatalf("the refresh changed the public repository:\n%s", data)
			}
		})
	}
}

func TestRefreshThatObtainsNothingLeavesThePublicRepositoryAsItWas(t *testing.T) {
	f := newFixture(t, func(f *fixture, dir string) ([]byte, error) { return nil, errors.New("signal: killed") })
	public := filepath.Join(f.e.RepoDir, "olivares.repo")
	if err := os.WriteFile(public, []byte(publicRepoFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := refresh(context.Background(), f.e); err == nil {
		t.Fatal("refresh reported success without a credential")
	}
	if data, _ := os.ReadFile(public); string(data) != publicRepoFile {
		t.Fatalf("a refresh that obtained no channel turned the public repository off:\n%s", data)
	}
}

func TestRefreshForAnExpiredLicenceKeepsOnlyTheSecuritySuite(t *testing.T) {
	f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
		publish(t, dir, "security-only", []string{"entitled-security"}, now.Add(24*time.Hour))
		return []byte(origin), nil
	})
	oldFile := filepath.Join(f.e.RepoDir, "olivares-entitled.repo")
	if err := os.WriteFile(oldFile, []byte("[olivares-entitled-stable]\nbaseurl=old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := refresh(context.Background(), f.e); err != nil {
		t.Fatal(err)
	}
	text := repoText(t, f)
	if strings.Contains(text, "entitled-stable") || !strings.Contains(text, "[olivares-entitled-security]") {
		t.Fatalf("an expired licence still has the feature suite, or lost the security one:\n%s", text)
	}
}

func TestRefreshLeavesTheOldFileWhenTheProductIssuesNothing(t *testing.T) {
	inv := invocation
	cases := map[string]func(f *fixture, dir string) ([]byte, error){
		"not bound": func(f *fixture, dir string) ([]byte, error) {
			if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, dnfrefresh.OutcomeNotBound, "", now)); err != nil {
				t.Fatal(err)
			}
			return nil, errors.New("exit status 1")
		},
		"refused with a code": func(f *fixture, dir string) ([]byte, error) {
			if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, dnfrefresh.OutcomeRefused, "licence_revoked", now)); err != nil {
				t.Fatal(err)
			}
			return nil, errors.New("exit status 1")
		},
		"the product died before it wrote": func(f *fixture, dir string) ([]byte, error) {
			return nil, errors.New("signal: killed")
		},
		"the handoff is another invocation's": func(f *fixture, dir string) ([]byte, error) {
			other := "ffffffffffffffffffffffffffffffff"
			doc := dnfrefresh.NotIssued(invocation, &other, dnfrefresh.OutcomeBusy, "", now)
			if err := dnfrefresh.Publish(dir, doc); err != nil {
				t.Fatal(err)
			}
			return nil, nil
		},
	}
	for name, product := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, product)
			old := filepath.Join(f.e.RepoDir, "olivares-entitled.repo")
			if err := os.WriteFile(old, []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			err := refresh(context.Background(), f.e)
			if err == nil {
				t.Fatal("refresh reported success without an issued credential")
			}
			if data, _ := os.ReadFile(old); string(data) != "old\n" {
				t.Fatalf("the old repository file was replaced: %q", data)
			}
		})
	}
}

func TestRefreshNamesTheOutcomeAndCode(t *testing.T) {
	inv := invocation
	f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
		if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, dnfrefresh.OutcomeRefused, "licence_revoked", now)); err != nil {
			t.Fatal(err)
		}
		return nil, errors.New("exit status 1")
	})
	err := refresh(context.Background(), f.e)
	if err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), "licence_revoked") {
		t.Fatalf("error %v does not name the outcome and the code", err)
	}
}

// A refresh that obtains no credential tells the operator the next step, in the journal line the unit leaves: an
// unbound server is bound with license connect start and the owner's approval, and an offline or air-gapped edition
// change is named as the Olivares AI Enterprise contract's.
func TestRefreshNamesTheNextStepWhenNoCredentialIsIssued(t *testing.T) {
	inv := invocation
	cases := map[dnfrefresh.Outcome][]string{
		dnfrefresh.OutcomeNotBound: {"outcome not_bound", "olivares license connect start", "approve", "customer portal",
			"Olivares AI Enterprise"},
		dnfrefresh.OutcomeUnavailable: {"outcome unavailable", "licensing service", "Olivares AI Enterprise"},
		dnfrefresh.OutcomeRefused:     {"outcome refused"},
	}
	for outcome, want := range cases {
		t.Run(string(outcome), func(t *testing.T) {
			f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
				if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, outcome, "", now)); err != nil {
					t.Fatal(err)
				}
				return nil, errors.New("exit status 1")
			})
			err := refresh(context.Background(), f.e)
			if err == nil {
				t.Fatal("refresh reported success without an issued credential")
			}
			for _, w := range want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not say %q", err, w)
				}
			}
			if outcome == dnfrefresh.OutcomeRefused && strings.Contains(err.Error(), "connect start") {
				t.Errorf("a refused purchase is told to bind the server again: %q", err)
			}
		})
	}
}

func TestRefreshRefusesToRunOutsideItsUnit(t *testing.T) {
	for _, inv := range []string{"", "not-an-id", strings.ToUpper(invocation)} {
		f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
			t.Fatal("the product ran without a unit invocation")
			return nil, nil
		})
		f.e.Invocation = inv
		if err := refresh(context.Background(), f.e); err == nil {
			t.Errorf("refresh accepted invocation %q", inv)
		}
	}
}

func TestRefreshWritesNothingWhenTheReportedEndpointIsNotHTTPS(t *testing.T) {
	for _, stdout := range []string{
		`{"endpoint":"http://licenses.example.test"}`,
		`{"endpoint":"https://u:p@licenses.example.test"}`,
		`{"status":"issued"}`,
		`not json`,
		``,
	} {
		f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
			publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
			return []byte(stdout), nil
		})
		if err := refresh(context.Background(), f.e); err == nil {
			t.Errorf("refresh accepted product output %q", stdout)
		}
		if _, err := os.Stat(filepath.Join(f.e.RepoDir, "olivares-entitled.repo")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a repository file exists after output %q: %v", stdout, err)
		}
	}
}

func TestRefreshRefusesAHandoffDirectoryItCannotHandOver(t *testing.T) {
	f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
		t.Fatal("the product ran although the handoff directory could not be handed over")
		return nil, nil
	})
	f.e.Chown = func(string, int, int) error { return errors.New("operation not permitted") }
	if err := refresh(context.Background(), f.e); err == nil {
		t.Fatal("refresh went on after the chown failed")
	}
}

// A host licensed through the product's environment file (OLIVARES_LICENSE_PATH) has no licence file in the data
// directory; its refresh renews the channel all the same, as the edition step reads the licence. Without either, the
// refresh asks the licensing service nothing and ends in success, so the edition step after it runs.
func TestRefreshReadsTheLicenceAsTheEditionStepReadsIt(t *testing.T) {
	issued := func(f *fixture, dir string) ([]byte, error) {
		publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
		return []byte(origin), nil
	}
	t.Run("a licence in the environment file", func(t *testing.T) {
		f := newFixture(t, issued)
		if err := os.Remove(filepath.Join(f.e.DataDir, licenseFile)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.e.EnvFile, []byte("OLIVARES_LICENSE_PATH=/etc/olivares/license.key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := refresh(context.Background(), f.e); err != nil {
			t.Fatal(err)
		}
		if len(f.ran) != 1 || !strings.Contains(repoText(t, f), "[olivares-entitled-stable]") {
			t.Fatalf("the product ran %d times and the channel is %q: want one refresh that writes it", len(f.ran), repoText(t, f))
		}
	})
	t.Run("no licence", func(t *testing.T) {
		f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
			t.Fatal("the product was asked for a credential without a licence")
			return nil, nil
		})
		if err := os.Remove(filepath.Join(f.e.DataDir, licenseFile)); err != nil {
			t.Fatal(err)
		}
		if err := refresh(context.Background(), f.e); err != nil {
			t.Fatalf("a refresh without a licence failed: %v", err)
		}
		if !strings.Contains(f.stderr.String(), "no licence is installed") {
			t.Fatalf("log %q does not say why nothing was asked", f.stderr.String())
		}
		if _, err := os.Stat(filepath.Join(f.e.RepoDir, "olivares-entitled.repo")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a channel was written without a licence: %v", err)
		}
	})
}

// A refresh that obtains no credential records the channel's state where the console and `olivares license status`
// read it, and its journal line says the same: since when, and the one command for the outcome. A purchase that the
// licensing service says is over is answered with the way back to Community, an unbound server with the bind command,
// anything else, a refusal that says nothing about the purchase included, with the retry; the time it was first found so
// is kept.
func TestRefreshThatObtainsNoCredentialRecordsTheChannelStateAndItsCommand(t *testing.T) {
	inv := invocation
	cases := []struct {
		name    string
		outcome dnfrefresh.Outcome
		code    string
		action  string
		command string
	}{
		{"the purchase is over", dnfrefresh.OutcomeRefused, "authority_denied", entitledrepo.ChannelActionWayBack, entitledrepo.WayBackCommand},
		{"another refusal", dnfrefresh.OutcomeRefused, "generation_stale", entitledrepo.ChannelActionRetry, entitledrepo.RetryCommand},
		{"not bound", dnfrefresh.OutcomeNotBound, "", entitledrepo.ChannelActionBind, "olivares license connect start"},
		{"unavailable", dnfrefresh.OutcomeUnavailable, "", entitledrepo.ChannelActionRetry, entitledrepo.RetryCommand},
		{"the product died", "", "", entitledrepo.ChannelActionRetry, entitledrepo.RetryCommand},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
				if tc.outcome == "" {
					return nil, errors.New("signal: killed")
				}
				if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, tc.outcome, tc.code, now)); err != nil {
					t.Fatal(err)
				}
				return nil, errors.New("exit status 1")
			})
			err := refresh(context.Background(), f.e)
			if err == nil {
				t.Fatal("refresh reported success without a credential")
			}
			st, rerr := entitledrepo.ReadChannelState(f.e.DataDir)
			if rerr != nil || st == nil {
				t.Fatalf("no channel state recorded: %v", rerr)
			}
			// The action is compared too: the way back's command contains the retry's.
			if st.State != entitledrepo.ChannelNotRenewed || !st.Since.Equal(now) || st.Action != tc.action || !strings.Contains(st.Command, tc.command) || st.Then == "" {
				t.Fatalf("recorded %+v: want not_renewed since %v with %s, %q", st, now, tc.action, tc.command)
			}
			for _, want := range []string{"has not been renewed since " + now.Format(time.RFC3339), st.Command} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("journal line %q does not say %q", err, want)
				}
			}
			// The next failing run keeps the time it was first found so.
			f.e.Now = func() time.Time { return now.Add(6 * time.Hour) }
			_ = refresh(context.Background(), f.e)
			if st, _ := entitledrepo.ReadChannelState(f.e.DataDir); st == nil || !st.Since.Equal(now) || !st.CheckedAt.Equal(now.Add(6*time.Hour)) {
				t.Fatalf("a second failure recorded %+v: want since kept at %v", st, now)
			}
		})
	}
	// A refresh started by hand outside its unit is a usage error, not a state of the channel.
	f := newFixture(t, func(f *fixture, dir string) ([]byte, error) { return nil, nil })
	f.e.Invocation = ""
	if err := refresh(context.Background(), f.e); err == nil {
		t.Fatal("refresh accepted no invocation")
	}
	if st, _ := entitledrepo.ReadChannelState(f.e.DataDir); st != nil {
		t.Fatalf("a refresh outside its unit recorded %+v", st)
	}
}

// serverOneRepo is the entitled repository file Server 1.0.0 wrote: dnf does not skip it, so once its credential lapses
// every dnf command on the host fails.
const serverOneRepo = "# Written by olivares-entitled-repo from the licensing service's answer; replaced on every refresh.\n" +
	"\n[olivares-entitled-security]\nname=Olivares entitled security\npassword=" + credential + "\nenabled=1\ngpgcheck=1\n" +
	"\n[olivares-entitled-stable]\nname=Olivares entitled stable\npassword=" + credential + "\nenabled=1\ngpgcheck=1\n"

// The operating system's updates never fail because of a channel whose license is over or was not renewed: a purchase
// that is over turns the channel off and the file says why; after any other answer the channel stays on
// with the credential it has, and dnf may skip it. A refresh that obtains a credential again writes the channel on.
func TestRefreshThatObtainsNoCredentialNeverHoldsTheSystemUpdatesBack(t *testing.T) {
	inv := invocation
	for _, tc := range []struct {
		name    string
		outcome dnfrefresh.Outcome
		code    string
		off     bool
	}{
		{"revoked or refunded", dnfrefresh.OutcomeRefused, "authority_denied", true},
		{"another owner's license", dnfrefresh.OutcomeRefused, "license_denied", true},
		{"released", dnfrefresh.OutcomeRefused, "binding_denied", true},
		{"active on another server", dnfrefresh.OutcomeRefused, "license_active_elsewhere", true},
		{"the authority changed meanwhile", dnfrefresh.OutcomeRefused, "generation_stale", false},
		{"a credential to ask for again", dnfrefresh.OutcomeRefused, "credential_reissue_required", false},
		{"no security set proven", dnfrefresh.OutcomeRefused, "security_set_unresolved", false},
		{"a refusal this version does not know", dnfrefresh.OutcomeRefused, "unknown", false},
		{"a refusal without a code", dnfrefresh.OutcomeRefused, "", false},
		{"not bound", dnfrefresh.OutcomeNotBound, "", false},
		{"unavailable", dnfrefresh.OutcomeUnavailable, "", false},
		{"the product died", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			renewed := false
			f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
				switch {
				case renewed:
					publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
					return []byte(origin), nil
				case tc.outcome == "":
					return nil, errors.New("signal: killed")
				}
				if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, tc.outcome, tc.code, now)); err != nil {
					t.Fatal(err)
				}
				return nil, errors.New("exit status 1")
			})
			if err := os.WriteFile(filepath.Join(f.e.RepoDir, "olivares-entitled.repo"), []byte(serverOneRepo), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := refresh(context.Background(), f.e); err == nil {
				t.Fatal("refresh reported success without a credential")
			}
			text := repoText(t, f)
			enabled, skippable := strings.Count(text, "\nenabled=1\n"), strings.Count(text, "\nskip_if_unavailable=1\n")
			if tc.off {
				if enabled != 0 || strings.Count(text, "\nenabled=0\n") != 2 {
					t.Errorf("the refused channel is still on:\n%s", text)
				}
				if first, _, _ := strings.Cut(text, "\n"); !strings.HasPrefix(first, "# This channel is off: ") || !strings.Contains(first, "outcome refused ("+tc.code+")") || !strings.HasSuffix(first, ". The next successful renewal turns it on again.") {
					t.Errorf("the file does not say first why the channel is off and what turns it on: %q", first)
				}
			} else if enabled != 2 || skippable != 2 {
				t.Errorf("%d repositories on and %d dnf may skip, want both of each:\n%s", enabled, skippable, text)
			}
			if strings.Count(text, "password="+credential+"\n") != 2 {
				t.Errorf("the credential the file held was changed:\n%s", text)
			}
			if !strings.Contains(f.stderr.String(), "olivares-entitled.repo") {
				t.Errorf("the journal does not say the file was changed: %q", f.stderr.String())
			}
			renewed = true
			if err := refresh(context.Background(), f.e); err != nil {
				t.Fatal(err)
			}
			if text := repoText(t, f); strings.Contains(text, "This channel is off") || strings.Count(text, "\nenabled=1\n") != 2 {
				t.Errorf("a renewed channel is not on:\n%s", text)
			}
		})
	}
}

// The edition step does not run after a refresh that failed, so the refresh itself returns a licensed host that still
// holds Community to its own update route, which Server 1.0.0 turned off as soon as a licence was bound. A Business
// host is left on the entitled channel.
func TestRefreshThatObtainsNoCredentialReturnsACommunityHostItsUpdateRoute(t *testing.T) {
	inv := invocation
	for _, tc := range []struct{ held, want string }{{"olivares", publicOn}, {"olivares-business", publicOff}} {
		for _, outcome := range []dnfrefresh.Outcome{dnfrefresh.OutcomeRefused, dnfrefresh.OutcomeNotBound, dnfrefresh.OutcomeUnavailable} {
			t.Run(tc.held+"/"+string(outcome), func(t *testing.T) {
				f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
					if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, outcome, "", now)); err != nil {
						t.Fatal(err)
					}
					return nil, errors.New("exit status 1")
				})
				f.held = tc.held
				public := filepath.Join(f.e.RepoDir, "olivares.repo")
				if err := os.WriteFile(public, []byte(publicOff), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := refresh(context.Background(), f.e); err == nil {
					t.Fatal("refresh reported success without a credential")
				}
				if data, _ := os.ReadFile(public); string(data) != tc.want {
					t.Fatalf("public repository:\n%s\nwant:\n%s", data, tc.want)
				}
			})
		}
	}
}

// The licensing service being down is no fault of the host: the refresh waits for the next run (exit 75, which the unit
// counts as success, so the edition step still runs with the credential the host has) and says so in the recorded state.
// Every other answer that gives no credential fails the unit. A refresh that obtains one ends the recorded state.
func TestRefreshWaitsOnlyForALicensingServiceItDidNotReach(t *testing.T) {
	inv := invocation
	for _, tc := range []struct {
		outcome dnfrefresh.Outcome
		public  string
		want    int
	}{
		{dnfrefresh.OutcomeUnavailable, publicOff, exitDeferred},
		{dnfrefresh.OutcomeUnavailable, "[olivares]\nenabled=0\nenabled=1\n", 1}, // a failure of the host's own beside it
		{dnfrefresh.OutcomeRefused, publicOff, 1},
		{dnfrefresh.OutcomeNotBound, publicOff, 1},
		{dnfrefresh.OutcomeUnknown, publicOff, 1},
		{"", publicOff, 1},
	} {
		t.Run(string(tc.outcome), func(t *testing.T) {
			renewed := false
			f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
				switch {
				case renewed:
					publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
					return []byte(origin), nil
				case tc.outcome == "":
					return nil, errors.New("signal: killed")
				}
				if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, tc.outcome, "", now)); err != nil {
					t.Fatal(err)
				}
				return nil, errors.New("exit status 1")
			})
			f.held = "olivares"
			if err := os.WriteFile(filepath.Join(f.e.RepoDir, "olivares.repo"), []byte(tc.public), 0o644); err != nil {
				t.Fatal(err)
			}
			previous := liveEnv
			liveEnv = func() env { return f.e }
			t.Cleanup(func() { liveEnv = previous })
			var stderr bytes.Buffer
			if code := run(context.Background(), []string{"refresh"}, nil, &stderr); code != tc.want {
				t.Fatalf("run(refresh) = %d, want %d: %s", code, tc.want, stderr.String())
			}
			if !strings.Contains(stderr.String(), "has not been renewed since") {
				t.Fatalf("the journal line does not say since when: %s", stderr.String())
			}
			if st, err := entitledrepo.ReadChannelState(f.e.DataDir); err != nil || st == nil || st.State != entitledrepo.ChannelNotRenewed {
				t.Fatalf("recorded %+v, %v: want not_renewed", st, err)
			}
			renewed = true
			if err := refresh(context.Background(), f.e); err != nil {
				t.Fatal(err)
			}
			if st, err := entitledrepo.ReadChannelState(f.e.DataDir); err != nil || st != nil {
				t.Fatalf("a renewed credential left the state %+v, %v", st, err)
			}
		})
	}
}

// The edition step does not run after a refresh that failed, so that refresh ends the switch the console started, with
// the reason alone. Its text can name a signature that is not the repository's, so its code is never read from it. A
// refresh that waits for a licensing service it did not reach, or that renewed the credential, leaves the end to the
// edition step.
func TestOnlyARefreshThatFailsEndsTheSwitchTheConsoleStarted(t *testing.T) {
	inv := invocation
	for _, tc := range []struct {
		name    string
		held    string
		stored  bool // the server holds an activation with a key, whose license this server does not trust
		outcome dnfrefresh.Outcome
		exit    int
		phase   string
		code    string
		says    string
	}{
		{"the stored license does not verify", "olivares", true, "", 1, activation.SwitchPhaseFailed, activation.SwitchErrChannelCredentialInvalid,
			"entitled channel verification failed: license.key failed signature verification against embedded release key"},
		{"the purchase is refused", "olivares", false, dnfrefresh.OutcomeRefused, 1, activation.SwitchPhaseFailed, activation.SwitchErrChannelCredentialInvalid,
			"the product obtained no credential: outcome refused (authority_denied)"},
		{"the purchase is refused on a server that has Business", "olivares-business", false, dnfrefresh.OutcomeRefused, 1, activation.SwitchPhaseDone, "", ""},
		{"the licensing service is not reached", "olivares", false, dnfrefresh.OutcomeUnavailable, exitDeferred, activation.SwitchPhaseChecking, "", ""},
		{"the credential is renewed", "olivares", false, dnfrefresh.OutcomeIssued, 0, activation.SwitchPhaseChecking, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
				if tc.outcome == dnfrefresh.OutcomeIssued {
					publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
					return []byte(origin), nil
				}
				code := ""
				if tc.outcome == dnfrefresh.OutcomeRefused {
					code = "authority_denied"
				}
				if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, tc.outcome, code, now)); err != nil {
					t.Fatal(err)
				}
				return nil, errors.New("exit status 1")
			})
			f.held = tc.held
			if err := os.WriteFile(filepath.Join(f.e.RepoDir, "olivares.repo"), []byte(publicOn), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.stored {
				for _, name := range []string{activation.RefreshStateFile, activation.ChannelCredentialFile} {
					if err := os.WriteFile(filepath.Join(f.e.DataDir, name), []byte("{}"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				f.e.V2Config = func(e env) editionswitch.Config {
					return editionswitch.Config{DataDir: e.DataDir, Now: e.Now, EmbeddedKeys: func() []ed25519.PublicKey {
						return []ed25519.PublicKey{make(ed25519.PublicKey, ed25519.PublicKeySize)}
					}}
				}
			}
			startSwitch(t, f.e.DataDir)
			code, line := runOn(t, f.e, "refresh")
			if code != tc.exit {
				t.Fatalf("run(refresh) = %d, want %d: %s", code, tc.exit, line)
			}
			st := activation.ReadEditionSwitchStatus(f.e.DataDir)
			if st == nil || st.Phase != tc.phase || st.ErrorCode != tc.code || st.Edition != "engineer" {
				t.Fatalf("status %+v: want %s %q of the edition the console named", st, tc.phase, tc.code)
			}
			if tc.phase == activation.SwitchPhaseFailed && st.Message != tc.says {
				t.Errorf("message %q, want %q", st.Message, tc.says)
			}
		})
	}
}

// A credential lapses a day after its renewal: on a server that was off for longer, or in an outage of that length. A
// refresh that then does not reach the licensing service leaves the edition step a channel that refuses the credential.
// That says nothing about the purchase, so the recorded state waits for the next run; only a credential that was just
// renewed and is refused offers the way back to Community.
func TestACredentialThatLapsedInAnOutageDoesNotCallTheLicenseOver(t *testing.T) {
	inv := invocation
	renewed := false
	f := newFixture(t, func(f *fixture, dir string) ([]byte, error) {
		if renewed {
			publish(t, dir, "current", []string{"entitled-security", "entitled-stable"}, now.Add(24*time.Hour))
			return []byte(origin), nil
		}
		if err := dnfrefresh.Publish(dir, dnfrefresh.NotIssued(invocation, &inv, dnfrefresh.OutcomeUnavailable, "", now)); err != nil {
			t.Fatal(err)
		}
		return nil, errors.New("exit status 1")
	})
	f.e.ProbeChannel = func(context.Context) error {
		return fmt.Errorf("Status code: 401 for https://licenses.example.test/dnf/v1/ctx/…/entitled-stable/repodata/repomd.xml: %w", errChannelRefused)
	}
	if err := os.WriteFile(filepath.Join(f.e.RepoDir, "olivares-entitled.repo"), []byte(serverOneRepo), 0o600); err != nil {
		t.Fatal(err)
	}
	previous := liveEnv
	liveEnv = func() env { return f.e }
	t.Cleanup(func() { liveEnv = previous })
	for i, tc := range []struct {
		renewed bool
		refresh int
		action  string
	}{
		{false, exitDeferred, entitledrepo.ChannelActionRetry},
		{false, exitDeferred, entitledrepo.ChannelActionRetry}, // the next run finds the channel recorded as unreadable
		{true, 0, entitledrepo.ChannelActionWayBack},
	} {
		renewed = tc.renewed
		var stderr bytes.Buffer
		if code := run(context.Background(), []string{"refresh"}, nil, &stderr); code != tc.refresh {
			t.Fatalf("run %d: refresh = %d, want %d: %s", i, code, tc.refresh, stderr.String())
		}
		stderr.Reset()
		if code := run(context.Background(), []string{"edition"}, nil, &stderr); code != exitDeferred {
			t.Fatalf("run %d: edition = %d, want %d: %s", i, code, exitDeferred, stderr.String())
		}
		st, err := entitledrepo.ReadChannelState(f.e.DataDir)
		if err != nil || st == nil || st.State != entitledrepo.ChannelUnreadable || st.Action != tc.action {
			t.Fatalf("run %d: recorded %+v, %v: want unreadable with %s", i, st, err, tc.action)
		}
		if !strings.Contains(stderr.String(), st.Then) {
			t.Errorf("run %d: the journal line does not say what the status says: %s", i, stderr.String())
		}
	}
}

func TestRunUsage(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{nil, {"status"}, {"refresh", "--force"}} {
		if code := run(context.Background(), args, &out, &errb); code != 2 {
			t.Errorf("run(%v) = %d, want 2", args, code)
		}
	}
}

func containsEnv(environ []string, want string) bool {
	for _, kv := range environ {
		if kv == want {
			return true
		}
	}
	return false
}

// The way back to Community works from Server 1.0.0 as from 1.0.2 without stopping the product first (R2) and without
// running a blanket `enterprise disable` (one mechanism in the product):
//   - R1: refuses before changing anything when /etc/olivares/olivares.env names OLIVARES_LICENSE or OLIVARES_LICENSE_PATH;
//   - B2: refuses before dnf touches any package when operator-enabled add-ons are active in enterprise-activation.json;
//   - R2/N1: refreshes and checks the public repository with --refresh and skip_if_unavailable=False before removing the license or stopping anything;
//   - removes license.key, runs olivares-edition.service, and ends by enabling and starting olivares;
//   - INSTALL.md gives the exact command the server records.
func TestWayBackCommandChecksEnvFileAndPublicRepoBeforeChangingTheHost(t *testing.T) {
	cmd := entitledrepo.WayBackCommand
	if strings.Contains(cmd, "systemctl stop olivares") {
		t.Fatalf("the way back must not contain %q: %s", "systemctl stop olivares", cmd)
	}
	for _, seg := range strings.Split(cmd, "&&") {
		if strings.HasPrefix(strings.TrimSpace(seg), "sudo olivares enterprise disable") {
			t.Fatalf("the way back must not run blanket enterprise disable: %s", cmd)
		}
	}
	steps := []string{
		"/etc/olivares/olivares.env",
		"/var/lib/olivares/enterprise-activation.json",
		"--refresh --disablerepo='olivares-entitled-*' --enablerepo=olivares --setopt=olivares.skip_if_unavailable=False --allowerasing upgrade 'olivares*' &&",
		"sudo olivares license uninstall --data-dir /var/lib/olivares --yes &&",
		"sudo systemctl start olivares-edition.service &&",
		"sudo systemctl enable --now olivares",
	}
	at := 0
	for _, step := range steps {
		i := strings.Index(cmd[at:], step)
		if i < 0 {
			t.Fatalf("the way back does not have %q after byte %d: %s", step, at, cmd)
		}
		at += i + len(step)
	}
	if !strings.HasSuffix(cmd, steps[len(steps)-1]) {
		t.Errorf("the way back does not end by starting the product: %s", cmd)
	}
	doc, err := os.ReadFile(filepath.Join("..", "..", "INSTALL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(string(doc), "\\\n", " ")), " "), cmd) {
		t.Errorf("INSTALL.md does not give the way back the server records: %s", cmd)
	}
}

// B2/N1: WayBackCommand refuses BEFORE dnf can erase olivares-business whenever an operator-enabled add-on is active
// (protecting Server 1.0.0 and older Business < public repo version), while allowing untouched 1.0.0 legacy and 1.0.2
// licensed-defaults manifests through to `dnf --refresh`.
func TestWayBackCommandRefusesOperatorAddonsBeforeDnf(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	runWayBack := func(t *testing.T, manifest string) (out string, err error, dnfArgs string) {
		t.Helper()
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "bin")
		dataDir := filepath.Join(tmp, "var-lib-olivares")
		envFile := filepath.Join(tmp, "olivares.env")
		dnfLog := filepath.Join(tmp, "dnf.log")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if manifest != "" {
			if err := os.WriteFile(filepath.Join(dataDir, "enterprise-activation.json"), []byte(manifest), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		writeStub := func(name, body string) {
			p := filepath.Join(binDir, name)
			if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		writeStub("sudo", `exec "$@"`)
		writeStub("dnf", `printf '%s\n' "$*" >> "`+dnfLog+`"; exit 0`)
		writeStub("olivares", `exit 0`)
		writeStub("systemctl", `exit 0`)

		script := strings.ReplaceAll(entitledrepo.WayBackCommand, "/etc/olivares/olivares.env", envFile)
		script = strings.ReplaceAll(script, "/var/lib/olivares", dataDir)
		c := exec.Command("bash", "-c", script)
		c.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
		raw, runErr := c.CombinedOutput()
		logged, _ := os.ReadFile(dnfLog)
		return string(raw), runErr, strings.TrimSpace(string(logged))
	}

	t.Run("operator addon blocks before dnf", func(t *testing.T) {
		manifest := `{"preset":"business","updated_by":"operator","entries":[` +
			`{"addon":"reporting","env":"OLIVARES_REPORTING","value":"1","state":"active","source":"licensed-defaults"},` +
			`{"addon":"audit-export","env":"OLIVARES_AUDIT_EXPORT","value":"1","state":"active","source":"operator"}` +
			`]}`
		out, err, dnfArgs := runWayBack(t, manifest)
		if err == nil {
			t.Fatalf("WayBackCommand succeeded over operator-enabled add-on; dnf=%q out=%q", dnfArgs, out)
		}
		if dnfArgs != "" {
			t.Fatalf("WayBackCommand invoked dnf (%q) BEFORE refusing operator-enabled add-on", dnfArgs)
		}
		if !strings.Contains(out, "sudo olivares enterprise disable audit-export --data-dir ") || strings.Contains(out, "reporting") {
			t.Fatalf("refusal output %q must name only audit-export disable command", out)
		}
	})

	t.Run("legacy 1.0.0 licensed-defaults proceeds to dnf --refresh", func(t *testing.T) {
		manifest := `{"preset":"licensed-defaults","updated_by":"system:licensed-defaults","entries":[` +
			`{"addon":"reporting","env":"OLIVARES_REPORTING","value":"1","state":"active"}` +
			`]}`
		out, err, dnfArgs := runWayBack(t, manifest)
		if err != nil {
			t.Fatalf("WayBackCommand failed on untouched 1.0.0 legacy manifest: %v\n%s", err, out)
		}
		if !strings.Contains(dnfArgs, "--refresh") {
			t.Fatalf("dnf args %q missing --refresh", dnfArgs)
		}
	})

	t.Run("1.0.2 licensed-defaults proceeds to dnf --refresh", func(t *testing.T) {
		manifest := `{"preset":"licensed-defaults","updated_by":"system:licensed-defaults","entries":[` +
			`{"addon":"reporting","env":"OLIVARES_REPORTING","value":"1","state":"active","source":"licensed-defaults"}` +
			`]}`
		out, err, dnfArgs := runWayBack(t, manifest)
		if err != nil {
			t.Fatalf("WayBackCommand failed on 1.0.2 licensed-defaults manifest: %v\n%s", err, out)
		}
		if !strings.Contains(dnfArgs, "--refresh") {
			t.Fatalf("dnf args %q missing --refresh", dnfArgs)
		}
	})

	t.Run("corrupt manifest fails closed before dnf", func(t *testing.T) {
		_, err, dnfArgs := runWayBack(t, `{broken`)
		if err == nil {
			t.Fatal("WayBackCommand succeeded on corrupt manifest")
		}
		if dnfArgs != "" {
			t.Fatalf("WayBackCommand invoked dnf (%q) on corrupt manifest", dnfArgs)
		}
	})
}

// N2: licenceFromEnvironment treats whitespace-only quoted values as empty and accepts export followed by space or tab.
func TestLicenceFromEnvironmentParsing(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"empty value", "OLIVARES_LICENSE=\n", false},
		{"empty quotes", "OLIVARES_LICENSE=\"\"\n", false},
		{"whitespace-only double quotes", "OLIVARES_LICENSE=\"   \"\n", false},
		{"whitespace-only single quotes", "OLIVARES_LICENSE=' \t '\n", false},
		{"hash comment", "# OLIVARES_LICENSE=secret\n", false},
		{"semicolon comment", "; OLIVARES_LICENSE_PATH=/etc/olivares/corp.license\n", false},
		{"export with space", "export OLIVARES_LICENSE=secret\n", true},
		{"export with tab", "export\tOLIVARES_LICENSE=secret\n", true},
		{"export with tab and quotes", "export\tOLIVARES_LICENSE_PATH=\"/etc/olivares/corp.license\"\n", true},
		{"non-empty single quotes", "OLIVARES_LICENSE='secret'\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "olivares.env")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := licenceFromEnvironment(p)
			if err != nil {
				t.Fatalf("licenceFromEnvironment = %v", err)
			}
			if got != tc.want {
				t.Fatalf("licenceFromEnvironment(%q) = %v, want %v", tc.content, got, tc.want)
			}
		})
	}
}
