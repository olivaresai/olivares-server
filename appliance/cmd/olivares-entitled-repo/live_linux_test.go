// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/appliance/layer/entitled"
	"github.com/olivaresai/olivares/core/license/activation"
	"github.com/olivaresai/olivares/core/license/dnfrefresh"
)

func stagePinnedRepositories(t *testing.T) (repoDir, keyFile string) {
	t.Helper()
	releaseAsc, err := os.ReadFile(filepath.Join("..", "..", "images", "kiwi", "channel-keys", "release.asc"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	repoDir = filepath.Join(dir, "yum.repos.d")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyFile = filepath.Join(dir, "RPM-GPG-KEY-olivares-package-repository")
	if err := os.WriteFile(keyFile, releaseAsc, 0o644); err != nil {
		t.Fatal(err)
	}
	inv := invocation
	issued := dnfrefresh.Issued(invocation, &inv, dnfrefresh.Answer{
		Class: "current", Set: "biz", Suites: []string{"entitled-security", "entitled-stable"},
		Context: ctxID, Credential: credential, Exp: now.Add(24 * time.Hour).Unix(),
	}, now)
	entitledContent, err := entitled.Render("https://licenses.olivares.ai", issued, now)
	if err != nil {
		t.Fatal(err)
	}
	entitledContent = []byte(strings.ReplaceAll(string(entitledContent),
		"gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository",
		"gpgkey=file://"+keyFile))
	if err := os.WriteFile(filepath.Join(repoDir, entitled.RepoFile), entitledContent, 0o600); err != nil {
		t.Fatal(err)
	}
	publicContent := "[olivares]\nname=Olivares AI Server stable\nbaseurl=https://packages.olivares.ai/stable/rpm/x86_64\nenabled=0\nskip_if_unavailable=1\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file://" + keyFile + "\nmetadata_expire=0\ntype=rpm-md\n"
	if err := os.WriteFile(filepath.Join(repoDir, entitled.PublicRepoFile), []byte(publicContent), 0o644); err != nil {
		t.Fatal(err)
	}
	prevDir, prevKey := repoDirPath, repoKeyPath
	repoDirPath, repoKeyPath = repoDir, keyFile
	t.Cleanup(func() {
		repoDirPath, repoKeyPath = prevDir, prevKey
	})
	return repoDir, keyFile
}

// stub installs a shell script as the host tool *target, which records its arguments, one line per call, in the log
// returned, and runs body. The tool runs with the fixed environment of hostCommand, so everything it needs is in its text.
func stub(t *testing.T, target *string, body string) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls")
	path := filepath.Join(dir, "tool")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + log + "\n" + body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	previous := *target
	*target = path
	t.Cleanup(func() { *target = previous })
	return log
}

func calls(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestInstalledReadsRpmsExitStatusAndNothingElse(t *testing.T) {
	cases := []struct {
		body    string
		want    bool
		wantErr bool
	}{
		{"exit 0", true, false},
		{"exit 1", false, false},
		{"exit 2", false, true},
		{"exit 127", false, true},
	}
	for _, tc := range cases {
		log := stub(t, &rpmPath, tc.body)
		got, err := installed(context.Background(), "olivares-business")
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: installed = %v, %v; want %v, error %v", tc.body, got, err, tc.want, tc.wantErr)
		}
		// The package name only: rpm -q does not match what a package provides, and the answer is rpm's exit status.
		if c := calls(t, log); len(c) != 1 || c[0] != "-q --quiet olivares-business" {
			t.Errorf("rpm was run as %q", c)
		}
	}
	rpmPath = filepath.Join(t.TempDir(), "missing")
	if got, err := installed(context.Background(), "olivares"); got || err == nil {
		t.Errorf("a missing rpm read as %v, %v: it must be an error, not 'not installed'", got, err)
	}
}

func TestProductActiveStateReadsTheUnitsRuntimeState(t *testing.T) {
	cases := []struct {
		body string
		want string
	}{
		{"echo active; exit 0", "active"},
		{"echo reloading; exit 0", "reloading"},
		{"echo activating; exit 3", "activating"},
		{"echo inactive; exit 3", "inactive"},
		{"echo failed; exit 3", "failed"},
		{"echo deactivating; exit 3", "deactivating"},
	}
	for _, tc := range cases {
		log := stub(t, &systemctlPath, tc.body)
		got, err := productActiveState(context.Background())
		if err != nil || got != tc.want {
			t.Errorf("%s: productActiveState = %q, %v; want %q", tc.body, got, err, tc.want)
		}
		if c := calls(t, log); len(c) != 1 || c[0] != "is-active olivares.service" {
			t.Errorf("systemctl was run as %q", c)
		}
	}
	// What is not a state systemd defines, an inconsistent exit code, or no answer at all, is an error.
	for _, bad := range []string{"echo maybe; exit 0", "echo active; exit 3", "echo inactive; exit 2", "exit 1"} {
		stub(t, &systemctlPath, bad)
		if got, err := productActiveState(context.Background()); err == nil {
			t.Errorf("%s: read as %q, nil; want error", bad, got)
		}
	}
	systemctlPath = filepath.Join(t.TempDir(), "missing")
	if got, err := productActiveState(context.Background()); err == nil {
		t.Errorf("a missing systemctl read as %q, nil", got)
	}
}

func TestDnfSwapIsOneTransactionAndTakesCommunityFromThePublicRepositoryAlone(t *testing.T) {
	_, keyFile := stagePinnedRepositories(t)
	stub(t, &rpmPath, "echo 1.0.2; exit 0")
	common := "--assumeyes --setopt=install_weak_deps=False --setopt=clean_requirements_on_remove=False"
	for _, tc := range []struct {
		swap entitled.Swap
		want string
	}{
		// Business comes from the entitled repository, which its own file enables; the public repository, which a
		// licensed host on Community keeps on until this swap has succeeded, is not asked.
		{entitled.Swap{From: "olivares", To: "olivares-business"}, common + " --disablerepo=olivares swap olivares olivares-business >= 1.0.2"},
		// Community comes from the public repository, which the image ships disabled; the entitled repositories, whose
		// credential has expired without a licence to renew it, are not asked. Both ways the version floor ensures dnf
		// never installs a release older than the running one.
		{entitled.Swap{From: "olivares-business", To: "olivares"}, common + " --disablerepo=olivares-entitled-* --enablerepo=olivares swap olivares-business olivares >= 1.0.2"},
	} {
		log := stub(t, &dnfPath, "exit 0")
		if err := dnfSwap(context.Background(), tc.swap); err != nil {
			t.Fatal(err)
		}
		if c := calls(t, log); len(c) != 1 || c[0] != tc.want {
			t.Errorf("dnf was run as %q, want %q", c, tc.want)
		}
	}
	stub(t, &dnfPath, "exit 1")
	if err := dnfSwap(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"}); err == nil {
		t.Error("a failed dnf was reported as success")
	}
	// An unpinned key is refused before dnf is invoked with --assumeyes.
	unpinned := armorPublicKey(syntheticOpenPGPPacket(openPGPTagPublicKey, []byte{4, 0, 0, 0, 1, 22, 1, 2, 3, 4}))
	if err := os.WriteFile(keyFile, unpinned, 0o644); err != nil {
		t.Fatal(err)
	}
	log := stub(t, &dnfPath, "exit 0")
	if err := dnfSwap(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"}); err == nil {
		t.Fatal("dnfSwap ran with an unpinned key")
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("dnf was invoked despite an unpinned key: %v", err)
	}
}

// The edition a swap installs is asked of the target repository after checking its pinned OpenPGP key:
// makecache refreshes and verifies the repository metadata without hanging on a key-import prompt (reporting any
// metadata or signature failure as an error), --cacheonly list --available then distinguishes offered (0) from
// absent (1), and an offered package is then the swap itself, resolved and answered no.
func TestDnfSwapOfferedAsksTheSwapsRepositoriesForTheTargetPackage(t *testing.T) {
	_, keyFile := stagePinnedRepositories(t)
	stub(t, &rpmPath, "echo 1.0.2; exit 0")
	for _, tc := range []struct {
		swap entitled.Swap
		want []string
	}{
		{
			entitled.Swap{From: "olivares", To: "olivares-business"},
			[]string{
				"--assumeyes --disablerepo=* --enablerepo=olivares-entitled-* --setopt=*.skip_if_unavailable=False makecache",
				"--cacheonly --disablerepo=* --enablerepo=olivares-entitled-* list --available olivares-business",
				`--cacheonly --disablerepo=* --enablerepo=olivares-entitled-* repoquery --available --quiet --latest-limit=1 --queryformat %{evr}\n --whatprovides olivares-business >= 1.0.2`,
				"--assumeyes --setopt=debuglevel=2 --setopt=errorlevel=3 --disablerepo=olivares makecache",
				"--assumeno --setopt=debuglevel=2 --setopt=errorlevel=3 --setopt=install_weak_deps=False --setopt=clean_requirements_on_remove=False --disablerepo=olivares swap olivares olivares-business >= 1.0.2",
			},
		},
		{
			entitled.Swap{From: "olivares-business", To: "olivares"},
			[]string{
				"--assumeyes --disablerepo=* --enablerepo=olivares --setopt=*.skip_if_unavailable=False makecache",
				"--cacheonly --disablerepo=* --enablerepo=olivares list --available olivares",
				`--cacheonly --disablerepo=* --enablerepo=olivares repoquery --available --quiet --latest-limit=1 --queryformat %{evr}\n --whatprovides olivares >= 1.0.2`,
				"--assumeyes --setopt=debuglevel=2 --setopt=errorlevel=3 --disablerepo=olivares-entitled-* --enablerepo=olivares makecache",
				"--assumeno --setopt=debuglevel=2 --setopt=errorlevel=3 --setopt=install_weak_deps=False --setopt=clean_requirements_on_remove=False --disablerepo=olivares-entitled-* --enablerepo=olivares swap olivares-business olivares >= 1.0.2",
			},
		},
	} {
		log := stub(t, &dnfPath, "case \"$*\" in --assumeno*) "+dnfResolves+" ;; *repoquery*) echo 1.0.2-1; exit 0 ;; *) exit 0 ;; esac")
		if offered, err := dnfSwapOffered(context.Background(), tc.swap); !offered || err != nil {
			t.Fatalf("offered %t, err %v, want offered", offered, err)
		}
		if c := calls(t, log); !slices.Equal(c, tc.want) {
			t.Errorf("dnf was run as %q, want %q", c, tc.want)
		}
	}

	// A metadata refresh or GPG signature failure (makecache exit 1) is an error, never "does not offer".
	stub(t, &dnfPath, "case \"$*\" in *makecache*) exit 1 ;; *) exit 0 ;; esac")
	if offered, err := dnfSwapOffered(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"}); offered || err == nil || !strings.Contains(err.Error(), "refresh the olivares-entitled-* repository metadata") {
		t.Fatalf("makecache failure: offered=%t, err=%v; want metadata error, not absent package", offered, err)
	}

	// Once metadata is verified, list --available exit 1 means the package is genuinely absent (no error), whereas exit 2/127 is an error;
	// neither asks dnf to resolve a swap.
	for code, wantErr := range map[string]bool{"1": false, "2": true, "127": true} {
		log := stub(t, &dnfPath, "case \"$*\" in *makecache*) exit 0 ;; --assumeno*) "+dnfResolves+" ;; *) exit "+code+" ;; esac")
		offered, err := dnfSwapOffered(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"})
		if offered || (err != nil) != wantErr {
			t.Errorf("list exit %s: offered %t, err %v", code, offered, err)
		}
		if c := calls(t, log); len(c) != 2 {
			t.Errorf("list exit %s: dnf was run as %q, want makecache and list only", code, c)
		}
	}

	// An unpinned key is refused before makecache runs with --assumeyes.
	unpinned := armorPublicKey(syntheticOpenPGPPacket(openPGPTagPublicKey, []byte{4, 0, 0, 0, 1, 22, 1, 2, 3, 4}))
	if err := os.WriteFile(keyFile, unpinned, 0o644); err != nil {
		t.Fatal(err)
	}
	log := stub(t, &dnfPath, "exit 0")
	if offered, err := dnfSwapOffered(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"}); offered || err == nil {
		t.Fatalf("unpinned key: offered=%t err=%v, want refusal", offered, err)
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("dnf was invoked despite an unpinned key: %v", err)
	}
}

// What dnf 4.20.0 (AlmaLinux 10.2, the pinned almalinux:10 image) printed, measured on throwaway packages: olivares and
// olivares-appliance-base 1.0.2 (which requires olivares >= 1.0.2) installed from the public repository, and the entitled
// repository offering olivares-business 1.0.2 (provides olivares = 1.0.2), only olivares-business 1.0.1 (provides
// olivares = 1.0.1), or answering nothing. Each is the shell body of a stubbed dnf: what it writes, and its exit status.
//
// dnfFirstBusiness is what the same dnf printed (stdout first, then stderr) on the real packages: olivares and
// olivares-appliance-base 1.0.2 installed, the layer built with its conflict with an olivares-business older than itself,
// and the channel holding only the first Business release, olivares-business 1.0.0-1, which provides olivares without a
// version. That provide satisfies the layer's olivares >= 1.0.2, so the conflict is what dnf refuses the swap on; the
// layer without it resolved the same swap and answered "Operation aborted.".
const (
	dnfListsBusiness100 = `printf 'Available Packages\nolivares-business.x86_64            1.0.0-1             olivares-entitled-stable\n'; exit 0`
	dnfListsBusiness101 = `printf 'Available Packages\nolivares-business.noarch            1.0.1-1             olivares-entitled-stable\n'; exit 0`
	dnfResolves         = `printf 'Dependencies resolved.\nInstalling:\n olivares-business    noarch    1.0.2-1    olivares-entitled-stable    6.1 k\nRemoving:\n olivares    noarch    1.0.2-1    @olivares    0\n'; printf 'Operation aborted.\n' >&2; exit 1`
	dnfOlderBusiness    = `printf "(try to add '--skip-broken' to skip uninstallable packages or '--nobest' to use not only best candidate packages)\n"; printf 'Error: \n Problem: package olivares-appliance-base-1.0.2-1.noarch from @System requires olivares >= 1.0.2, but none of the providers can be installed\n  - conflicting requests\n  - problem with installed package olivares-appliance-base-1.0.2-1.noarch\n' >&2; exit 1`
	dnfFirstBusiness    = `printf "olivares-entitled-stable                        1.6 MB/s | 1.6 kB     00:00    \n(try to add '--allowerasing' to command line to replace conflicting packages or '--skip-broken' to skip uninstallable packages or '--nobest' to use not only best candidate packages)\n"; printf 'Error: \n Problem: package olivares-appliance-base-1.0.2-1.x86_64 from @System conflicts with olivares-business < 1.0.2 provided by olivares-business-1.0.0-1.x86_64 from olivares-entitled-stable\n  - conflicting requests\n  - problem with installed package olivares-appliance-base-1.0.2-1.x86_64\n' >&2; exit 1`
	dnfUnreachable      = `printf "Errors during downloading metadata for repository 'olivares-entitled-stable':\n  - Curl error (7): Could not connect to server for http://127.0.0.1:9/ent/repodata/repomd.xml [Failed to connect to 127.0.0.1 port 9 after 0 ms: Could not connect to server]\nError: Failed to download metadata for repo 'olivares-entitled-stable': Cannot download repomd.xml: Cannot download repodata/repomd.xml: All mirrors were tried\n" >&2; exit 1`
)

// dnfQuiet starts the shell body of a dnf on a host whose dnf.conf hides dnf's errors (errorlevel=0): it says why it failed
// only when its command line sets the level.
const dnfQuiet = `case "$*" in *--setopt=errorlevel=3*) ;; *) exec 2>/dev/null ;; esac; `

// dnfAnswering stubs a host on Community 1.0.2 and its dnf: the channel's metadata refreshes, it lists olivares-business
// 1.0.1 (1.0.0 for the answer measured with that release), a release that meets the swap's floor is there, and the swap
// answered no runs dryRun. Any other call (the swap answered yes) succeeds and is recorded.
func dnfAnswering(t *testing.T, dryRun string) (log string) {
	t.Helper()
	stub(t, &rpmPath, "echo 1.0.2; exit 0")
	list := dnfListsBusiness101
	if dryRun == dnfFirstBusiness {
		list = dnfListsBusiness100
	}
	return stub(t, &dnfPath, "case \"$*\" in\n*makecache*) exit 0 ;;\n*\" list \"*) "+list+" ;;\n*repoquery*) echo 1.0.2-1; exit 0 ;;\n--assumeno*) "+dryRun+" ;;\n*) exit 0 ;;\nesac")
}

// A package that meets the swap's floor is a swap only when dnf resolves it: the two answers below were measured without
// the floor, on an older Business beside olivares-appliance-base 1.0.2. Nothing provides the olivares >= 1.0.2 it requires;
// or the first Business release provides olivares without a version, which the requirement accepts, and the layer
// conflicts with it. The answer is dnf's own resolution
// of the swap dnfSwap runs, answered no, and only its "Operation aborted." is a yes; a problem, a repository dnf cannot
// read, an empty transaction or a dnf that does not run at all is a no that names what is offered and what dnf said.
// The swap itself is never run.
func TestDnfSwapOfferedAsksDnfToResolveTheSwapAndRunsNothing(t *testing.T) {
	stagePinnedRepositories(t)
	dryRun := "--assumeno --setopt=debuglevel=2 --setopt=errorlevel=3 --setopt=install_weak_deps=False --setopt=clean_requirements_on_remove=False --disablerepo=olivares swap olivares olivares-business >= 1.0.2"
	for _, tc := range []struct {
		name, body string
		offered    bool
		says       []string
	}{
		{"the swap resolves", dnfResolves, true, nil},
		{"a requirement of the layer is not met", dnfOlderBusiness, false, []string{
			"the channel offers olivares-business.noarch 1.0.1-1 from olivares-entitled-stable",
			"requires olivares >= 1.0.2, but none of the providers can be installed",
			"the product is left as it is"}},
		{"the layer conflicts with the Business offered", dnfFirstBusiness, false, []string{
			"the channel offers olivares-business.x86_64 1.0.0-1 from olivares-entitled-stable",
			"conflicts with olivares-business < 1.0.2 provided by olivares-business-1.0.0-1.x86_64",
			"the product is left as it is"}},
		{"the repository cannot be read", dnfUnreachable, false, []string{
			"Failed to download metadata for repo 'olivares-entitled-stable'", "the product is left as it is"}},
		{"dnf has nothing to do", "echo 'Nothing to do.'; exit 0", false, []string{"no transaction to confirm"}},
		{"dnf does not run", "exit 127", false, []string{"exit status 127"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := dnfAnswering(t, tc.body)
			offered, err := dnfSwapOffered(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"})
			if offered != tc.offered || (err == nil) != tc.offered {
				t.Fatalf("offered %t, err %v; want offered %t", offered, err, tc.offered)
			}
			for _, want := range tc.says {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err %q does not say %q", err, want)
				}
			}
			c := calls(t, log)
			if len(c) != 5 || c[3] != "--assumeyes --setopt=debuglevel=2 --setopt=errorlevel=3 --disablerepo=olivares makecache" || c[4] != dryRun {
				t.Fatalf("dnf was run as %q, want makecache, list, the floor's query, makecache of the swap's repositories, then %q", c, dryRun)
			}
			for _, call := range c {
				if strings.HasPrefix(call, "--assumeyes") && strings.Contains(call, " swap ") {
					t.Fatalf("the swap was run: %q", call)
				}
			}
		})
	}
}

// dnfKeyDeclined is the shape of dnf 4's answer when it reads a repository whose metadata is signed (repo_gpgcheck=1)
// with a key it has not imported, and the import is answered no: the key's question, then the metadata it cannot verify.
// The stub dnf keeps the import in a file, as dnf keeps it in the repository's keyring: a run answered yes imports it.
const dnfKeyDeclined = `printf 'Importing GPG key 0x6E0E5B3A:\n Userid     : "Example Admin Repository"\n Fingerprint: 0000 1111 2222 3333 4444  5555 6666 7777 6E0E 5B3A\n From       : https://repo.example.test/key.asc\nIs this ok [y/N]: N\nDidn'"'"'t install any keys for repo example-admin\nError: Failed to download metadata for repo '"'"'example-admin'"'"': repomd.xml GPG signature verification error: Signing key not found\n' >&2; exit 1`

// A repository the administrator added, whose metadata key dnf has not imported yet, does not hold the swap back forever:
// before the dry run, dnf reads the swap's repositories answering yes, as the swap itself does, so the key is imported
// once and the dry run resolves the swap. A repository that cannot be read even so is named with dnf's words, and the
// swap is not made.
func TestDnfSwapOfferedImportsWhatTheSwapItselfWouldImport(t *testing.T) {
	stagePinnedRepositories(t)
	stub(t, &rpmPath, "echo 1.0.1; exit 0")
	imported := filepath.Join(t.TempDir(), "imported")
	log := stub(t, &dnfPath, "case \"$*\" in\n"+
		"*repoquery*) echo 1.0.1-1; exit 0 ;;\n"+
		"*disablerepo=\\** ) exit 0 ;;\n"+
		"*\" list \"*) "+dnfListsBusiness101+" ;;\n"+
		"--assumeyes*makecache) : > "+imported+"; exit 0 ;;\n"+
		"--assumeno*) if [ -e "+imported+" ]; then "+dnfResolves+"; else "+dnfKeyDeclined+"; fi ;;\n"+
		"*) exit 0 ;;\nesac")
	offered, err := dnfSwapOffered(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"})
	if !offered || err != nil {
		t.Fatalf("offered %t, err %v: a key the swap itself imports held the swap back (dnf ran %q)", offered, err, calls(t, log))
	}

	// A repository dnf cannot read even when answering yes: the swap is refused with dnf's answer, also on a host whose
	// dnf.conf hides it, and nothing is run after.
	log = stub(t, &dnfPath, "case \"$*\" in\n"+
		"*repoquery*) echo 1.0.1-1; exit 0 ;;\n"+
		"*disablerepo=\\** ) exit 0 ;;\n"+
		"*\" list \"*) "+dnfListsBusiness101+" ;;\n"+
		"--assumeyes*makecache) "+dnfQuiet+dnfKeyDeclined+" ;;\n"+
		"*) exit 0 ;;\nesac")
	offered, err = dnfSwapOffered(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"})
	if offered || err == nil {
		t.Fatalf("offered %t, err %v: want the refusal", offered, err)
	}
	for _, want := range []string{"dnf cannot read the repositories the swap of olivares for olivares-business reads",
		"Failed to download metadata for repo 'example-admin'", "the product is left as it is"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err %q does not say %q", err, want)
		}
	}
	for _, call := range calls(t, log) {
		if strings.HasPrefix(call, "--assumeno") || strings.Contains(call, " swap ") {
			t.Fatalf("dnf was asked about the swap after its repositories could not be read: %q", call)
		}
	}
}

// The edition step asks before it stops anything: when dnf does not resolve the swap with what the channel offers, or
// cannot be asked, the product keeps running, no restore point is taken, no package changes and neither repository
// file is touched, as when the channel does not offer Business yet; the timer's next run asks again.
func TestEditionStopsNothingWhenDnfDoesNotResolveTheSwap(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		swaps      bool
		deferred   bool // a designed refusal the next run asks again (exit 75); otherwise a failure (exit 1)
	}{
		{"the swap resolves", dnfResolves, true, false},
		{"a requirement of the layer is not met", dnfOlderBusiness, false, true},
		{"the layer conflicts with the Business offered", dnfFirstBusiness, false, true},
		{"the repository cannot be read", dnfUnreachable, false, false},
		{"dnf does not run", "exit 127", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repoDir, _ := stagePinnedRepositories(t)
			public := filepath.Join(repoDir, entitled.PublicRepoFile)
			off, err := os.ReadFile(public)
			if err != nil {
				t.Fatal(err)
			}
			// A licensed host still on Community keeps the public repository on.
			if err := os.WriteFile(public, []byte(strings.Replace(string(off), "enabled=0", "enabled=1", 1)), 0o644); err != nil {
				t.Fatal(err)
			}
			files := func() string {
				var all []string
				for _, name := range []string{entitled.PublicRepoFile, entitled.RepoFile} {
					data, err := os.ReadFile(filepath.Join(repoDir, name))
					if err != nil {
						t.Fatal(err)
					}
					all = append(all, string(data))
				}
				return strings.Join(all, "\n--\n")
			}
			before := files()
			h := newHost(t, "olivares", true, "")
			h.e.RepoDir = repoDir
			h.e.SwapOffered = dnfSwapOffered
			h.active, h.enabled = true, true
			dnfAnswering(t, tc.body)
			err = edition(context.Background(), h.e)
			swapped := slices.Contains(h.calls, "swap olivares olivares-business")
			if tc.swaps {
				if err != nil || !swapped || !slices.Contains(h.calls, "snapshot") {
					t.Fatalf("err %v, calls %q: a swap dnf resolves was not made", err, h.calls)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "the product is left as it is") {
				t.Fatalf("err = %v, want the refusal that leaves the product as it is", err)
			}
			if got := errors.Is(err, errDeferred); got != tc.deferred {
				t.Fatalf("err = %v: deferred %t, want %t", err, got, tc.deferred)
			}
			if swapped || slices.Contains(h.calls, "snapshot") {
				t.Fatalf("calls %q: a swap dnf does not resolve stopped the product or took a restore point", h.calls)
			}
			if !h.active || !h.enabled || !h.held["olivares"] || h.held["olivares-business"] {
				t.Fatalf("active %t, enabled %t, held %v: the host was changed", h.active, h.enabled, h.held)
			}
			if after := files(); after != before {
				t.Fatalf("a repository file was changed:\n%s\nwas\n%s", after, before)
			}
		})
	}
}

func TestDnfUpgradeAvailableVerifiesPinnedKeyAndNeverPrompts(t *testing.T) {
	_, keyFile := stagePinnedRepositories(t)
	for _, tc := range []struct {
		body    string
		want    bool
		wantErr bool
	}{
		{"exit 0", false, false},
		{"exit 100", true, false},
		{"exit 1", false, true},
	} {
		log := stub(t, &dnfPath, tc.body)
		got, err := dnfUpgradeAvailable(context.Background())
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Fatalf("%s: dnfUpgradeAvailable = %t, %v; want %t, err=%t", tc.body, got, err, tc.want, tc.wantErr)
		}
		if c := calls(t, log); len(c) != 1 || c[0] != "--assumeyes --setopt=olivares-entitled-*.skip_if_unavailable=False --refresh check-upgrade olivares*" {
			t.Fatalf("dnf was run as %q", c)
		}
	}
	unpinned := armorPublicKey(syntheticOpenPGPPacket(openPGPTagPublicKey, []byte{4, 0, 0, 0, 1, 22, 1, 2, 3, 4}))
	if err := os.WriteFile(keyFile, unpinned, 0o644); err != nil {
		t.Fatal(err)
	}
	log := stub(t, &dnfPath, "exit 100")
	if got, err := dnfUpgradeAvailable(context.Background()); got || err == nil {
		t.Fatalf("unpinned key: got=%t err=%v, want refusal", got, err)
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("dnf was invoked despite an unpinned key: %v", err)
	}
}

// A cancelled context asks dnf to stop with SIGTERM and waits for it; SIGKILL in the middle of a package transaction
// can leave the host with neither package or both.
func TestDnfSwapIsAskedToStopNotKilled(t *testing.T) {
	stagePinnedRepositories(t)
	dir := t.TempDir()
	started, marker := filepath.Join(dir, "started"), filepath.Join(dir, "term")
	stub(t, &rpmPath, "echo 1.0.2; exit 0")
	stub(t, &dnfPath, "trap 'echo term > "+marker+"; exit 143' TERM\n: > "+started+"\nwhile :; do sleep 0.05; done")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- dnfSwap(ctx, entitled.Swap{From: "olivares", To: "olivares-business"}) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the stub dnf never started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a cancelled swap was reported as success")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the swap did not end after the cancel")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("dnf was not sent SIGTERM: %v", err)
	}
}

func TestStartProductStartsTheProductsUnit(t *testing.T) {
	log := stub(t, &systemctlPath, "exit 0")
	if err := startProduct(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := calls(t, log); len(c) != 2 || c[0] != "reset-failed olivares.service" || c[1] != "start olivares.service" {
		t.Errorf("systemctl was run as %q", c)
	}
	stub(t, &systemctlPath, "exit 1")
	if err := startProduct(context.Background()); err == nil {
		t.Error("a failed start was reported as success")
	}
}

func TestProductEnabledStateProductUnitStateAndEnableProduct(t *testing.T) {
	for _, tc := range []struct {
		body string
		want string
	}{
		{"echo enabled; exit 0", "enabled"},
		{"echo disabled; exit 1", "disabled"},
		{"echo masked; exit 1", "masked"},
		{"echo masked-runtime; exit 1", "masked-runtime"},
		{"echo static; exit 0", "static"},
		{"echo enabled-runtime; exit 0", "enabled-runtime"},
	} {
		log := stub(t, &systemctlPath, tc.body)
		got, err := productEnabledState(context.Background())
		if err != nil || got != tc.want {
			t.Fatalf("%s: productEnabledState = %q, %v; want %q", tc.body, got, err, tc.want)
		}
		if c := calls(t, log); len(c) != 1 || c[0] != "is-enabled olivares.service" {
			t.Fatalf("systemctl was run as %q", c)
		}
	}
	for _, bad := range []string{"echo unknown; exit 0", "exit 2", "echo disabled; exit 2"} {
		stub(t, &systemctlPath, bad)
		if got, err := productEnabledState(context.Background()); err == nil {
			t.Fatalf("%s: productEnabledState = %q, nil; want error", bad, got)
		}
	}

	log := stub(t, &systemctlPath, "case \"$1\" in is-enabled) echo enabled; exit 0 ;; is-active) echo inactive; exit 3 ;; *) exit 2 ;; esac")
	state, err := productUnitState(context.Background())
	if err != nil || state != (entitled.UnitState{Enabled: "enabled", Active: "inactive"}) {
		t.Fatalf("productUnitState = %+v, %v; want enabled/inactive", state, err)
	}
	if c := calls(t, log); !slices.Equal(c, []string{"is-enabled olivares.service", "is-active olivares.service"}) {
		t.Fatalf("systemctl was run as %q", c)
	}

	log = stub(t, &systemctlPath, "exit 0")
	if err := enableProduct(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := calls(t, log); len(c) != 1 || c[0] != "enable olivares.service" {
		t.Fatalf("systemctl was run as %q", c)
	}
	stub(t, &systemctlPath, "exit 1")
	if err := enableProduct(context.Background()); err == nil {
		t.Fatal("a failed enable was reported as success")
	}
}

func TestLiveRollbackResetsFailedStartLimitBeforeStarting(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	snapsDir := filepath.Join(dir, "snapshots")
	reqPath := filepath.Join(dir, "upgrade-snapshot")
	digest := "0123456789abcdef0123456789abcdef"
	point := filepath.Join(snapsDir, digest)
	pkgDir := point + ".package"
	for _, d := range []string{dataDir, point, pkgDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(point, "sentinel"), []byte("restored"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "olivares-1.0.0.rpm"), []byte("rpm"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reqPath, []byte("upgrade-snapshot."+digest+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(dir, "unit-state")
	if err := os.WriteFile(stateFile, []byte("failed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resetFlag := filepath.Join(dir, "reset-done")
	log := stub(t, &systemctlPath, `
case "$1" in
  is-enabled) echo enabled; exit 0 ;;
  is-active)
    st=$(cat `+stateFile+`)
    echo "$st"
    if [ "$st" = "active" ]; then exit 0; fi
    exit 3 ;;
  reset-failed)
    touch `+resetFlag+`
    echo inactive > `+stateFile+`
    exit 0 ;;
  start)
    if [ ! -f `+resetFlag+` ]; then
      echo "Job for olivares.service failed because start of the service was attempted too often." >&2
      exit 1
    fi
    echo active > `+stateFile+`
    exit 0 ;;
  *) exit 2 ;;
esac`)

	vol := entitled.LiveDataVolume(func(_ context.Context, argv []string, _ int64) ([]byte, error) {
		if len(argv) >= 2 && filepath.Base(argv[0]) == "cp" {
			return nil, os.WriteFile(filepath.Join(dataDir, "sentinel"), []byte("restored"), 0o600)
		}
		return nil, nil
	})
	vol.DataDir = dataDir
	vol.SnapshotsDir = snapsDir
	vol.RequestPath = reqPath
	vol.UnitState = productUnitState
	vol.StopProduct = stopProduct
	vol.EnableProduct = enableProduct
	vol.StartProduct = startProduct
	vol.VerifyPackages = func(context.Context, []string) error { return nil }
	vol.InstallPackages = func(context.Context, []string) error { return nil }

	if err := vol.Rollback(context.Background()); err != nil {
		ran, _ := os.ReadFile(log)
		t.Fatalf("Rollback failed when unit hit start-limit: %v (systemctl calls: %q)", err, ran)
	}
	got := calls(t, log)
	resetIdx := slices.Index(got, "reset-failed olivares.service")
	startIdx := slices.Index(got, "start olivares.service")
	if resetIdx < 0 || startIdx < 0 || resetIdx > startIdx {
		t.Fatalf("expected reset-failed before start, got systemctl calls: %v", got)
	}
}

// The channel probe reads the entitled channel alone and required, after the pin check: a channel read is no error; one
// that answers 401 or 403 is errChannelRefused with dnf's words on one line; any other failure carries dnf's words and is
// not a refusal; a repository file that fails its pins is refused before dnf is run. A dnf.conf that hides dnf's errors
// changes none of it.
func TestDnfProbeChannelSaysWhatDnfSaid(t *testing.T) {
	const probe = "--assumeyes --setopt=debuglevel=2 --setopt=errorlevel=3 --disablerepo=* --enablerepo=olivares-entitled-* --setopt=*.skip_if_unavailable=False makecache"
	for _, tc := range []struct {
		name, body, want string
		refused, fails   bool
	}{
		{"read", "exit 0", "", false, false},
		{"refused", `printf 'Errors during downloading metadata for repository '"'"'olivares-entitled-stable'"'"':\n  - Status code: 403 for https://licenses.example.test/dnf/v1/ctx/x/entitled-stable/repodata/repomd.xml (IP: 192.0.2.1)\nError: Failed to download metadata for repo '"'"'olivares-entitled-stable'"'"'\n' >&2; exit 1`,
			"Status code: 403 for", true, true},
		{"unreachable", `printf 'Curl error (6): Could not resolve hostname\nError: Failed to download metadata for repo '"'"'olivares-entitled-stable'"'"'\n' >&2; exit 1`,
			"Could not resolve hostname", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stagePinnedRepositories(t)
			log := stub(t, &dnfPath, dnfQuiet+tc.body)
			err := dnfProbeChannel(context.Background())
			if (err != nil) != tc.fails || errors.Is(err, errChannelRefused) != tc.refused {
				t.Fatalf("err %v: want failure %t, refusal %t", err, tc.fails, tc.refused)
			}
			if err != nil && (!strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "\n")) {
				t.Errorf("err %q: want dnf's words %q on one line", err, tc.want)
			}
			if c := calls(t, log); len(c) != 1 || c[0] != probe {
				t.Errorf("dnf was run as %q, want %q", c, probe)
			}
		})
	}

	repoDir, _ := stagePinnedRepositories(t)
	if err := os.WriteFile(filepath.Join(repoDir, entitled.RepoFile), []byte("[olivares-entitled-stable]\nbaseurl=https://elsewhere.example.test/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := stub(t, &dnfPath, "exit 0")
	if err := dnfProbeChannel(context.Background()); !errors.Is(err, errChannelNotAsked) {
		t.Fatalf("err %v: want a repository file that fails its pins not asked", err)
	}
	if data, _ := os.ReadFile(log); len(data) != 0 {
		t.Fatalf("dnf was run on a repository file that fails its pins: %q", data)
	}

	stagePinnedRepositories(t)
	stub(t, &dnfPath, "exit 0")
	dnfPath = filepath.Join(t.TempDir(), "no-dnf")
	if err := dnfProbeChannel(context.Background()); !errors.Is(err, errChannelNotAsked) {
		t.Fatalf("err %v: want a dnf that cannot run not asked", err)
	}
}

// Version floor of both ways: never install a release older than the installed one, and wait for a newer one instead. A
// Server can hold a Community release newer than its base and than the licensed channel, which then resolves the swap to an
// older Business; dnf is not even asked, nor when the channel also names the release before its newest.
func TestDnfSwapOfferedRefusesAnOlderRelease(t *testing.T) {
	for _, tc := range []struct {
		swap    entitled.Swap
		listed  string
		says    string
		console string
	}{
		{entitled.Swap{From: "olivares-business", To: "olivares"}, `olivares.x86_64 1.0.2-1 olivares\n`,
			"the channel offers olivares.x86_64 1.0.2-1 from olivares, which is older than the installed olivares-business 1.0.3",
			"The channel offers olivares.x86_64 1.0.2-1 from olivares, older than the installed olivares-business 1.0.3. Nothing was changed."},
		{entitled.Swap{From: "olivares", To: "olivares-business"}, `olivares-business.x86_64 1.0.2-1 olivares-entitled-stable\n`,
			"the channel offers olivares-business.x86_64 1.0.2-1 from olivares-entitled-stable, which is older than the installed olivares 1.0.3",
			"The channel offers olivares-business.x86_64 1.0.2-1 from olivares-entitled-stable, older than the installed olivares 1.0.3. Nothing was changed."},
	} {
		t.Run(tc.swap.To, func(t *testing.T) {
			stagePinnedRepositories(t)
			stub(t, &rpmPath, "echo 1.0.3; exit 0")
			log := stub(t, &dnfPath, "case \"$*\" in\n"+
				"*makecache*) exit 0 ;;\n"+
				"*\" list \"*) printf 'Available Packages\\n"+tc.listed+"'; exit 0 ;;\n"+
				"*repoquery*) exit 0 ;;\n"+
				"--assumeno*) "+dnfResolves+" ;;\n"+
				"*) exit 0 ;;\nesac")
			offered, err := dnfSwapOffered(context.Background(), tc.swap)
			if offered || !errors.Is(err, errSwapNotResolved) {
				t.Fatalf("offered=%t err=%v, want the refusal that waits (calls: %q)", offered, err, calls(t, log))
			}
			if !strings.Contains(err.Error(), tc.says) || !strings.Contains(err.Error(), "the product is left as it is") {
				t.Fatalf("refusal %q does not say %q", err, tc.says)
			}
			// The console has words of its own for a release that is not published yet, and shows this sentence under them.
			if s := new(stopped); !errors.As(err, s) || s.code != activation.SwitchErrPaidPackageOlder || s.reason != tc.console {
				t.Fatalf("the console is told %q, %q; want %q, %q", s.code, s.reason, activation.SwitchErrPaidPackageOlder, tc.console)
			}
			for _, call := range calls(t, log) {
				if strings.Contains(call, " swap ") {
					t.Fatalf("dnf was asked to swap to an older release: %q", call)
				}
			}
		})
	}

	// A version that cannot be read is no floor: the swap is refused as a failure, not run without one.
	stagePinnedRepositories(t)
	stub(t, &rpmPath, "exit 1")
	log := stub(t, &dnfPath, "exit 0")
	if err := dnfSwap(context.Background(), entitled.Swap{From: "olivares", To: "olivares-business"}); err == nil {
		t.Fatal("the swap ran without the installed version")
	}
	if _, err := os.Stat(log); !os.IsNotExist(err) {
		t.Fatalf("dnf was run without a version floor: %v", err)
	}
}

func TestDnfSwapBackPassesVersionFloorToDnf(t *testing.T) {
	stagePinnedRepositories(t)
	stub(t, &rpmPath, "echo 1.0.2; exit 0")
	log := stub(t, &dnfPath, "exit 0")
	if err := dnfSwap(context.Background(), entitled.Swap{From: "olivares-business", To: "olivares"}); err != nil {
		t.Fatal(err)
	}
	want := "--assumeyes --setopt=install_weak_deps=False --setopt=clean_requirements_on_remove=False --disablerepo=olivares-entitled-* --enablerepo=olivares swap olivares-business olivares >= 1.0.2"
	if c := calls(t, log); len(c) != 1 || c[0] != want {
		t.Fatalf("dnf was run as %q, want %q", c, want)
	}
}

func TestDnfSwapToBusinessInAirgapDisablesAllOtherRepos(t *testing.T) {
	for _, via := range []string{"process_env", "env_file"} {
		t.Run(via, func(t *testing.T) {
			stagePinnedRepositories(t)
			oldEnvFile := envFilePath
			t.Cleanup(func() { envFilePath = oldEnvFile })
			if via == "process_env" {
				envFilePath = filepath.Join(t.TempDir(), "absent.env")
				t.Setenv("OLIVARES_AIRGAP", "1")
			} else {
				ef := filepath.Join(t.TempDir(), "olivares.env")
				if err := os.WriteFile(ef, []byte("OLIVARES_AIRGAP=1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				envFilePath = ef
				t.Setenv("OLIVARES_AIRGAP", "")
			}
			stub(t, &rpmPath, "echo 1.0.4; exit 0")
			log := stub(t, &dnfPath, "case \"$*\" in\n"+
				"*makecache*) exit 0 ;;\n"+
				"*\" list \"*) printf 'Available Packages\\nolivares-business.x86_64 1.0.4-1 olivares-entitled-business\\n'; exit 0 ;;\n"+
				"*repoquery*) echo 1.0.4-1; exit 0 ;;\n"+
				"--assumeno*) "+dnfResolves+" ;;\n"+
				"*) exit 0 ;;\nesac")
			swap := entitled.Swap{From: "olivares", To: "olivares-business"}
			offered, err := dnfSwapOffered(context.Background(), swap)
			if err != nil || !offered {
				t.Fatalf("dnfSwapOffered in air-gap: offered=%t err=%v", offered, err)
			}
			if err := dnfSwap(context.Background(), swap); err != nil {
				t.Fatalf("dnfSwap in air-gap: %v", err)
			}
			for _, call := range calls(t, log) {
				if !strings.Contains(call, "--disablerepo=* --enablerepo=olivares-entitled-*") {
					t.Errorf("air-gap dnf call must isolate to entitled repo only, got: %q", call)
				}
			}
		})
	}
}
