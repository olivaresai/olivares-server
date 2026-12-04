// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package base

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/olivaresai/olivares/appliance/answers"
)

// hostTools answers the one host command readiness runs: the product unit's state. First boot's
// observe paths run none; the service account comes from the host's files.
func hostTools(active string) func(context.Context, string, ...string) ([]byte, error) {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) == 2 && args[0] == "is-active" && args[1] == productUnit {
			return []byte(active + "\n"), nil
		}
		return nil, errors.New("unexpected command " + name)
	}
}

// noProgram is a Host.Run that records every program it was asked for and runs none.
type noProgram struct{ asked []string }

func (n *noProgram) run(_ context.Context, name string, args ...string) ([]byte, error) {
	n.asked = append(n.asked, strings.Join(append([]string{name}, args...), " "))
	return nil, errors.New("no program runs here: " + name)
}

// serviceAccount writes the host's /etc/passwd with the product's service account at uid.
func serviceAccount(t *testing.T, root string, uid int) {
	t.Helper()
	place(t, root, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"+
		productAccount+":x:"+strconv.Itoa(uid)+":"+strconv.Itoa(uid)+":Olivares AI:/var/lib/olivares:/usr/sbin/nologin\n")
}

func TestStorage_RecordsOnlyWhatItMeasured(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, ProductDataDir)
	if err := os.MkdirAll(data, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(data, 0o750); err != nil {
		t.Fatal(err)
	}
	serviceAccount(t, root, os.Getuid())
	storage := Storage{Host: Host{Root: root, Run: hostTools("inactive")}}
	effect, err := storage.Apply(context.Background(), Input{})
	if err != nil {
		t.Fatalf("a data directory private to the service account was refused: %v", err)
	}
	if strings.Contains(string(effect), "created") || !strings.Contains(string(effect), "readiness") {
		t.Fatalf("initialize-storage claims a store the product has not created: %q", effect)
	}
	if err := storage.Verify(context.Background(), Input{}, effect); err != nil {
		t.Fatalf("the recorded storage effect does not verify: %v", err)
	}
}

// The account comes from the /etc/passwd under the test's root, so this case reaches the effect
// whatever accounts the test host has: it can fail only on what the stage records.
func TestStorage_RecordsTheOwnerAndModeItMeasuredThroughThePasswdFile(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, ProductDataDir)
	if err := os.MkdirAll(data, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(data, 0o750); err != nil {
		t.Fatal(err)
	}
	uid := os.Getuid()
	serviceAccount(t, root, uid)
	effect, err := Storage{Host: Host{Root: root, Run: hostTools("inactive")}}.Apply(context.Background(), Input{})
	if err != nil {
		t.Fatalf("the lookup answered and the directory is private, yet the stage refused: %v", err)
	}
	for _, measured := range []string{"uid " + strconv.Itoa(uid), "mode 0750"} {
		if !strings.Contains(string(effect), measured) {
			t.Fatalf("initialize-storage does not record what it measured (%s): %q", measured, effect)
		}
	}
	if strings.Contains(string(effect), "created") {
		t.Fatalf("initialize-storage claims a store the product has not created: %q", effect)
	}
	serviceAccount(t, root, uid+1)
	if _, err := (Storage{Host: Host{Root: root, Run: hostTools("inactive")}}).Apply(context.Background(), Input{}); err == nil {
		t.Fatal("a data directory owned by another account than the looked-up one was accepted")
	}
}

// The service account resolves from files alone: the host's /etc/passwd, and only when the
// account is not there, a systemd userdb drop-in record named for it. No program runs.
func TestStorage_ResolvesTheServiceAccountFromThePasswdFileThenUserdbAndRunsNoProgram(t *testing.T) {
	uid := os.Getuid()
	passwd := func(name string, uid int) string {
		return "root:x:0:0:root:/root:/bin/bash\n" + name + ":x:" + strconv.Itoa(uid) + ":0::/var/lib/olivares:/usr/sbin/nologin\n"
	}
	record := func(name string, uid int) string {
		return `{"userName": "` + name + `", "uid": ` + strconv.Itoa(uid) + `, "disposition": "system"}` + "\n"
	}
	cases := []struct {
		name  string
		files map[string]string
		ok    bool
	}{
		{"in /etc/passwd", map[string]string{"etc/passwd": passwd(productAccount, uid)}, true},
		{"only in a userdb drop-in", map[string]string{"etc/passwd": passwd("root2", 1), "run/userdb/" + productAccount + ".user": record(productAccount, uid)}, true},
		{"/etc/passwd first: a userdb record for another uid is not read", map[string]string{
			"etc/passwd": passwd(productAccount, uid), "etc/userdb/" + productAccount + ".user": record(productAccount, uid+1)}, true},
		{"a longer name that begins with the account's", map[string]string{"etc/passwd": passwd(productAccount+"x", uid)}, false},
		{"a userdb record for another user under the account's name", map[string]string{
			"etc/passwd": passwd("root2", 1), "usr/lib/userdb/" + productAccount + ".user": record("someone", uid)}, false},
		{"in neither", map[string]string{"etc/passwd": passwd("root2", 1)}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			data := filepath.Join(root, ProductDataDir)
			if err := os.MkdirAll(data, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(data, 0o750); err != nil {
				t.Fatal(err)
			}
			for path, content := range tc.files {
				place(t, root, path, content)
			}
			programs := &noProgram{}
			effect, err := Storage{Host: Host{Root: root, Run: programs.run}}.Apply(context.Background(), Input{})
			if len(programs.asked) != 0 {
				t.Fatalf("resolving the service account ran %q", programs.asked)
			}
			switch {
			case tc.ok && (err != nil || !strings.Contains(string(effect), "uid "+strconv.Itoa(uid))):
				t.Fatalf("the account was not resolved to uid %d: %q %v", uid, effect, err)
			case !tc.ok && (err == nil || !strings.Contains(err.Error(), "the product service account is missing")):
				t.Fatalf("an unresolvable account was not refused as missing: %q %v", effect, err)
			}
		})
	}
}

// The product unit is Type=simple: systemd reports it active at fork, before the product has
// created its keys, store and certificate. Readiness waits for the product's own /readyz
// before judging those files.
func TestReadiness_WaitsForTheProductsOwnReadinessBeforeJudgingItsFiles(t *testing.T) {
	// Nothing may answer on the probed address, so the port must be free for the case to mean anything.
	_ = listenOnReadinessPort(t).Close()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ProductDataDir), 0o750); err != nil {
		t.Fatal(err)
	}
	files := []string{"tls.key", "audit-signing.key", "catalog-signing.key", "policy-signing.key", "olivares.db"}
	// A certificate the product would write, so the probe runs; nothing answers on its address.
	unanswered := httptest.NewTLSServer(http.NotFoundHandler())
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: unanswered.Certificate().Raw})
	unanswered.Close()
	created := make(chan struct{})
	go func() {
		defer close(created)
		time.Sleep(50 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(root, ProductDataDir, "tls.crt"), certificate, 0o644)
		for _, name := range files {
			_ = os.WriteFile(filepath.Join(root, ProductDataDir, name), []byte("instance\n"), 0o600)
		}
	}()
	readiness := ProductReadiness{Host: Host{Root: root, Run: hostTools("active")}, Poll: 10 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	got, err := readiness.Measure(ctx, Input{})
	<-created
	if err != nil || got.Health || got.Identity {
		t.Fatalf("no readiness endpoint answered, yet: %+v %v", got, err)
	}
	for _, name := range files {
		if strings.Contains(got.Detail, name) {
			t.Fatalf("readiness judged %s while the product was still creating it: %q", name, got.Detail)
		}
	}
	if !strings.Contains(got.Detail, "readiness endpoint") {
		t.Fatalf("the pending reason does not name the product's readiness endpoint: %q", got.Detail)
	}
}

// listenOnReadinessPort takes the one address readiness probes. The product's port is fixed, so a host
// where another process holds it cannot run these cases. On a developer host that is a skip with the
// reason; under CI (a runner is expected to have the port free) it stays a failure.
func listenOnReadinessPort(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:8443")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("readiness probes 127.0.0.1:8443, which this case needs free: %v", err)
		}
		t.Skipf("readiness probes 127.0.0.1:8443, which this case needs free: %v", err)
	}
	return listener
}

// productReadyz answers the product's /readyz ok on the address readiness probes, and returns
// the PEM of the certificate it serves, the one the product writes as tls.crt.
func productReadyz(t *testing.T) []byte {
	t.Helper()
	listener := listenOnReadinessPort(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status": "ok", "store": "up", "leader": true, "setup_required": true}`)
	}))
	_ = server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
}

// Once /readyz answers ok over the instance certificate, a missing store or a missing or
// exposed identity file is a refusal with its reason, not a wait.
func TestReadiness_JudgesTheIdentityFilesAndTheStoreOnceReadyzAnswersOk(t *testing.T) {
	certificate := productReadyz(t)
	in := answersFixture(t, "olivares.example.test")
	private := map[string]os.FileMode{"tls.key": 0o600, "audit-signing.key": 0o600, "catalog-signing.key": 0o600, "policy-signing.key": 0o600}
	with := func(changes map[string]os.FileMode) map[string]os.FileMode {
		files := map[string]os.FileMode{}
		for name, mode := range private {
			files[name] = mode
		}
		for name, mode := range changes {
			files[name] = mode
		}
		return files
	}
	cases := []struct {
		name     string
		files    map[string]os.FileMode
		identity bool
		detail   string
	}{
		{"the store is missing", private, false, "olivares.db"},
		{"a signing key is exposed", with(map[string]os.FileMode{"audit-signing.key": 0o640, "olivares.db": 0o600}), false, "audit-signing.key"},
		{"every file present and private", with(map[string]os.FileMode{"olivares.db": 0o600}), true, "setup_required=true"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			place(t, root, filepath.Join(ProductDataDir, "tls.crt"), string(certificate))
			for name, mode := range tc.files {
				if err := os.Chmod(place(t, root, filepath.Join(ProductDataDir, name), "instance\n"), mode); err != nil {
					t.Fatal(err)
				}
			}
			readiness := ProductReadiness{Host: Host{Root: root, Run: hostTools("active")}, Poll: 10 * time.Millisecond}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got, err := readiness.Measure(ctx, Input{})
			if err != nil || !got.Health || got.Identity != tc.identity || !strings.Contains(got.Detail, tc.detail) {
				t.Fatalf("after an ok: %+v %v", got, err)
			}
			dir, h := t.TempDir(), newFakeHost()
			seams := h.seams()
			seams.Readiness = readiness
			rec, err := newMachine(dir, h, &in, seams).Run(context.Background())
			want := Refused
			if tc.identity {
				want = Ready
			}
			if err != nil || rec.State != want || (want == Refused && (rec.Stage != StageReadiness || !strings.Contains(rec.Reason, tc.detail))) {
				t.Fatalf("recorded as %+v %v, want %s", rec, err, want)
			}
		})
	}
}

func TestNewInput_TheAdvisorySourceLabelIsNotPartOfTheDigest(t *testing.T) {
	doc, err := os.ReadFile("../../answers/testdata/cloud-init.json")
	if err != nil {
		t.Fatal(err)
	}
	relabeled := bytes.Replace(doc, []byte(`"source": "file"`), []byte(`"source": "guestinfo"`), 1)
	renamed := bytes.Replace(doc, []byte(`"hostname": "olivares.example.test"`), []byte(`"hostname": "renamed.example.test"`), 1)
	digests := map[string]string{}
	for name, d := range map[string][]byte{"file": doc, "relabeled": relabeled, "renamed": renamed} {
		in, err := NewInput(name+":ref", "", d)
		if err != nil {
			t.Fatal(err)
		}
		digests[name] = in.Digest
	}
	if digests["file"] != digests["relabeled"] {
		t.Fatal("the advisory source label changed the restart digest")
	}
	if digests["file"] == digests["renamed"] {
		t.Fatal("a changed answer left the restart digest unchanged")
	}
}

// A seedless Anaconda install names the appliance as the host owner: first boot verifies the
// hostname, UTC and NetworkManager without cloud-init and writes nothing under /etc/cloud.
func TestLocalHost_CompletesWithoutCloudInit(t *testing.T) {
	local, in := localHost(t)
	root, profiles := local.Host.Root, local.Network
	settings := HostByOwner{Local: local}
	if effect, err := settings.Apply(context.Background(), in); err != nil || effect == "" {
		t.Fatalf("local host settings: %q %v", effect, err)
	}
	handoff := HostSettingsHandoff{Host: Host{Root: root}}
	effect, err := handoff.Apply(context.Background(), in)
	if err != nil {
		t.Fatalf("local handoff: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/cloud")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a local host got /etc/cloud: %v", err)
	}
	if err := handoff.Verify(context.Background(), Input{}, effect); err != nil {
		t.Fatalf("the recorded local handoff does not verify: %v", err)
	}
	store := Store{Dir: filepath.Join(root, "state")}
	if err := os.MkdirAll(store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(Record{Schema: recordSchema, State: Pending, Completed: []Completed{{Stage: StageHostSettings, Effect: localHostSettings}}}); err != nil {
		t.Fatal(err)
	}
	if rec, err := HandOverHostSettings(context.Background(), store, handoff); err != nil || rec.HostSettingsOwner != "appliance" {
		t.Fatalf("upgrade-time handoff of a local host: %+v %v", rec, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/cloud")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the upgrade-time handoff wrote /etc/cloud on a local host: %v", err)
	}
	place(t, root, "usr/bin/cloud-init", "#!/usr/bin/python3\n")
	if _, err := settings.Apply(context.Background(), in); err == nil || !strings.Contains(err.Error(), "cloud-init") {
		t.Fatalf("an enabled cloud-init beside a local owner was accepted: %v", err)
	}
	// A cloud-init program that cannot be inspected is not read as absent.
	unreadable := t.TempDir()
	place(t, unreadable, "proc/sys/kernel/hostname", in.Answers.Hostname+"\n")
	place(t, unreadable, "usr/bin", "a file where a directory is expected\n")
	blocked := HostByOwner{Local: LocalHost{Host: Host{Root: unreadable}, Network: profiles}}
	if _, err := blocked.Apply(context.Background(), in); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("an uninspectable cloud-init program was read as absent: %v", err)
	}

	// The cloud-init owner is unchanged.
	cloud, cin := networkHost(t)
	if _, err := (HostByOwner{Cloud: cloud}).Apply(context.Background(), cin); err != nil {
		t.Fatalf("cloud-init host settings: %v", err)
	}
	cloudHandoff := HostSettingsHandoff{Host: cloud.Host}
	if _, err := cloudHandoff.Apply(context.Background(), cin); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cloud.Host.Root, HostOwnerFile)); err != nil {
		t.Fatalf("the cloud-init handoff no longer writes its owner file: %v", err)
	}
}

// localHost is a seedless install whose answers name the appliance as the host owner, on a host
// with the declared hostname, no cloud-init and one DHCP profile in a NetworkManager keyfile.
func localHost(t *testing.T) (LocalHost, Input) {
	t.Helper()
	doc, err := os.ReadFile("../../answers/testdata/cloud-init.json")
	if err != nil {
		t.Fatal(err)
	}
	key := `["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAARIjNEVWZ3iJmqu8zd7v8AESIzRFVmd4iZqrvM3e7/"]`
	local := strings.Replace(strings.Replace(string(doc), key, "[]", 1), `"owner": "cloud-init",`, `"owner": "local", "administrator": "deferred",`, 1)
	in, err := NewInput("file:/etc/olivares-appliance/answers.json", "", []byte(local))
	if err != nil {
		t.Fatalf("a seedless install's answers were refused: %v", err)
	}
	root := t.TempDir()
	place(t, root, "proc/sys/kernel/hostname", in.Answers.Hostname+"\n")
	profiles := func(context.Context) ([]NetworkProfile, error) {
		return []NetworkProfile{{Interface: "ens4", Managed: true, Filename: "/etc/NetworkManager/system-connections/ens4.nmconnection", IPv4Method: "auto", IPv6Method: "auto"}}, nil
	}
	return LocalHost{Host: Host{Root: root}, Network: profiles}, in
}

// The recorded local handoff holds only while no enabled cloud-init can take the host settings back.
func TestLocalHandoff_VerifyRefusesCloudInitInstalledLater(t *testing.T) {
	local, in := localHost(t)
	handoff := HostSettingsHandoff{Host: local.Host}
	effect, err := handoff.Apply(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	place(t, local.Host.Root, "usr/bin/cloud-init", "#!/usr/bin/python3\n")
	if err := handoff.Verify(context.Background(), Input{}, effect); err == nil || !strings.Contains(err.Error(), "cloud-init") {
		t.Fatalf("the local handoff verified beside an enabled cloud-init: %v", err)
	}
	place(t, local.Host.Root, "etc/cloud/cloud-init.disabled", "")
	if err := handoff.Verify(context.Background(), Input{}, effect); err != nil {
		t.Fatalf("the local handoff refused a disabled cloud-init: %v", err)
	}
}

// cloud-init runs at boot from an enabled unit, with or without /usr/bin/cloud-init. The link is read, never
// followed: here its target does not exist.
func TestLocalHost_RefusesCloudInitEnabledByItsUnits(t *testing.T) {
	for _, link := range cloudInitUnitLinks {
		local, in := localHost(t)
		path := filepath.Join(local.Host.Root, link)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/usr/lib/systemd/system/"+filepath.Base(link), path); err != nil {
			t.Fatal(err)
		}
		if _, err := local.Apply(context.Background(), in); err == nil || !strings.Contains(err.Error(), "cloud-init") {
			t.Fatalf("%s: an enabled cloud-init beside a local owner was accepted: %v", link, err)
		}
		place(t, local.Host.Root, "run/cloud-init/disabled", "")
		if _, err := local.Apply(context.Background(), in); err != nil {
			t.Fatalf("%s: a cloud-init its generator disabled was refused: %v", link, err)
		}
	}
}

// The installer records the static addresses the person set in Network & Host Name (Anaconda writes them as
// NetworkManager keyfiles), and first boot verifies NetworkManager keeps exactly those: a local owner's static
// answers need no cloud-init source, only the profile they name.
func TestLocalHost_VerifiesTheStaticNetworkThePersonSet(t *testing.T) {
	local, in := localHost(t)
	gateway := "192.0.2.1"
	in.Answers.Network = answers.Network{Mode: "static",
		Interfaces: []answers.NetworkInterface{{Name: "ens4", IPv4: &answers.AddressFamily{Addresses: []string{"192.0.2.10/24"}, Gateway: &gateway}}},
		DNS:        &answers.DNS{Servers: []string{"192.0.2.53"}, Search: []string{"example.test"}}}
	profile := NetworkProfile{Interface: "ens4", Managed: true, Filename: "/etc/NetworkManager/system-connections/ens4.nmconnection",
		IPv4Method: "manual", IPv4: []string{"192.0.2.10/24"}, Gateway4: "192.0.2.1", IPv6Method: "auto",
		DNSServers: []string{"192.0.2.53"}, DNSSearch: []string{"example.test"}}
	serve := func(p NetworkProfile) {
		local.Network = func(context.Context) ([]NetworkProfile, error) { return []NetworkProfile{p}, nil }
	}
	serve(profile)
	effect, err := local.Apply(context.Background(), in)
	if err != nil || effect != localHostSettings {
		t.Fatalf("the static network the installer recorded: %q %v", effect, err)
	}
	if err := local.Verify(context.Background(), in, effect); err != nil {
		t.Fatalf("the recorded static network does not verify again: %v", err)
	}
	for _, c := range []struct {
		name   string
		change func(*NetworkProfile)
		refuse string
	}{
		{"another address", func(p *NetworkProfile) { p.IPv4 = []string{"192.0.2.11/24"} }, "static_network_profile_mismatch"},
		{"another gateway", func(p *NetworkProfile) { p.Gateway4 = "192.0.2.254" }, "static_network_profile_mismatch"},
		{"DHCP kept", func(p *NetworkProfile) { p.IPv4Method = "auto" }, "static_network_profile_mismatch"},
		{"other DNS servers", func(p *NetworkProfile) { p.DNSServers = []string{"198.51.100.53"} }, "static_network_dns_mismatch"},
		{"another interface", func(p *NetworkProfile) { p.Interface = "ens5" }, "static_network_profile_unmanaged"},
		{"a profile outside the keyfiles", func(p *NetworkProfile) { p.Filename = "/run/NetworkManager/system-connections/ens4.nmconnection" }, "network_renderer_not_networkmanager"},
	} {
		changed := profile
		c.change(&changed)
		serve(changed)
		if _, err := local.Apply(context.Background(), in); err == nil || !strings.Contains(err.Error(), c.refuse) {
			t.Errorf("%s: a host whose NetworkManager does not keep the recorded static network: %v, want %s", c.name, err, c.refuse)
		}
	}
}

// The installer records the time zone the person chose in Time & Date (UTC when unanswered), and first
// boot verifies the host is in that zone: /etc/localtime links to it in the time zone database. A UTC
// host records the effect every installed host has, which the upgrade-time handoff recognizes; a host
// in another zone records that zone, and the handoff recognizes it as a local host too.
func TestLocalHost_VerifiesTheTimeZoneThePersonChose(t *testing.T) {
	local, in := localHost(t)
	root := local.Host.Root
	if effect, err := local.Apply(context.Background(), in); err != nil || effect != localHostSettings {
		t.Fatalf("a UTC host with no /etc/localtime: %q %v, want the frozen %q", effect, err, localHostSettings)
	}
	in.Answers.Timezone = "Europe/Madrid"
	if _, err := local.Apply(context.Background(), in); err == nil || !strings.Contains(err.Error(), "the host time zone is not Europe/Madrid") {
		t.Fatalf("a host with no zone was accepted as Europe/Madrid: %v", err)
	}
	place(t, root, "usr/share/zoneinfo/UTC", "TZif utc\n")
	place(t, root, "usr/share/zoneinfo/Europe/Madrid", "TZif madrid\n")
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "etc/localtime")
	if err := os.Symlink("../usr/share/zoneinfo/UTC", link); err != nil {
		t.Fatal(err)
	}
	if _, err := local.Apply(context.Background(), in); err == nil || !strings.Contains(err.Error(), "Europe/Madrid") {
		t.Fatalf("a UTC host was accepted as Europe/Madrid: %v", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../usr/share/zoneinfo/Europe/Madrid", link); err != nil {
		t.Fatal(err)
	}
	effect, err := local.Apply(context.Background(), in)
	if err != nil || effect != "local host owner; hostname, time zone Europe/Madrid and NetworkManager verified" {
		t.Fatalf("a host in the chosen zone: %q %v", effect, err)
	}
	if err := local.Verify(context.Background(), in, effect); err != nil {
		t.Fatalf("the recorded zone does not verify again: %v", err)
	}
	in.Answers.Timezone = "UTC"
	if _, err := local.Apply(context.Background(), in); err == nil || !strings.Contains(err.Error(), "the host time zone is not UTC") {
		t.Fatalf("a Europe/Madrid host was accepted as UTC: %v", err)
	}
	store := Store{Dir: filepath.Join(root, "state")}
	if err := os.MkdirAll(store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(Record{Schema: recordSchema, State: Pending, Completed: []Completed{{Stage: StageHostSettings, Effect: effect}}}); err != nil {
		t.Fatal(err)
	}
	if rec, err := HandOverHostSettings(context.Background(), store, HostSettingsHandoff{Host: Host{Root: root}}); err != nil || rec.HostSettingsOwner != "appliance" {
		t.Fatalf("upgrade-time handoff of a local host in Europe/Madrid: %+v %v", rec, err)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/cloud")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the handoff took a local host in Europe/Madrid for a cloud-init host and wrote /etc/cloud: %v", err)
	}
}
