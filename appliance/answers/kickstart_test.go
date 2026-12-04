// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package answers_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/answers"
)

// Every answers document the Anaconda kickstarts write in %post is one first boot accepts. The first administrator is
// the one the installer's User Creation spoke makes (a wheel member), so each kickstart says installed and chooses no
// state of its own (#4876: the kickstarts dropped the administrator inspection and the deferred path).
func TestAnacondaKickstartAnswersAreAccepted(t *testing.T) {
	const header = "cat >/etc/olivares-appliance/answers.json <<EOF\n"
	for _, edition := range []string{"server", "desktop"} {
		data, err := os.ReadFile("../images/anaconda/" + edition + ".ks")
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		start := strings.Index(text, header)
		if start < 0 {
			t.Fatalf("%s: the %%post answers document was not found", edition)
		}
		end := strings.Index(text[start+len(header):], "\nEOF\n")
		if end < 0 {
			t.Fatalf("%s: the %%post answers document was not found", edition)
		}
		template := text[start+len(header) : start+len(header)+end]
		if !regexp.MustCompile(`"administrator": "installed"`).MatchString(template) {
			t.Errorf("%s: the answers document does not say the administrator is installed:\n%s", edition, template)
		}
		if strings.Contains(template, "$administrator") || regexp.MustCompile(`(?m)^ *administrator=`).MatchString(text) {
			t.Errorf("%s: the kickstart chooses an administrator state of its own; the User Creation spoke makes it", edition)
		}
		// %post writes $console as https://<host>:8443 for a dotted host name and empty for a single label, $zone as
		// the zone Time & Date left (UTC when unanswered), and $network as the network Network & Host Name left: DHCP, or
		// the interfaces given a static address (the shapes its network script prints).
		networks := map[string]string{
			"dhcp": `{"mode": "dhcp"}`,
			"static": `{"mode": "static", "interfaces": [{"name": "enp1s0", "ipv4": {"addresses": ["192.0.2.10/24"], "gateway": "192.0.2.1"}, ` +
				`"ipv6": {"addresses": ["2001:db8::10/64"]}}], "dns": {"servers": ["192.0.2.53"], "search": ["example.test"]}}`,
		}
		for host, console := range map[string]string{"olivares-server.example.test": "https://olivares-server.example.test:8443", "olivares-server": ""} {
			for _, zone := range []string{"UTC", "Europe/Madrid"} {
				for mode, network := range networks {
					doc := strings.NewReplacer("$hostname", host, "$console", console, "$zone", zone, "$network", network).Replace(template)
					if _, err := answers.Build(strings.NewReader(doc)); err != nil {
						t.Errorf("%s %%post answers for host %s in %s with %s were refused: %v", edition, host, zone, mode, err)
					}
				}
			}
		}
	}
}
