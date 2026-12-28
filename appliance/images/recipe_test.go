// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

// The recipe's SHAPE gate. These tests: they read the description and the build inputs as data
// and refuse a recipe that would build the wrong thing. They build no image, start no
// container and boot nothing — that is the hosted runner's job
// (.github/workflows/appliance-image.yml), because an image build needs a container runtime
// and the boot oracle needs /dev/kvm, and neither exists where these tests run.

package images

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/olivaresai/olivares/appliance/layer/base"
)

const repoRoot = "../.."

// The guest profiles are fixed here; the reviewed toolchain locks own the builder versions. AlmaLinux 10
// is the shipping base, with two image profiles: server and desktop,
// the server's packages plus GNOME. The Debian 13 profile stays, not shipping, with its own checks.
const (
	debianSuite    = "trixie"
	serverProfile  = "almalinux10-server-amd64"
	desktopProfile = "almalinux10-desktop-amd64"
	debianProfile  = "debian13-server-amd64"
)

// kiwiImage is the subset of KIWI NG's schema this gate reads. Attribute and element names
// are KIWI's own (osinside.github.io/kiwi/image_description/elements.html).
type kiwiImage struct {
	XMLName       xml.Name `xml:"image"`
	SchemaVersion string   `xml:"schemaversion,attr"`
	Name          string   `xml:"name,attr"`
	DisplayName   string   `xml:"displayname,attr"`
	Description   struct {
		Specification string `xml:"specification"`
	} `xml:"description"`
	Profiles struct {
		Profile []struct {
			Name        string `xml:"name,attr"`
			Description string `xml:"description,attr"`
			Import      string `xml:"import,attr"`
		} `xml:"profile"`
	} `xml:"profiles"`
	Preferences []struct {
		Profiles       string `xml:"profiles,attr"`
		Arch           string `xml:"arch,attr"`
		Version        string `xml:"version"`
		PackageManager string `xml:"packagemanager"`
		Type           []struct {
			Image         string `xml:"image,attr"`
			Filesystem    string `xml:"filesystem,attr"`
			Firmware      string `xml:"firmware,attr"`
			EfiCSM        string `xml:"eficsm,attr"`
			InstallISO    string `xml:"installiso,attr"`
			InstallBoot   string `xml:"installboot,attr"`
			Format        string `xml:"format,attr"`
			KernelCmdline string `xml:"kernelcmdline,attr"`
		} `xml:"type"`
	} `xml:"preferences"`
	Repository []struct {
		Alias        string `xml:"alias,attr"`
		Profiles     string `xml:"profiles,attr"`
		Type         string `xml:"type,attr"`
		Distribution string `xml:"distribution,attr"`
		Components   string `xml:"components,attr"`
		Source       struct {
			Path string `xml:"path,attr"`
		} `xml:"source"`
	} `xml:"repository"`
	Packages []struct {
		Type     string `xml:"type,attr"`
		Profiles string `xml:"profiles,attr"`
		Package  []struct {
			Name string `xml:"name,attr"`
			Arch string `xml:"arch,attr"`
		} `xml:"package"`
		Archive []struct {
			Name string `xml:"name,attr"`
		} `xml:"archive"`
	} `xml:"packages"`
}

func read(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatalf("the recipe does not deliver %s: %v", rel, err)
	}
	return string(data)
}

func description(t *testing.T) kiwiImage {
	t.Helper()
	var image kiwiImage
	if err := xml.Unmarshal([]byte(read(t, "appliance/images/kiwi/config.xml")), &image); err != nil {
		t.Fatalf("the image description is not the XML document KIWI reads: %v", err)
	}
	return image
}

// inProfile is KIWI's rule for an element's profiles attribute: without one, the element applies to
// every profile.
func inProfile(profiles, profile string) bool {
	return profiles == "" || slices.Contains(strings.Split(profiles, ","), profile)
}

// packagesFor collects the package names of one packages section type for a profile, and the
// sections with no profiles attribute, which apply to every profile.
func packagesFor(image kiwiImage, sectionType, profile string) []string {
	var names []string
	for _, section := range image.Packages {
		if section.Type != sectionType {
			continue
		}
		if !inProfile(section.Profiles, profile) {
			continue
		}
		for _, pkg := range section.Package {
			names = append(names, pkg.Name)
		}
	}
	return names
}

// TestRecipe_PinsKiwiAndDebian13 — the Debian profile names ONE tool version and ONE base, and
// takes its packages from Debian 13 and from the appliance's own packages, from nowhere else. An
// unpinned builder or a mirror nobody named is a build that cannot be repeated.
func TestRecipe_PinsKiwiAndDebian13(t *testing.T) {
	container := read(t, "appliance/images/toolchain/Containerfile")

	from := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(container, -1)
	if len(from) != 1 {
		t.Fatalf("the build container must have exactly one base image, found %d", len(from))
	}
	if !strings.HasPrefix(from[0][1], "debian:13@sha256:") {
		t.Errorf("the build container is not Debian 13 pinned by digest: %q", from[0][1])
	}

	var lock struct {
		Toolchain struct {
			Kiwi struct {
				Version string `json:"upstream_version"`
			} `json:"kiwi"`
		} `json:"toolchain"`
	}
	if err := json.Unmarshal([]byte(read(t, "appliance/images/toolchain/input-lock.json")), &lock); err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(lock.Toolchain.Kiwi.Version) {
		t.Fatal("the builder owner does not pin an exact KIWI version")
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "appliance/images/kiwi/Containerfile")); !os.IsNotExist(err) {
		t.Fatal("the recipe must not carry a second builder")
	}
	consumer := read(t, "appliance/images/kiwi/build.sh")
	for _, required := range []string{"toolchain/input-lock.json", "runner/admit.py", "consume.py", "--image-id", "--accelerator"} {
		if !strings.Contains(consumer, required) {
			t.Errorf("the recipe does not consume the admitted builder: %q", required)
		}
	}

	image := description(t)
	if !strings.Contains(image.Description.Specification, "Debian 13") {
		t.Errorf("the description does not say the appliance is based on Debian 13: %q", image.Description.Specification)
	}
	if len(image.Repository) == 0 {
		t.Fatal("the description declares no repository")
	}
	debianHosts := 0
	for _, repo := range image.Repository {
		if !inProfile(repo.Profiles, debianProfile) {
			continue
		}
		path := repo.Source.Path
		switch {
		case strings.HasPrefix(path, "obs://") || strings.HasPrefix(path, "obsrepositories:/"):
			t.Errorf("repository %q takes packages from the Open Build Service, not from Debian: %q", repo.Alias, path)
		case strings.HasPrefix(path, "dir://") || strings.HasPrefix(path, "file://"):
			// The appliance's own packages, staged into the build by build.sh.
			if repo.Type != "deb-dir" {
				t.Errorf("the local package repository %q must be a deb-dir, it is %q", repo.Alias, repo.Type)
			}
			continue
		default:
			debianHosts++
			if repo.Type != "apt-deb" {
				t.Errorf("repository %q is not an apt repository: %q", repo.Alias, repo.Type)
			}
			if !strings.HasPrefix(path, "http://deb.debian.org/") && !strings.HasPrefix(path, "http://security.debian.org/") &&
				!strings.HasPrefix(path, "https://deb.debian.org/") && !strings.HasPrefix(path, "https://security.debian.org/") {
				t.Errorf("repository %q is not a Debian mirror: %q", repo.Alias, path)
			}
			if !strings.HasPrefix(repo.Distribution, debianSuite) {
				t.Errorf("repository %q is not Debian 13 %q: %q", repo.Alias, debianSuite, repo.Distribution)
			}
		}
	}
	if debianHosts == 0 {
		t.Error("the description declares no Debian mirror")
	}
}

// TestRecipe_PinsKiwiAndAlmaLinux10 — the shipping profile names ONE tool version and ONE base: the
// AlmaLinux 10 builder pinned by digest with KIWI 11.0.4, and packages from the AlmaLinux 10 BaseOS and
// AppStream trees of the pinned minor as rpm-md and from the appliance's own RPMs, from nowhere else. KIWI reads
// each tree as the local repository almalinux-repo-pinned.sh makes from the metadata the job kept, whose packages
// are at the base URL almalinux-repositories.json pins: the description names the directory, the pins the tree.
func TestRecipe_PinsKiwiAndAlmaLinux10(t *testing.T) {
	container := read(t, "appliance/images/toolchain/almalinux10/Containerfile")
	from := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(container, -1)
	if len(from) != 1 {
		t.Fatalf("the AlmaLinux build container must have exactly one base image, found %d", len(from))
	}
	if !strings.HasPrefix(from[0][1], "docker.io/library/almalinux:10@sha256:") {
		t.Errorf("the AlmaLinux build container is not AlmaLinux 10 pinned by digest: %q", from[0][1])
	}
	var lock struct {
		Toolchain struct {
			Kiwi struct {
				Version string `json:"upstream_version"`
			} `json:"kiwi"`
		} `json:"toolchain"`
	}
	if err := json.Unmarshal([]byte(read(t, "appliance/images/toolchain/almalinux10/input-lock.json")), &lock); err != nil {
		t.Fatal(err)
	}
	if lock.Toolchain.Kiwi.Version != "11.0.4" {
		t.Errorf("the AlmaLinux builder does not pin KIWI 11.0.4: %q", lock.Toolchain.Kiwi.Version)
	}

	image := description(t)
	if !strings.Contains(image.Description.Specification, "based on AlmaLinux 10") {
		t.Errorf("the description does not say the appliance is based on AlmaLinux 10: %q", image.Description.Specification)
	}
	var pins struct {
		Repositories map[string]struct {
			BaseURL string `json:"baseurl"`
		} `json:"repositories"`
	}
	if err := json.Unmarshal([]byte(read(t, "appliance/images/kiwi/almalinux-repositories.json")), &pins); err != nil {
		t.Fatal(err)
	}
	upstream := map[string]string{
		"almalinux-baseos":    "https://repo.almalinux.org/almalinux/10.3/BaseOS/x86_64/os/",
		"almalinux-appstream": "https://repo.almalinux.org/almalinux/10.3/AppStream/x86_64/os/",
	}
	if len(pins.Repositories) != len(upstream) {
		t.Errorf("almalinux-repositories.json pins %d image trees, not the BaseOS and AppStream trees", len(pins.Repositories))
	}
	for alias, url := range upstream {
		if pins.Repositories[alias].BaseURL != url {
			t.Errorf("the pinned tree %q is not the AlmaLinux 10.3 tree %q: %q", alias, url, pins.Repositories[alias].BaseURL)
		}
	}
	trees := map[string]bool{}
	for _, repo := range image.Repository {
		if !inProfile(repo.Profiles, serverProfile) {
			continue
		}
		path := repo.Source.Path
		if repo.Type != "rpm-md" {
			t.Errorf("repository %q of the AlmaLinux profile is not rpm-md: %q", repo.Alias, repo.Type)
		}
		_, almalinux := upstream[repo.Alias]
		switch {
		case almalinux && path == "dir:///almalinux/"+repo.Alias:
			trees[repo.Alias] = true
		case path == "dir:///packages", path == "dir:///build-packages":
			// The appliance's own RPMs, staged into the build by build.sh.
		default:
			t.Errorf("repository %q of the AlmaLinux profile is neither a pinned AlmaLinux 10.3 tree nor the appliance's own: %q",
				repo.Alias, path)
		}
	}
	if len(trees) != len(upstream) {
		t.Errorf("the AlmaLinux profile reads %d AlmaLinux 10.3 trees, not the BaseOS and AppStream trees", len(trees))
	}
}

// TestRecipe_AlmaLinuxMinorIsDeclaredOnce — the minor the image is built from is one fact in three files that
// must agree: the pinned trees (their base URLs name it), the builder lock, and formats.json, which records it for
// the published image. A new minor is a reviewed edit of all three; a release that moves one alone fails here.
func TestRecipe_AlmaLinuxMinorIsDeclaredOnce(t *testing.T) {
	var pins struct {
		Minor        string                    `json:"minor"`
		Repositories map[string]map[string]any `json:"repositories"`
		Builder      map[string]map[string]any `json:"builder_repositories"`
		Sources      map[string]map[string]any `json:"source_repositories"`
	}
	if err := json.Unmarshal([]byte(read(t, "appliance/images/kiwi/almalinux-repositories.json")), &pins); err != nil {
		t.Fatal(err)
	}
	var lock struct {
		Distribution struct {
			Version      string                    `json:"version"`
			Minor        string                    `json:"minor"`
			Repositories map[string]map[string]any `json:"repositories"`
		} `json:"distribution"`
	}
	if err := json.Unmarshal([]byte(read(t, "appliance/images/toolchain/almalinux10/input-lock.json")), &lock); err != nil {
		t.Fatal(err)
	}
	formats := formatsPolicy(t)
	if pins.Minor == "" || !strings.HasPrefix(pins.Minor, "10.") {
		t.Fatalf("the pinned trees declare no AlmaLinux 10 minor: %q", pins.Minor)
	}
	if lock.Distribution.Minor != pins.Minor || formats.Base.Minor != pins.Minor ||
		lock.Distribution.Version != "10" || formats.Base.Version != "10" || formats.Base.Distribution != "AlmaLinux" {
		t.Errorf("the minor differs: pins %q, lock %q (version %q), formats.json %+v", pins.Minor, lock.Distribution.Minor,
			lock.Distribution.Version, formats.Base)
	}
	for alias, repo := range pins.Repositories {
		if url, _ := repo["baseurl"].(string); !strings.Contains(url, "/almalinux/"+pins.Minor+"/") {
			t.Errorf("tree %s does not read the %s minor tree: %q", alias, pins.Minor, url)
		}
	}
	// The source trees, the builder's bootstrap and the guest image the network oracle boots read the same minor.
	almaSources := 0
	for alias, repo := range pins.Sources {
		if !strings.HasPrefix(alias, "almalinux-") {
			continue // EPEL's source tree is not minor-versioned
		}
		almaSources++
		if url, _ := repo["baseurl"].(string); !strings.Contains(url, "/"+pins.Minor+"/") {
			t.Errorf("source tree %s does not read the %s minor tree: %q", alias, pins.Minor, url)
		}
	}
	// The bootstrap installs from three local repositories made from the job's single read of the lock's trees, whose
	// packages it fetches from the lock's base URLs (local_repository.py): those read the minor.
	bootstrap := read(t, "appliance/images/toolchain/almalinux10/bootstrap.sh")
	minorTrees := 0
	for alias, repo := range lock.Distribution.Repositories {
		if url, _ := repo["baseurl"].(string); !strings.HasPrefix(url, "https://repo.almalinux.org/almalinux/"+pins.Minor+"/") {
			t.Errorf("the builder's tree %s reads another minor than %s: %q", alias, pins.Minor, url)
			continue
		}
		if strings.Contains(bootstrap, "baseurl=file:///toolchain/local/"+alias+"/\n") {
			minorTrees++
		}
	}
	if almaSources != 3 || minorTrees != 3 {
		t.Errorf("want three AlmaLinux source trees and three bootstrap trees on %s, got %d and %d", pins.Minor, almaSources,
			minorTrees)
	}
	if len(pins.Repositories) != 2 || len(pins.Builder) != 2 {
		t.Errorf("the pins hold %d image trees and %d builder trees, not AlmaLinux's two and CRB's and EPEL's two",
			len(pins.Repositories), len(pins.Builder))
	}
}

// TestRecipe_ServerProfileInstallsTheLayerAndFirstBoot — the one description carries the
// server amd64 profile, and that profile installs the product and the appliance layer as
// PACKAGES. The layer's postinstall is what enables first boot; the recipe never starts a
// service, because every identity is made on the first boot of each instance.
func TestRecipe_ServerProfileInstallsTheLayerAndFirstBoot(t *testing.T) {
	image := description(t)

	// The product, the layer (first boot, the console label, the answers tool), the owner of the
	// host settings, the host keys, the kernel and PID 1, the Secure Boot chain (shim signed by the
	// Microsoft UEFI CA, then the signed GRUB it verifies), the legacy BIOS path of the same disk
	// (KIWI eficsm), the root file system, and the initrd KIWI builds on a non-SUSE base; on
	// AlmaLinux also the SELinux policy, enforcing.
	profiles := map[string][]string{
		serverProfile: {"olivares", "olivares-appliance-base", "olivares-logos", "cloud-init", "openssh-server", "kernel", "systemd",
			"shim-x64", "grub2-efi-x64", "grub2-pc", "btrfs-progs", "dracut", "selinux-policy-targeted"},
		desktopProfile: {"olivares", "olivares-appliance-base", "olivares-logos", "cloud-init", "openssh-server", "kernel", "systemd",
			"shim-x64", "grub2-efi-x64", "grub2-pc", "btrfs-progs", "dracut", "selinux-policy-targeted",
			// The desktop profile's own packages, every name from the AlmaLinux 10 trees: GNOME with
			// gdm as the display manager, Firefox, Ptyxis as the terminal, Nautilus as the file
			// browser, and the default font set (no GNOME package requires a font package).
			"gdm", "gnome-shell", "firefox", "nautilus", "ptyxis", "default-fonts-core"},
		debianProfile: {"olivares", "olivares-appliance-base", "cloud-init", "openssh-server", "linux-image-amd64",
			"systemd-sysv", "shim-signed", "grub-efi-amd64-signed", "grub-pc-bin", "btrfs-progs", "dracut"},
	}
	firmware := map[string][]string{
		serverProfile:  {"linux-firmware"},
		desktopProfile: {"linux-firmware"},
		debianProfile:  {"firmware-linux-nonfree", "firmware-misc-nonfree"},
	}
	for name, required := range profiles {
		found := false
		for _, profile := range image.Profiles.Profile {
			if profile.Name == name {
				found = true
				if profile.Description == "" {
					t.Errorf("the %s profile has no description", name)
				}
			}
		}
		if !found {
			t.Fatalf("the description has no %s profile", name)
		}
		installed := packagesFor(image, "image", name)
		for _, pkg := range required {
			if !slices.Contains(installed, pkg) {
				t.Errorf("the %s profile does not install %q", name, pkg)
			}
		}
		for _, pkg := range firmware[name] {
			if slices.Contains(installed, pkg) {
				t.Errorf("firmware belongs to the FIRMWARE flag's own profile, not to %s: %q", name, pkg)
			}
		}
	}

	// Both AlmaLinux 10 editions share the type and preferences: the desktop profile is the
	// server profile plus packages, never a second layout.
	for _, profile := range []string{serverProfile, desktopProfile} {
		prefs := 0
		for _, pref := range image.Preferences {
			if !inProfile(pref.Profiles, profile) {
				continue
			}
			if pref.Arch != "x86_64" {
				t.Errorf("the preferences of %s are not amd64 (x86_64): %q", profile, pref.Arch)
			}
			if pref.PackageManager != "dnf4" {
				t.Errorf("the %s profile does not install with dnf4 (RHEL 10's DNF 4.20; no dnf5 exists there): %q", profile, pref.PackageManager)
			}
			for _, typ := range pref.Type {
				prefs++
				if typ.Image != "oem" {
					t.Errorf("%s: the image type is %q, not the expandable disk the formats are assembled from",
						profile, typ.Image)
				}
				if typ.Firmware != "uefi" {
					t.Errorf("%s: the firmware is %q; uefi is the EFI layout with Secure Boot", profile, typ.Firmware)
				}
				if typ.EfiCSM == "false" {
					t.Errorf("%s: eficsm is off, so the same disk cannot boot under legacy BIOS", profile)
				}
				if typ.InstallISO != "true" {
					t.Errorf("%s: the type does not produce the installer ISO", profile)
				}
				if !strings.Contains(typ.KernelCmdline, "console=ttyS0") {
					t.Errorf("%s: the kernel command line does not put a console on the serial port, where the boot battery reads the label: %q",
						profile, typ.KernelCmdline)
				}
			}
		}
		if prefs != 1 {
			t.Errorf("the %s profile declares %d image types, it must declare exactly one", profile, prefs)
		}
	}

	// The image is built without ever starting the product or first boot, and without any of
	// first boot's work moving into a recipe script: the layer's postinstall is what enables
	// the unit, and the product's own generators run on the first boot of each instance.
	for _, rel := range []string{"appliance/images/kiwi/config.sh", "appliance/images/kiwi/build.sh"} {
		body := read(t, rel)
		for _, forbidden := range []string{
			"systemctl start", "systemctl enable", "systemctl --now",
			"olivares config generate", "olivares setup", "olivares db init",
			"appliance-firstboot apply",
		} {
			if strings.Contains(body, forbidden) {
				t.Errorf("%s does the layer's or first boot's work: %q", rel, forbidden)
			}
		}
	}
	// What the recipe does own is the template: an image carries no instance identity, and
	// the layer's own gate says so over the finished root.
	config := read(t, "appliance/images/kiwi/config.sh")
	for _, required := range []string{"/etc/machine-id", "ssh_host_", "appliance-firstboot check-template"} {
		if !strings.Contains(config, required) {
			t.Errorf("config.sh does not leave a template: %q is missing", required)
		}
	}
}

// TestRecipe_NoForbiddenNameInProductStrings — the product's name never contains "Debian" or
// "Linux", nor "Fedora" or "AlmaLinux", trademarks of their projects like the
// other two; "based on AlmaLinux 10" as a statement of the base is what the description says instead.
// The build profile's own name is a build input, not a product string, and is not read here.
func TestRecipe_NoForbiddenNameInProductStrings(t *testing.T) {
	image := description(t)
	formats := formatsPolicy(t)

	productStrings := map[string]string{
		"config.xml image@name":        image.Name,
		"config.xml image@displayname": image.DisplayName,
		"formats.json product":         formats.Product,
		"formats.json vendor":          formats.Vendor,
	}
	for _, artifact := range formats.Artifacts {
		productStrings["formats.json file "+artifact.Format] = artifact.File
	}
	for where, value := range productStrings {
		lower := strings.ToLower(value)
		for _, forbidden := range []string{"debian", "linux", "fedora", "almalinux"} {
			if strings.Contains(lower, forbidden) {
				t.Errorf("%s is a product string and contains %q: %q", where, forbidden, value)
			}
		}
	}
	if formats.Product == "" {
		t.Error("the formats policy declares no product name")
	}
	if !strings.Contains(image.Description.Specification, "based on AlmaLinux 10") {
		t.Errorf("the description does not state the base the way the owner allows: %q", image.Description.Specification)
	}
}

// TestRecipe_ServerProfilesShipGit — a coding session on the appliance runs git in its folder: the AlmaLinux server
// profile (and the desktop profile, which takes the server's packages) installs git-core, pinned like every other image
// root in the AlmaLinux lock, and the Debian profile installs git.
func TestRecipe_ServerProfilesShipGit(t *testing.T) {
	image := description(t)
	for _, c := range []struct{ profile, pkg string }{
		{serverProfile, "git-core"}, {desktopProfile, "git-core"}, {debianProfile, "git"},
	} {
		if !slices.Contains(packagesFor(image, "image", c.profile), c.pkg) {
			t.Errorf("the %s profile does not install %s", c.profile, c.pkg)
		}
	}
	var lock struct {
		ImagePackages map[string]struct {
			Nevra  string `json:"nevra"`
			Sha256 string `json:"sha256"`
		} `json:"image_packages"`
	}
	if err := json.Unmarshal([]byte(read(t, "appliance/images/toolchain/almalinux10/input-lock.json")), &lock); err != nil {
		t.Fatal(err)
	}
	git, ok := lock.ImagePackages["git-core"]
	if !ok || !strings.HasPrefix(git.Nevra, "git-core-") || len(git.Sha256) != 64 {
		t.Errorf("the AlmaLinux lock does not pin git-core as an image root: %+v", git)
	}
}

// The Anaconda kickstarts write the answers first boot applies; product.public_console_url
// becomes OLIVARES_PUBLIC_URL, the product's one WebAuthn origin, and an address the deployment
// sets cannot be changed in the portal (409 address_set_by_deployment). It must name the
// product's own listener, the one setup prints.
func TestRecipe_AnacondaDeclaresTheProductConsoleAddress(t *testing.T) {
	// The kickstart declares a name that can hold a passkey, on the product console's port: the host name when it is a
	// dotted one (DNS or IT gave it), else its mDNS name <host>.local, the one the console banner gives. A single label
	// can be no passkey's relying party.
	port := strings.TrimSuffix(base.ProductConsolePort, "/tcp")
	dotted := regexp.MustCompile(`\*\.\*\) console="https://\$hostname(?::(\d+))?" ;;`)
	single := regexp.MustCompile(`\*\) console="https://\$hostname\.local(?::(\d+))?" ;;`)
	answers := regexp.MustCompile(`"public_console_url": "([^"]*)"`)
	for _, edition := range []string{"server", "desktop"} {
		data, err := os.ReadFile(filepath.Join("anaconda", edition+".ks"))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		found := dotted.FindAllStringSubmatch(text, -1)
		if len(found) != 1 {
			t.Fatalf("%s.ks declares https://$hostname[:port] for a dotted host %d times, want once", edition, len(found))
		}
		if found[0][1] != port {
			t.Errorf("%s.ks declares the product address on port %q, want the product console's %s", edition, found[0][1], port)
		}
		if mdns := single.FindAllStringSubmatch(text, -1); len(mdns) != 1 || mdns[0][1] != port {
			t.Errorf("%s.ks declares %v for a single-label host, want https://$hostname.local:%s once", edition, mdns, port)
		}
		if got := answers.FindAllStringSubmatch(text, -1); len(got) != 1 || got[0][1] != "$console" {
			t.Errorf("%s.ks answers declare public_console_url %v, want once as $console", edition, got)
		}
	}
}
