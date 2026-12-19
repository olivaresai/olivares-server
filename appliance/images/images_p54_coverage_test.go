// SPDX-FileCopyrightText: 2026 Olivares AI
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.

package images

import (
	"slices"
	"testing"
)

func TestInProfileMatchingP54(t *testing.T) {
	cases := []struct {
		name     string
		profiles string
		profile  string
		want     bool
	}{
		{"empty applies to all", "", serverProfile, true},
		{"exact single match", serverProfile, serverProfile, true},
		{"single mismatch", serverProfile, desktopProfile, false},
		{"comma list first", serverProfile + "," + desktopProfile, serverProfile, true},
		{"comma list second", serverProfile + "," + desktopProfile, desktopProfile, true},
		{"comma list miss", serverProfile + "," + desktopProfile, debianProfile, false},
		{"prefix is not a match", "almalinux10-server", serverProfile, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inProfile(tc.profiles, tc.profile); got != tc.want {
				t.Fatalf("inProfile(%q, %q) = %v, want %v", tc.profiles, tc.profile, got, tc.want)
			}
		})
	}
}

func TestPackagesForFilteringP54(t *testing.T) {
	var img kiwiImage
	img.Packages = append(img.Packages,
		struct {
			Type     string `xml:"type,attr"`
			Profiles string `xml:"profiles,attr"`
			Package  []struct {
				Name string `xml:"name,attr"`
				Arch string `xml:"arch,attr"`
			} `xml:"package"`
			Archive []struct {
				Name string `xml:"name,attr"`
			} `xml:"archive"`
		}{
			Type:     "image",
			Profiles: "",
			Package: []struct {
				Name string `xml:"name,attr"`
				Arch string `xml:"arch,attr"`
			}{{Name: "common-pkg"}},
		},
		struct {
			Type     string `xml:"type,attr"`
			Profiles string `xml:"profiles,attr"`
			Package  []struct {
				Name string `xml:"name,attr"`
				Arch string `xml:"arch,attr"`
			} `xml:"package"`
			Archive []struct {
				Name string `xml:"name,attr"`
			} `xml:"archive"`
		}{
			Type:     "image",
			Profiles: serverProfile + "," + desktopProfile,
			Package: []struct {
				Name string `xml:"name,attr"`
				Arch string `xml:"arch,attr"`
			}{{Name: "shared-alma-pkg"}},
		},
		struct {
			Type     string `xml:"type,attr"`
			Profiles string `xml:"profiles,attr"`
			Package  []struct {
				Name string `xml:"name,attr"`
				Arch string `xml:"arch,attr"`
			} `xml:"package"`
			Archive []struct {
				Name string `xml:"name,attr"`
			} `xml:"archive"`
		}{
			Type:     "bootstrap",
			Profiles: serverProfile,
			Package: []struct {
				Name string `xml:"name,attr"`
				Arch string `xml:"arch,attr"`
			}{{Name: "bootstrap-only-pkg"}},
		},
		struct {
			Type     string `xml:"type,attr"`
			Profiles string `xml:"profiles,attr"`
			Package  []struct {
				Name string `xml:"name,attr"`
				Arch string `xml:"arch,attr"`
			} `xml:"package"`
			Archive []struct {
				Name string `xml:"name,attr"`
			} `xml:"archive"`
		}{
			Type:     "image",
			Profiles: debianProfile,
			Package: []struct {
				Name string `xml:"name,attr"`
				Arch string `xml:"arch,attr"`
			}{{Name: "debian-only-pkg"}},
		},
	)

	got := packagesFor(img, "image", serverProfile)
	want := []string{"common-pkg", "shared-alma-pkg"}
	if !slices.Equal(got, want) {
		t.Fatalf("packagesFor(image, %s) = %v, want %v", serverProfile, got, want)
	}
}

func TestDescriptionParsesKnownProfilesP54(t *testing.T) {
	img := description(t)
	if img.SchemaVersion == "" {
		t.Fatal("kiwi config.xml has empty schemaversion")
	}
	if img.Name == "" {
		t.Fatal("kiwi config.xml has empty image name")
	}

	declared := make(map[string]bool, len(img.Profiles.Profile))
	for _, p := range img.Profiles.Profile {
		declared[p.Name] = true
	}
	for _, want := range []string{serverProfile, desktopProfile, debianProfile} {
		if !declared[want] {
			t.Errorf("kiwi config.xml missing declared profile %q", want)
		}
	}
}

func TestFormatsPolicyMetadataAndBoundsP54(t *testing.T) {
	decl := formatsPolicy(t)
	if decl.Product == "" || decl.Vendor == "" || decl.Arch == "" {
		t.Fatalf("formats.json missing metadata: product=%q vendor=%q arch=%q", decl.Product, decl.Vendor, decl.Arch)
	}
	if decl.Base.Distribution == "" || decl.Base.Version == "" {
		t.Fatalf("formats.json missing base distribution/version: %+v", decl.Base)
	}
	if decl.ReleaseAssetMaxBytes <= 0 || decl.ReleaseAssetMaxBytes > twoGiB {
		t.Fatalf("ReleaseAssetMaxBytes = %d, want in (0, %d]", decl.ReleaseAssetMaxBytes, twoGiB)
	}
	if len(decl.Artifacts) == 0 {
		t.Fatal("formats.json declares zero artifacts")
	}
	for _, a := range decl.Artifacts {
		if a.Edition == "" || a.Format == "" || a.File == "" || a.Script == "" || a.Manifest == "" {
			t.Errorf("incomplete artifact entry: %+v", a)
		}
		if a.MaxBytes <= 0 {
			t.Errorf("artifact %s/%s has non-positive MaxBytes %d", a.Edition, a.Format, a.MaxBytes)
		}
	}
}

func TestPackagesForRealImageProfilesNonEmptyP54(t *testing.T) {
	img := description(t)
	for _, profile := range []string{serverProfile, desktopProfile} {
		pkgs := packagesFor(img, "image", profile)
		if len(pkgs) == 0 {
			t.Fatalf("packagesFor(image, %s) returned empty list", profile)
		}
		for _, name := range pkgs {
			if name == "" {
				t.Errorf("profile %s contains an empty package name", profile)
			}
		}
	}
}
