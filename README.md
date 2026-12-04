<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Languages:** **English** · [Español](./README.es.md) · [简体中文](./README.zh.md) · [Русский](./README.ru.md) · [日本語](./README.ja.md) · [Deutsch](./README.de.md) · [Français](./README.fr.md) · [Українська](./README.uk.md) · [한국어](./README.ko.md) · [Português](./README.pt.md)

# Olivares AI Server

<div align="center">
<a href="https://olivares.ai/server"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-hero-dark.webp">
  <img src="assets/server-hero-light.webp" alt="Olivares AI Server: an AlmaLinux 10 appliance on your network, online, serving the Olivares AI console over HTTPS on port 8443 to any browser" width="840">
</picture></a>
</div>

**Olivares AI Server** is the Olivares AI™ appliance: an AlmaLinux 10 image with SELinux enforcing that installs Olivares AI and its web console on port `8443`, a local console for the host itself, and the first-boot setup that starts the product. Install it once on hardware or a virtual machine, and everyone on your network uses the official AI tools and local models from any browser, with nothing installed on their desktops.

This repository holds the **recipe** for the Olivares AI Community appliance: the sources, image definitions, service units, SELinux policy and tests from which the image is built.

## Image formats

| Format | Use it when | First administrator comes from |
|---|---|---|
| **ISO** (Anaconda installer) | You install on hardware or a virtual machine and want to choose the disk, the host name and the administrator in the installer. | The installer's user creation screen |
| **qcow2** disk | You run it as a virtual machine on KVM, libvirt or Proxmox. | A cloud-init seed, or the product console's first run if you give it no seed |
| **OVA** | You import it into a hypervisor that reads OVF. | A cloud-init seed, the OVA's `olivares-appliance-answers` property, or the product console's first run |

What the machine needs, the answers document for an unattended install, the ports and updates: [`appliance/INSTALL.md`](/appliance/INSTALL.md).

## Download and verify an image

Download the image (ISO, qcow2 or OVA), `SHA256SUMS-server`, `SHA256SUMS-server.sig` and `SHA256SUMS-server.pem` of the same release from <!-- release -->[downloads.olivares.ai/server/1.0.0](https://downloads.olivares.ai/server/1.0.0/)<!-- /release -->. A file of a GitHub release cannot be larger than 2 GiB, so the images are served from there. The [Server release](https://github.com/olivaresai/olivares-server/releases) on GitHub carries the same checksum files, the release notes and a link to each image.

Before you write an ISO to installation media or start a disk image, follow [Verify a Server image](https://docs.olivares.ai/how-to/verify-a-release/#verifying-a-server-image):

1. Verify the cosign signature of `SHA256SUMS-server` with the Server workflow's identity on the release tag.
2. Check the SHA-256 of your ISO, qcow2 or OVA against that authenticated table.

The Server signing identity differs from the Olivares AI Community RPM signing identity described under [Hosted qualification](#hosted-qualification).

## Boot to browser

1. **Install or start the image** on a machine with a network link: install the ISO, or start the qcow2 or OVA disk image ([`appliance/INSTALL.md`](/appliance/INSTALL.md) covers each, and unattended installs with an answers document).
2. **Read the host's own screen.** It shows the setup address, `https://ADDRESS:8443/setup`, and the fingerprint of the server's own certificate authority, which your browser warns about until you trust it.
3. **Read the one-time setup token.** On an installed host, run `sudo cat /var/lib/olivares-appliance/setup-token`. A disk image with no host administrator shows the token on its own screen.
4. **Open the address from another machine,** compare the certificate authority's fingerprint with the host's screen, trust it, enter the setup token and create the first administrator.
5. **Connect a tool and invite your team.** Sign in an AI tool or add a local model under **AI tools**, start a session, and add people under **People**.

## What is here

| Path | Contents |
|---|---|
| `appliance/answers/` | The offline answers tool. It validates one answers document and prints a plan. |
| `appliance/cmd/`, `appliance/layer/` | First boot, the host console and the entitled update channel. |
| `appliance/images/` | The image recipe (KIWI), the ISO, qcow2 and OVA assembly, and the pinned build toolchain. |
| `appliance/selinux/` | The SELinux policy module and the tools that generate and check it. |
| `appliance/test/` | The boot battery and the recipe tests. |
| `packaging/nfpm/`, `scripts/` | The base package definition and the package repository scripts. |

[`appliance/README.md`](/appliance/README.md) documents the answers document, first boot and the host console in detail.

## Build and test

The recipe is written against the product source in [olivaresai/olivares](https://github.com/olivaresai/olivares): its Go code imports packages from that repository's `core/`. Copy this repository's top-level directories into a checkout of that repository at the same paths, then run the module's tests from `appliance/`, which carries its own Go workspace for this purpose:

```sh
git clone https://github.com/olivaresai/olivares-server
git clone --branch "$(awk '!/^#/ && NF {print $1}' olivares-server/RELEASE-VERSION)" https://github.com/olivaresai/olivares
cp -r olivares-server/appliance olivares-server/packaging olivares-server/scripts olivares/
cd olivares/appliance && go test ./...
```

Some recipe tests read the release workflows of the build that publishes the images. Those workflows and their publication helpers are maintained with the licensed distribution, so those tests skip here and run in that build.

Building an image needs a KVM-capable host and the toolchain pinned in `appliance/images/toolchain/`. Follow [`appliance/images/toolchain/README.md`](/appliance/images/toolchain/README.md).

## Hosted qualification

The qualification workflow takes a published Olivares AI Community release (X.Y.Z, default <!-- release -->1.0.0<!-- /release -->). It verifies the RPM before building the appliance packages with a disposable signing key, then runs the image and installer boot checks.

Cosign is installed at a fixed Go module version, verified through Go's module checksum database. Release signatures use Sigstore's keyless trust root: the certificate identity must be `https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/<version>` and its OIDC issuer must be `https://token.actions.githubusercontent.com`. This pins the signing workflow and tag identity, not a stored public key. The authenticated `checksums.txt` must cover both the downloaded RPM and `release-commit.txt`. The cloned product tag must resolve to that recorded commit before its `core/` and `sdk/` modules enter the build; a moved tag fails qualification. Pipeline failures remain failures even when their output is saved with `tee`.

## Editions and in-place upgrades

Olivares AI Server installs Olivares AI Community. Olivares AI Engineer and Olivares AI Business use the same licensed package. An Olivares AI Enterprise contract specifies the capabilities and service a company agrees on top of Olivares AI Business. The licensing service and the licensed package are distributed separately from this recipe.

With a license installed and the server bound to the purchase (`olivares license connect start`, approved by the purchase owner in the customer portal), the image's `olivares-entitled-repo` helper lets the package manager fetch those packages from the channel the license entitles, and `olivares-edition.service` swaps the Olivares AI Community package for the licensed edition's package on the running appliance, keeping its data. Removing the license swaps it back. No image contains an Olivares AI Engineer or Olivares AI Business package.

## How this repository is made

This repository is generated from the Olivares AI development source at each release. Do not open pull requests here: a change made here is removed by the next release. Report problems and propose changes in [olivaresai/olivares](https://github.com/olivaresai/olivares/issues).

## License

AGPL-3.0-only. See `LICENSE`, `DISCLAIMER.md` and `NOTICE`. To report a vulnerability, follow `SECURITY.md`.
