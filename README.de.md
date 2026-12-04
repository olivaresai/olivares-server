<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Sprachen:** [English](./README.md) · [Español](./README.es.md) · [简体中文](./README.zh.md) · [Русский](./README.ru.md) · [日本語](./README.ja.md) · **Deutsch** · [Français](./README.fr.md) · [Українська](./README.uk.md) · [한국어](./README.ko.md) · [Português](./README.pt.md)

# Olivares AI Server

<div align="center">
<a href="https://olivares.ai/server"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-hero-dark.webp">
  <img src="assets/server-hero-light.webp" alt="Olivares AI Server: eine Appliance mit AlmaLinux 10 in Ihrem Netzwerk, online, die die Konsole von Olivares AI über HTTPS auf Port 8443 für jeden Browser bereitstellt" width="840">
</picture></a>
</div>

**Olivares AI Server** ist die Appliance von Olivares AI™: ein Image mit AlmaLinux 10 und SELinux im Modus enforcing, das Olivares AI und seine Webkonsole auf Port `8443` installiert, dazu eine lokale Konsole für den Host selbst und die Ersteinrichtung beim ersten Start, mit der das Produkt anläuft. Installieren Sie es einmal auf Hardware oder einer virtuellen Maschine, und alle in Ihrem Netzwerk nutzen die offiziellen KI-Tools und lokale Modelle in einem beliebigen Browser, ohne dass auf ihren Arbeitsplätzen etwas installiert wird.

Dieses Repository enthält das **Rezept** für die Appliance von Olivares AI Community: die Quellen, Image-Definitionen, Dienst-Units, die SELinux-Richtlinie und die Tests, aus denen das Image gebaut wird.

## Image-Formate

| Format | Verwenden Sie es, wenn | Woher der erste Administrator kommt |
|---|---|---|
| **ISO** (Anaconda-Installer) | Sie auf Hardware oder einer virtuellen Maschine installieren und im Installer die Festplatte, den Hostnamen und den Administrator wählen möchten. | Der Bildschirm zur Benutzererstellung im Installer |
| **qcow2**-Disk | Sie es als virtuelle Maschine unter KVM, libvirt oder Proxmox betreiben. | Ein cloud-init-Seed oder der erste Start der Produktkonsole, wenn Sie keinen Seed angeben |
| **OVA** | Sie es in einen Hypervisor importieren, der OVF liest. | Ein cloud-init-Seed, die OVA-Eigenschaft `olivares-appliance-answers` oder der erste Start der Produktkonsole |

Was die Maschine braucht, das Antwortdokument für eine unbeaufsichtigte Installation, die Ports und Updates: [`appliance/INSTALL.md`](/appliance/INSTALL.md).

## Ein Image herunterladen und prüfen

Laden Sie das Image (ISO, qcow2 oder OVA), `SHA256SUMS-server`, `SHA256SUMS-server.sig` und `SHA256SUMS-server.pem` desselben Releases von <!-- release -->[downloads.olivares.ai/server/1.0.0](https://downloads.olivares.ai/server/1.0.0/)<!-- /release --> herunter. Eine Datei eines GitHub-Releases darf höchstens 2 GiB groß sein, deshalb werden die Images dort bereitgestellt. Das [Server-Release](https://github.com/olivaresai/olivares-server/releases) auf GitHub enthält dieselben Prüfsummendateien, die Versionshinweise und einen Link zu jedem Image.

Bevor Sie eine ISO auf ein Installationsmedium schreiben oder ein Disk-Image starten, folgen Sie [Ein Server-Image prüfen](https://docs.olivares.ai/how-to/verify-a-release/#verifying-a-server-image):

1. Prüfen Sie die cosign-Signatur von `SHA256SUMS-server` mit der Identität des Server-Workflows am Release-Tag.
2. Prüfen Sie die SHA-256-Summe Ihrer ISO-, qcow2- oder OVA-Datei gegen diese authentifizierte Tabelle.

Die Signaturidentität von Olivares AI Server unterscheidet sich von der Signaturidentität der RPM-Pakete von Olivares AI Community, die unter [Gehostete Qualifizierung](#gehostete-qualifizierung) beschrieben ist.

## Vom Start bis zum Browser

1. **Installieren oder starten Sie das Image** auf einer Maschine mit Netzwerkverbindung: Installieren Sie die ISO oder starten Sie das qcow2- oder OVA-Disk-Image ([`appliance/INSTALL.md`](/appliance/INSTALL.md) behandelt jede Variante sowie unbeaufsichtigte Installationen mit einem Antwortdokument).
2. **Lesen Sie den eigenen Bildschirm des Hosts.** Er zeigt die Einrichtungsadresse, `https://ADDRESS:8443/setup`, und den Fingerabdruck der eigenen Zertifizierungsstelle des Servers, vor der Ihr Browser warnt, bis Sie ihr vertrauen.
3. **Lesen Sie das einmalige Einrichtungstoken.** Führen Sie auf einem installierten Host `sudo cat /var/lib/olivares-appliance/setup-token` aus. Ein Disk-Image ohne Host-Administrator zeigt das Token auf seinem eigenen Bildschirm.
4. **Öffnen Sie die Adresse von einer anderen Maschine aus,** vergleichen Sie den Fingerabdruck der Zertifizierungsstelle mit dem Bildschirm des Hosts, vertrauen Sie ihr, geben Sie das Einrichtungstoken ein und legen Sie den ersten Administrator an.
5. **Verbinden Sie ein Werkzeug und laden Sie Ihr Team ein.** Melden Sie ein KI-Tool an oder fügen Sie unter **KI-Werkzeuge** ein lokales Modell hinzu, starten Sie eine Sitzung und fügen Sie unter **Personen** die Personen hinzu.

## Was hier liegt

| Pfad | Inhalt |
|---|---|
| `appliance/answers/` | Das Offline-Werkzeug für Antworten. Es prüft ein Antwortdokument und gibt einen Plan aus. |
| `appliance/cmd/`, `appliance/layer/` | Der erste Start, die Host-Konsole und der berechtigte Update-Kanal. |
| `appliance/images/` | Das Image-Rezept (KIWI), der Aufbau von ISO, qcow2 und OVA sowie die festgelegte Build-Toolchain. |
| `appliance/selinux/` | Das SELinux-Richtlinienmodul und die Werkzeuge, die es erzeugen und prüfen. |
| `appliance/test/` | Die Boot-Testreihe und die Rezepttests. |
| `packaging/nfpm/`, `scripts/` | Die Definition des Basispakets und die Skripte des Paket-Repositorys. |

[`appliance/README.md`](/appliance/README.md) beschreibt das Antwortdokument, den ersten Start und die Host-Konsole im Detail.

## Erstellen und Testen

Das Rezept ist gegen den Produktquellcode in [olivaresai/olivares](https://github.com/olivaresai/olivares) geschrieben: Sein Go-Code importiert Pakete aus dem `core/` dieses Repositorys. Kopieren Sie die Verzeichnisse der obersten Ebene dieses Repositorys an denselben Pfaden in einen Checkout jenes Repositorys und führen Sie dann die Tests des Moduls in `appliance/` aus, das dafür einen eigenen Go-Workspace mitbringt:

```sh
git clone https://github.com/olivaresai/olivares-server
git clone --branch "$(awk '!/^#/ && NF {print $1}' olivares-server/RELEASE-VERSION)" https://github.com/olivaresai/olivares
cp -r olivares-server/appliance olivares-server/packaging olivares-server/scripts olivares/
cd olivares/appliance && go test ./...
```

Einige Rezepttests lesen die Release-Workflows des Builds, der die Images veröffentlicht. Diese Workflows und ihre Veröffentlichungshelfer werden mit der lizenzierten Distribution gepflegt; deshalb werden diese Tests hier übersprungen und laufen in jenem Build.

Zum Bauen eines Images brauchen Sie einen KVM-fähigen Host und die in `appliance/images/toolchain/` festgelegte Toolchain. Folgen Sie [`appliance/images/toolchain/README.md`](/appliance/images/toolchain/README.md).

## Gehostete Qualifizierung

Der Qualifizierungs-Workflow nimmt ein veröffentlichtes Release von Olivares AI Community (X.Y.Z, Standard <!-- release -->1.0.0<!-- /release -->). Er prüft das RPM, bevor er die Appliance-Pakete mit einem Einweg-Signaturschlüssel baut, und führt dann die Boot-Prüfungen von Image und Installer aus.

Cosign wird in einer festen Go-Modulversion installiert, die über die Modul-Prüfsummendatenbank von Go verifiziert wird. Release-Signaturen verwenden die schlüssellose Vertrauensbasis von Sigstore: Die Zertifikatsidentität muss `https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/<version>` sein, und ihr OIDC-Aussteller muss lauten: `https://token.actions.githubusercontent.com`. Damit sind der signierende Workflow und die Tag-Identität festgelegt, nicht ein gespeicherter öffentlicher Schlüssel. Die authentifizierte `checksums.txt` muss sowohl das heruntergeladene RPM als auch `release-commit.txt` abdecken. Das geklonte Produkt-Tag muss auf diesen aufgezeichneten Commit zeigen, bevor seine Module `core/` und `sdk/` in den Build eingehen; ein verschobenes Tag lässt die Qualifizierung scheitern. Fehler in einer Pipeline bleiben Fehler, auch wenn ihre Ausgabe mit `tee` gespeichert wird.

## Editionen und In-Place-Upgrades

Olivares AI Server installiert Olivares AI Community. Olivares AI Engineer und Olivares AI Business verwenden dasselbe lizenzierte Paket. Ein Vertrag für Olivares AI Enterprise legt die Funktionen und Leistungen fest, die ein Unternehmen zusätzlich zu Olivares AI Business vereinbart. Der Lizenzdienst und das lizenzierte Paket werden getrennt von diesem Rezept bereitgestellt.

Ist eine Lizenz installiert und der Server an den Kauf gebunden (`olivares license connect start`, vom Inhaber des Kaufs im Kundenportal freigegeben), lässt der Helfer `olivares-entitled-repo` des Images den Paketmanager diese Pakete aus dem Kanal abrufen, zu dem die Lizenz berechtigt, und `olivares-edition.service` tauscht auf der laufenden Appliance das Paket von Olivares AI Community gegen das Paket der lizenzierten Edition aus und behält dabei ihre Daten. Wird die Lizenz entfernt, wird zurückgetauscht. Kein Image enthält ein Paket von Olivares AI Engineer oder Olivares AI Business.

## Wie dieses Repository entsteht

Dieses Repository wird bei jedem Release aus dem Entwicklungsquellcode von Olivares AI erzeugt. Eröffnen Sie hier keine Pull Requests: Eine hier vorgenommene Änderung wird mit dem nächsten Release entfernt. Melden Sie Probleme und schlagen Sie Änderungen in [olivaresai/olivares](https://github.com/olivaresai/olivares/issues) vor.

## Lizenz

AGPL-3.0-only. Siehe `LICENSE`, `DISCLAIMER.md` und `NOTICE`. Um eine Schwachstelle zu melden, folgen Sie `SECURITY.md`.
