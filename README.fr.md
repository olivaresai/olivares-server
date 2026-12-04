<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Langues :** [English](./README.md) · [Español](./README.es.md) · [简体中文](./README.zh.md) · [Русский](./README.ru.md) · [日本語](./README.ja.md) · [Deutsch](./README.de.md) · **Français** · [Українська](./README.uk.md) · [한국어](./README.ko.md) · [Português](./README.pt.md)

# Olivares AI Server

<div align="center">
<a href="https://olivares.ai/server"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-hero-dark.webp">
  <img src="assets/server-hero-light.webp" alt="Olivares AI Server : une appliance AlmaLinux 10 sur votre réseau, en ligne, qui sert la console Olivares AI en HTTPS sur le port 8443 à n'importe quel navigateur" width="840">
</picture></a>
</div>

**Olivares AI Server** est l'appliance d'Olivares AI™ : une image AlmaLinux 10 avec SELinux en mode enforcing qui installe Olivares AI et sa console web sur le port `8443`, une console locale pour l'hôte lui-même, et la configuration au premier démarrage qui lance le produit. Installez-la une fois sur du matériel ou une machine virtuelle, et tout le monde sur votre réseau utilise les outils d'IA officiels et les modèles locaux depuis n'importe quel navigateur, sans rien installer sur les postes.

Ce dépôt contient la **recette** de l'appliance Olivares AI Community : les sources, les définitions d'image, les unités de service, la politique SELinux et les tests à partir desquels l'image est construite.

## Formats d'image

| Format | À utiliser quand | Le premier administrateur provient de |
|---|---|---|
| **ISO** (installateur Anaconda) | Vous installez sur du matériel ou une machine virtuelle et voulez choisir le disque, le nom d'hôte et l'administrateur dans l'installateur. | L'écran de création d'utilisateur de l'installateur |
| Disque **qcow2** | Vous l'exécutez comme machine virtuelle sur KVM, libvirt ou Proxmox. | Un seed cloud-init, ou le premier lancement de la console du produit si vous ne lui en donnez pas |
| **OVA** | Vous l'importez dans un hyperviseur qui lit l'OVF. | Un seed cloud-init, la propriété `olivares-appliance-answers` de l'OVA, ou le premier lancement de la console du produit |

Ce dont la machine a besoin, le document de réponses pour une installation sans surveillance, les ports et les mises à jour : [`appliance/INSTALL.md`](/appliance/INSTALL.md).

## Télécharger et vérifier une image

Téléchargez l'image (ISO, qcow2 ou OVA), `SHA256SUMS-server`, `SHA256SUMS-server.sig` et `SHA256SUMS-server.pem` de la même version depuis <!-- release -->[downloads.olivares.ai/server/1.0.0](https://downloads.olivares.ai/server/1.0.0/)<!-- /release -->. Un fichier d'une version GitHub ne peut pas dépasser 2 Gio, c'est pourquoi les images sont servies depuis cette adresse. La [version d'Olivares AI Server](https://github.com/olivaresai/olivares-server/releases) sur GitHub contient les mêmes fichiers de sommes de contrôle, les notes de version et un lien vers chaque image.

Avant d'écrire une ISO sur un support d'installation ou de démarrer une image disque, suivez [Vérifier une image d'Olivares AI Server](https://docs.olivares.ai/how-to/verify-a-release/#verifying-a-server-image) :

1. Vérifiez la signature cosign de `SHA256SUMS-server` avec l'identité du workflow d'Olivares AI Server sur le tag de la version.
2. Contrôlez le SHA-256 de votre ISO, qcow2 ou OVA par rapport à cette table authentifiée.

L'identité de signature d'Olivares AI Server diffère de l'identité de signature des RPM d'Olivares AI Community décrite sous [Qualification hébergée](#qualification-hébergée).

## Du démarrage au navigateur

1. **Installez ou démarrez l'image** sur une machine reliée au réseau : installez l'ISO, ou démarrez l'image disque qcow2 ou OVA ([`appliance/INSTALL.md`](/appliance/INSTALL.md) couvre chaque cas, ainsi que les installations sans surveillance avec un document de réponses).
2. **Lisez l'écran de l'hôte lui-même.** Il affiche l'adresse de configuration, `https://ADDRESS:8443/setup`, et l'empreinte de l'autorité de certification propre au serveur, au sujet de laquelle votre navigateur vous avertit tant que vous ne lui faites pas confiance.
3. **Lisez le jeton de configuration à usage unique.** Sur un hôte installé, exécutez `sudo cat /var/lib/olivares-appliance/setup-token`. Une image disque sans administrateur de l'hôte affiche le jeton sur son propre écran.
4. **Ouvrez l'adresse depuis une autre machine,** comparez l'empreinte de l'autorité de certification avec l'écran de l'hôte, faites-lui confiance, saisissez le jeton de configuration et créez le premier administrateur.
5. **Connectez un outil et invitez votre équipe.** Connectez un outil d'IA ou ajoutez un modèle local sous **Outils d’IA**, démarrez une session, et ajoutez des personnes sous **Personnes**.

## Contenu du dépôt

| Chemin | Contenu |
|---|---|
| `appliance/answers/` | L'outil hors ligne de réponses. Il valide un document de réponses et affiche un plan. |
| `appliance/cmd/`, `appliance/layer/` | Le premier démarrage, la console de l'hôte et le canal de mises à jour sous licence. |
| `appliance/images/` | La recette de l'image (KIWI), l'assemblage de l'ISO, du qcow2 et de l'OVA, et la chaîne d'outils de construction figée. |
| `appliance/selinux/` | Le module de politique SELinux et les outils qui le génèrent et le vérifient. |
| `appliance/test/` | La batterie de tests de démarrage et les tests de la recette. |
| `packaging/nfpm/`, `scripts/` | La définition du paquet de base et les scripts du dépôt de paquets. |

[`appliance/README.md`](/appliance/README.md) décrit en détail le document de réponses, le premier démarrage et la console de l'hôte.

## Construction et tests

La recette est écrite pour le code source du produit dans [olivaresai/olivares](https://github.com/olivaresai/olivares) : son code Go importe des paquets du répertoire `core/` de ce dépôt. Copiez les répertoires de premier niveau de ce dépôt dans une copie de travail de l'autre dépôt, aux mêmes chemins, puis exécutez les tests du module depuis `appliance/`, qui dispose de son propre espace de travail Go à cet effet :

```sh
git clone https://github.com/olivaresai/olivares-server
git clone --branch "$(awk '!/^#/ && NF {print $1}' olivares-server/RELEASE-VERSION)" https://github.com/olivaresai/olivares
cp -r olivares-server/appliance olivares-server/packaging olivares-server/scripts olivares/
cd olivares/appliance && go test ./...
```

Certains tests de la recette lisent les workflows de publication de la construction qui publie les images. Ces workflows et leurs assistants de publication sont maintenus avec la distribution sous licence ; ces tests sont donc ignorés ici et s'exécutent dans cette construction.

Construire une image demande un hôte compatible KVM et la chaîne d'outils figée dans `appliance/images/toolchain/`. Suivez [`appliance/images/toolchain/README.md`](/appliance/images/toolchain/README.md).

## Qualification hébergée

Le workflow de qualification prend une version publiée d'Olivares AI Community (X.Y.Z, par défaut <!-- release -->1.0.0<!-- /release -->). Il vérifie le RPM avant de construire les paquets de l'appliance avec une clé de signature jetable, puis exécute les contrôles de démarrage de l'image et de l'installateur.

Cosign est installé dans une version fixe du module Go, vérifiée par la base de données des sommes de contrôle des modules Go. Les signatures des versions utilisent la racine de confiance sans clé de Sigstore : l'identité du certificat doit être `https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/<version>` et son émetteur OIDC doit être `https://token.actions.githubusercontent.com`. Cela fige le workflow de signature et l'identité du tag, et non une clé publique stockée. Le fichier `checksums.txt` authentifié doit couvrir à la fois le RPM téléchargé et `release-commit.txt`. Le tag du produit cloné doit pointer vers ce commit enregistré avant que ses modules `core/` et `sdk/` n'entrent dans la construction ; un tag déplacé fait échouer la qualification. Les échecs d'un pipeline restent des échecs même lorsque leur sortie est enregistrée avec `tee`.

## Éditions et mises à niveau sur place

Olivares AI Server installe Olivares AI Community. Olivares AI Engineer et Olivares AI Business utilisent le même paquet sous licence. Un contrat Olivares AI Enterprise précise les fonctionnalités et les services que l'entreprise convient d'ajouter à Olivares AI Business. Le service de licences et le paquet sous licence sont distribués séparément de cette recette.

Lorsqu'une licence est installée et que le serveur est lié à l'achat (`olivares license connect start`, approuvé par le propriétaire de l'achat dans le portail client), l'assistant `olivares-entitled-repo` de l'image permet au gestionnaire de paquets de récupérer ces paquets depuis le canal auquel la licence donne droit, et `olivares-edition.service` remplace le paquet Olivares AI Community par le paquet de l'édition sous licence sur l'appliance en fonctionnement, en conservant ses données. La suppression de la licence rétablit le paquet Olivares AI Community. Aucune image ne contient de paquet Olivares AI Engineer ou Olivares AI Business.

## Comment ce dépôt est produit

Ce dépôt est généré à partir du code source de développement d'Olivares AI à chaque version. N'ouvrez pas de pull requests ici : une modification faite ici est supprimée à la version suivante. Signalez les problèmes et proposez les modifications dans [olivaresai/olivares](https://github.com/olivaresai/olivares/issues).

## Licence

AGPL-3.0-only. Voir `LICENSE`, `DISCLAIMER.md` et `NOTICE`. Pour signaler une vulnérabilité, suivez `SECURITY.md`.
