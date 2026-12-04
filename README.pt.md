<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Idiomas:** [English](./README.md) · [Español](./README.es.md) · [简体中文](./README.zh.md) · [Русский](./README.ru.md) · [日本語](./README.ja.md) · [Deutsch](./README.de.md) · [Français](./README.fr.md) · [Українська](./README.uk.md) · [한국어](./README.ko.md) · **Português**

# Olivares AI Server

<div align="center">
<a href="https://olivares.ai/server"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-hero-dark.webp">
  <img src="assets/server-hero-light.webp" alt="Olivares AI Server: um appliance AlmaLinux 10 na sua rede, ligado, a servir a consola do Olivares AI por HTTPS na porta 8443 a qualquer navegador" width="840">
</picture></a>
</div>

O **Olivares AI Server** é o appliance do Olivares AI™: uma imagem AlmaLinux 10 com SELinux em modo enforcing que instala o Olivares AI e a sua consola web na porta `8443`, uma consola local para o próprio anfitrião e a configuração do primeiro arranque, que inicia o produto. Instale-o uma vez em hardware ou numa máquina virtual, e todas as pessoas da sua rede usam as ferramentas de IA oficiais e os modelos locais a partir de qualquer navegador, sem nada instalado nos seus computadores.

Este repositório contém a **receita** do appliance Olivares AI Community: as fontes, as definições de imagem, as unidades de serviço, a política SELinux e os testes a partir dos quais a imagem é construída.

## Formatos de imagem

| Formato | Use-o quando | O primeiro administrador vem de |
|---|---|---|
| **ISO** (instalador Anaconda) | Instala em hardware ou numa máquina virtual e quer escolher o disco, o nome de anfitrião e o administrador no instalador. | O ecrã de criação de utilizador do instalador |
| Disco **qcow2** | Executa-o como máquina virtual em KVM, libvirt ou Proxmox. | Um seed do cloud-init, ou a primeira execução da consola do produto se não lhe der nenhum seed |
| **OVA** | Importa-o para um hipervisor que lê OVF. | Um seed do cloud-init, a propriedade `olivares-appliance-answers` do OVA, ou a primeira execução da consola do produto |

Aquilo de que a máquina precisa, o documento de respostas para uma instalação não assistida, as portas e as atualizações: [`appliance/INSTALL.md`](/appliance/INSTALL.md).

## Descarregar e verificar uma imagem

Descarregue a imagem (ISO, qcow2 ou OVA), `SHA256SUMS-server`, `SHA256SUMS-server.sig` e `SHA256SUMS-server.pem` do mesmo lançamento a partir de <!-- release -->[downloads.olivares.ai/server/1.0.0](https://downloads.olivares.ai/server/1.0.0/)<!-- /release -->. Um ficheiro de um lançamento do GitHub não pode ultrapassar 2 GiB, por isso as imagens são servidas a partir daí. O [lançamento do Server](https://github.com/olivaresai/olivares-server/releases) no GitHub contém os mesmos ficheiros de somas de verificação, as notas de lançamento e uma ligação para cada imagem.

Antes de gravar uma ISO num suporte de instalação ou de arrancar uma imagem de disco, siga [Verificar uma imagem do Server](https://docs.olivares.ai/how-to/verify-a-release/#verifying-a-server-image):

1. Verifique a assinatura cosign de `SHA256SUMS-server` com a identidade do fluxo de trabalho do Server na etiqueta do lançamento.
2. Confirme o SHA-256 da sua ISO, qcow2 ou OVA com essa tabela autenticada.

A identidade de assinatura do Server difere da identidade de assinatura dos RPM do Olivares AI Community descrita em [Qualificação alojada](#qualificação-alojada).

## Do arranque ao navegador

1. **Instale ou arranque a imagem** numa máquina com ligação de rede: instale a ISO, ou arranque a imagem de disco qcow2 ou OVA (o [`appliance/INSTALL.md`](/appliance/INSTALL.md) cobre cada uma, e as instalações não assistidas com um documento de respostas).
2. **Leia o ecrã do próprio anfitrião.** Mostra o endereço de configuração, `https://ADDRESS:8443/setup`, e a impressão digital da autoridade de certificação do próprio servidor, sobre a qual o seu navegador avisa até confiar nela.
3. **Leia o token de configuração de utilização única.** Num anfitrião instalado, execute `sudo cat /var/lib/olivares-appliance/setup-token`. Uma imagem de disco sem administrador do anfitrião mostra o token no seu próprio ecrã.
4. **Abra o endereço a partir de outra máquina,** compare a impressão digital da autoridade de certificação com a do ecrã do anfitrião, confie nela, introduza o token de configuração e crie o primeiro administrador.
5. **Ligue uma ferramenta e convide a sua equipa.** Inicie sessão numa ferramenta de IA ou adicione um modelo local em **Ferramentas de IA**, inicie uma sessão e adicione pessoas em **Pessoas**.

## O que existe aqui

| Caminho | Conteúdo |
|---|---|
| `appliance/answers/` | A ferramenta offline de respostas. Valida um documento de respostas e apresenta um plano. |
| `appliance/cmd/`, `appliance/layer/` | O primeiro arranque, a consola do anfitrião e o canal de atualizações com direito. |
| `appliance/images/` | A receita da imagem (KIWI), a montagem de ISO, qcow2 e OVA, e a cadeia de ferramentas de construção fixada. |
| `appliance/selinux/` | O módulo de política SELinux e as ferramentas que o geram e verificam. |
| `appliance/test/` | A bateria de testes de arranque e os testes da receita. |
| `packaging/nfpm/`, `scripts/` | A definição do pacote base e os scripts do repositório de pacotes. |

O [`appliance/README.md`](/appliance/README.md) documenta em pormenor o documento de respostas, o primeiro arranque e a consola do anfitrião.

## Construir e testar

A receita é escrita em função do código-fonte do produto em [olivaresai/olivares](https://github.com/olivaresai/olivares): o seu código Go importa pacotes do `core/` desse repositório. Copie os diretórios de nível superior deste repositório para uma cópia de trabalho desse repositório, nos mesmos caminhos, e execute depois os testes do módulo a partir de `appliance/`, que traz o seu próprio espaço de trabalho Go para este fim:

```sh
git clone https://github.com/olivaresai/olivares-server
git clone --branch "$(awk '!/^#/ && NF {print $1}' olivares-server/RELEASE-VERSION)" https://github.com/olivaresai/olivares
cp -r olivares-server/appliance olivares-server/packaging olivares-server/scripts olivares/
cd olivares/appliance && go test ./...
```

Alguns testes da receita leem os fluxos de trabalho de lançamento da construção que publica as imagens. Esses fluxos e os respetivos auxiliares de publicação são mantidos com a distribuição licenciada, pelo que esses testes são ignorados aqui e são executados nessa construção.

Construir uma imagem exige um anfitrião com capacidade KVM e a cadeia de ferramentas fixada em `appliance/images/toolchain/`. Siga [`appliance/images/toolchain/README.md`](/appliance/images/toolchain/README.md).

## Qualificação alojada

O fluxo de trabalho de qualificação recebe um lançamento publicado do Olivares AI Community (X.Y.Z, por omissão <!-- release -->1.0.0<!-- /release -->). Verifica o RPM antes de construir os pacotes do appliance com uma chave de assinatura descartável e depois executa as verificações de arranque da imagem e do instalador.

O Cosign é instalado numa versão fixa do módulo Go, verificada através da base de dados de somas de verificação de módulos do Go. As assinaturas dos lançamentos usam a raiz de confiança sem chave do Sigstore: a identidade do certificado tem de ser `https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/<version>` e o seu emissor OIDC tem de ser `https://token.actions.githubusercontent.com`. Isto fixa o fluxo de trabalho de assinatura e a identidade da etiqueta, não uma chave pública armazenada. O `checksums.txt` autenticado tem de abranger tanto o RPM descarregado como o `release-commit.txt`. A etiqueta do produto clonada tem de resolver para esse commit registado antes de os seus módulos `core/` e `sdk/` entrarem na construção; uma etiqueta movida faz falhar a qualificação. As falhas de um pipeline continuam a ser falhas mesmo quando a sua saída é guardada com `tee`.

## Edições e atualizações no local

O Olivares AI Server instala o Olivares AI Community. O Olivares AI Engineer e o Olivares AI Business utilizam o mesmo pacote licenciado. Um contrato Olivares AI Enterprise especifica as capacidades e o serviço que uma empresa acorda além do Olivares AI Business. O serviço de licenciamento e o pacote licenciado são distribuídos separadamente desta receita.

Com uma licença instalada e o servidor associado à compra (`olivares license connect start`, aprovado pelo titular da compra no portal do cliente), o auxiliar `olivares-entitled-repo` da imagem permite que o gestor de pacotes obtenha esses pacotes do canal a que a licença dá direito, e o `olivares-edition.service` substitui o pacote do Olivares AI Community pelo pacote da edição licenciada no appliance em execução, mantendo os respetivos dados. Ao remover a licença, a substituição é revertida. Nenhuma imagem contém um pacote do Olivares AI Engineer ou do Olivares AI Business.

## Como este repositório é feito

Este repositório é gerado a partir do código-fonte de desenvolvimento do Olivares AI em cada lançamento. Não abra pull requests aqui: uma alteração feita aqui é removida pelo lançamento seguinte. Comunique problemas e proponha alterações em [olivaresai/olivares](https://github.com/olivaresai/olivares/issues).

## Licença

AGPL-3.0-only. Consulte `LICENSE`, `DISCLAIMER.md` e `NOTICE`. Para comunicar uma vulnerabilidade, siga `SECURITY.md`.
