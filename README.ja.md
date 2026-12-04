<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**言語:** [English](./README.md) · [Español](./README.es.md) · [简体中文](./README.zh.md) · [Русский](./README.ru.md) · **日本語** · [Deutsch](./README.de.md) · [Français](./README.fr.md) · [Українська](./README.uk.md) · [한국어](./README.ko.md) · [Português](./README.pt.md)

# Olivares AI Server

<div align="center">
<a href="https://olivares.ai/server"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-hero-dark.webp">
  <img src="assets/server-hero-light.webp" alt="Olivares AI Server: ネットワーク上でオンラインになっている AlmaLinux 10 アプライアンス。ポート 8443 の HTTPS で、どのブラウザーにも Olivares AI コンソールを提供しています" width="840">
</picture></a>
</div>

**Olivares AI Server** は Olivares AI™ のアプライアンスです。SELinux を enforcing にした AlmaLinux 10 のイメージで、Olivares AI とその Web コンソール（ポート `8443`）、ホスト自身のためのローカルコンソール、そして製品を起動する初回起動時のセットアップをインストールします。ハードウェアまたは仮想マシンに一度インストールすれば、ネットワーク上の全員が、どのブラウザーからでも公式の AI ツールとローカルモデルを使えます。各自のデスクトップには何もインストールしません。

このリポジトリには、Olivares AI Community アプライアンスの**レシピ**があります。イメージのビルド元となるソース、イメージ定義、サービスユニット、SELinux ポリシー、テストです。

## イメージの形式

| 形式 | 使う場面 | 最初の管理者の作成元 |
|---|---|---|
| **ISO**（Anaconda インストーラー） | ハードウェアまたは仮想マシンにインストールし、ディスク、ホスト名、管理者をインストーラーで選びたい場合。 | インストーラーのユーザー作成画面 |
| **qcow2** ディスク | KVM、libvirt、Proxmox で仮想マシンとして実行する場合。 | cloud-init のシード。シードを与えない場合は製品コンソールの初回実行 |
| **OVA** | OVF を読み込めるハイパーバイザーにインポートする場合。 | cloud-init のシード、OVA の `olivares-appliance-answers` プロパティ、または製品コンソールの初回実行 |

マシンに必要なもの、無人インストールのための回答ドキュメント、ポート、更新: [`appliance/INSTALL.md`](/appliance/INSTALL.md)。

## イメージのダウンロードと検証

同じリリースのイメージ（ISO、qcow2、OVA）、`SHA256SUMS-server`、`SHA256SUMS-server.sig`、`SHA256SUMS-server.pem` を <!-- release -->[downloads.olivares.ai/server/1.0.0](https://downloads.olivares.ai/server/1.0.0/)<!-- /release --> からダウンロードしてください。GitHub リリースのファイルは 2 GiB を超えられないため、イメージはこちらから配信されます。GitHub の [Server リリース](https://github.com/olivaresai/olivares-server/releases) には、同じチェックサムファイル、リリースノート、各イメージへのリンクがあります。

ISO をインストールメディアに書き込む前、またはディスクイメージを起動する前に、[Server イメージを検証する](https://docs.olivares.ai/how-to/verify-a-release/#verifying-a-server-image) に従ってください:

1. リリースタグにおける Server ワークフローの ID で、`SHA256SUMS-server` の cosign 署名を検証します。
2. その認証済みの表と照合して、ISO、qcow2、OVA の SHA-256 を確認します。

Server の署名 ID は、[ホスト環境での適格性確認](#ホスト環境での適格性確認)で説明する Olivares AI Community の RPM の署名 ID とは異なります。

## 起動からブラウザーまで

1. **イメージをインストールまたは起動します。** ネットワークにつながったマシンで、ISO をインストールするか、qcow2 または OVA のディスクイメージを起動します（[`appliance/INSTALL.md`](/appliance/INSTALL.md) で、それぞれの方法と、回答ドキュメントによる無人インストールを説明しています）。
2. **ホスト自身の画面を読みます。** セットアップのアドレス `https://ADDRESS:8443/setup` と、サーバー独自の認証局のフィンガープリントが表示されます。この認証局を信頼するまで、ブラウザーは警告を出します。
3. **1 回限りのセットアップトークンを読み取ります。** インストール済みのホストでは `sudo cat /var/lib/olivares-appliance/setup-token` を実行します。ホスト管理者のいないディスクイメージでは、トークンがそのマシン自身の画面に表示されます。
4. **別のマシンからそのアドレスを開き、** 認証局のフィンガープリントをホストの画面と照合して信頼し、セットアップトークンを入力して最初の管理者を作成します。
5. **ツールを接続し、チームを招待します。** **AI ツール**で AI ツールにサインインするかローカルモデルを追加し、セッションを開始して、**ユーザー**で使う人を追加します。

## ここにあるもの

| パス | 内容 |
|---|---|
| `appliance/answers/` | オフラインの回答ツールです。回答ドキュメントを一つ検証し、計画を表示します。 |
| `appliance/cmd/`, `appliance/layer/` | 初回起動、ホストコンソール、ライセンスによる更新チャネルです。 |
| `appliance/images/` | イメージのレシピ（KIWI）、ISO、qcow2、OVA の組み立て、そして固定されたビルドツールチェーンです。 |
| `appliance/selinux/` | SELinux ポリシーモジュールと、それを生成して検査するツールです。 |
| `appliance/test/` | 起動テスト群とレシピのテストです。 |
| `packaging/nfpm/`, `scripts/` | ベースパッケージの定義と、パッケージリポジトリのスクリプトです。 |

[`appliance/README.md`](/appliance/README.md) には、回答ドキュメント、初回起動、ホストコンソールの詳細を記載しています。

## ビルドとテスト

このレシピは [olivaresai/olivares](https://github.com/olivaresai/olivares) の製品ソースを前提に書かれています。Go コードはそのリポジトリの `core/` からパッケージをインポートします。このリポジトリのトップレベルのディレクトリを、そのリポジトリのチェックアウトに同じパスでコピーし、`appliance/` からモジュールのテストを実行してください。このディレクトリには、この目的のための独自の Go ワークスペースがあります。

```sh
git clone https://github.com/olivaresai/olivares-server
git clone --branch "$(awk '!/^#/ && NF {print $1}' olivares-server/RELEASE-VERSION)" https://github.com/olivaresai/olivares
cp -r olivares-server/appliance olivares-server/packaging olivares-server/scripts olivares/
cd olivares/appliance && go test ./...
```

一部のレシピのテストは、イメージを公開するビルドのリリースワークフローを読み取ります。それらのワークフローと公開用ヘルパーはライセンス版ディストリビューションとともに管理されているため、これらのテストはここではスキップされ、そのビルドで実行されます。

イメージのビルドには、KVM を使えるホストと、`appliance/images/toolchain/` に固定されたツールチェーンが必要です。[`appliance/images/toolchain/README.md`](/appliance/images/toolchain/README.md) に従ってください。

## ホスト環境での適格性確認

適格性確認ワークフローは、公開済みの Olivares AI Community リリース（X.Y.Z、既定は <!-- release -->1.0.0<!-- /release -->）を対象にします。使い捨ての署名鍵でアプライアンスのパッケージをビルドする前に RPM を検証し、その後、イメージとインストーラーの起動チェックを実行します。

Cosign は固定された Go モジュールのバージョンでインストールされ、Go のモジュールチェックサムデータベースで検証されます。リリースの署名は Sigstore のキーレスな信頼ルートを使います。証明書の ID は `https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/<version>` で、その OIDC 発行者は `https://token.actions.githubusercontent.com` でなければなりません。これにより固定されるのは、保存された公開鍵ではなく、署名するワークフローとタグの ID です。認証済みの `checksums.txt` は、ダウンロードした RPM と `release-commit.txt` の両方を対象にしていなければなりません。クローンした製品タグは、その `core/` と `sdk/` のモジュールがビルドに入る前に、記録されたそのコミットを指していなければなりません。移動されたタグは適格性確認に失敗します。パイプラインの失敗は、その出力を `tee` で保存した場合でも失敗のままです。

## エディションとインプレースアップグレード

Olivares AI Server は Olivares AI Community をインストールします。Olivares AI Engineer と Olivares AI Business は同じライセンス対象パッケージを使います。Olivares AI Enterprise の契約では、Olivares AI Business に追加する機能とサービスを企業と合意します。ライセンスサービスとライセンス対象パッケージは、このレシピとは別に配布されます。

ライセンスをインストールし、サーバーを購入に紐づける（`olivares license connect start` を実行し、購入の所有者が顧客ポータルで承認する）と、イメージの `olivares-entitled-repo` ヘルパーにより、パッケージマネージャーがそのライセンスで利用できるチャネルからそれらのパッケージを取得できるようになり、`olivares-edition.service` が、稼働中のアプライアンスで Olivares AI Community のパッケージをライセンスされたエディションのパッケージに入れ替えます。データはそのまま保持されます。ライセンスを削除すると元に戻ります。Olivares AI Engineer や Olivares AI Business のパッケージを含むイメージはありません。

## このリポジトリの作られ方

このリポジトリは、リリースごとに Olivares AI の開発ソースから生成されます。ここにプルリクエストを送らないでください。ここで行った変更は次のリリースで削除されます。問題の報告と変更の提案は [olivaresai/olivares](https://github.com/olivaresai/olivares/issues) にお願いします。

## ライセンス

AGPL-3.0-only です。`LICENSE`、`DISCLAIMER.md`、`NOTICE` を参照してください。脆弱性を報告するには、`SECURITY.md` に従ってください。
