<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**语言:** [English](./README.md) · [Español](./README.es.md) · **简体中文** · [Русский](./README.ru.md) · [日本語](./README.ja.md) · [Deutsch](./README.de.md) · [Français](./README.fr.md) · [Українська](./README.uk.md) · [한국어](./README.ko.md) · [Português](./README.pt.md)

# Olivares AI Server

<div align="center">
<a href="https://olivares.ai/server"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-hero-dark.webp">
  <img src="assets/server-hero-light.webp" alt="Olivares AI Server：你网络中的一台 AlmaLinux 10 一体机，已上线，通过 8443 端口以 HTTPS 向任意浏览器提供 Olivares AI 控制台" width="840">
</picture></a>
</div>

**Olivares AI Server** 是 Olivares AI™ 一体机：一个以 enforcing 模式启用 SELinux 的 AlmaLinux 10 镜像，它会安装 Olivares AI 及其位于 `8443` 端口的 Web 控制台、供主机本身使用的本地控制台，以及启动产品的首次启动设置。在物理硬件或虚拟机上安装一次，你网络中的每个人就能从任意浏览器使用官方 AI 工具和本地模型，桌面电脑上无需安装任何东西。

本仓库存放 Olivares AI Community 一体机的**配方**：构建该镜像所用的源码、镜像定义、服务单元、SELinux 策略和测试。

## 镜像格式

| 格式 | 适用场景 | 第一个管理员来自 |
|---|---|---|
| **ISO**（Anaconda 安装程序） | 你在物理硬件或虚拟机上安装，并希望在安装程序中选择磁盘、主机名和管理员。 | 安装程序的用户创建界面 |
| **qcow2** 磁盘 | 你在 KVM、libvirt 或 Proxmox 上将其作为虚拟机运行。 | cloud-init 种子；如果不提供种子，则来自产品控制台的首次运行 |
| **OVA** | 你将其导入可读取 OVF 的虚拟机管理程序。 | cloud-init 种子、OVA 的 `olivares-appliance-answers` 属性，或产品控制台的首次运行 |

机器需要什么、用于无人值守安装的应答文档、端口以及更新：[`appliance/INSTALL.md`](/appliance/INSTALL.md)。

## 下载和验证镜像

从 <!-- release -->[downloads.olivares.ai/server/1.0.0](https://downloads.olivares.ai/server/1.0.0/)<!-- /release --> 下载同一发布的镜像（ISO、qcow2 或 OVA）、`SHA256SUMS-server`、`SHA256SUMS-server.sig` 和 `SHA256SUMS-server.pem`。GitHub 发布中的文件不能超过 2 GiB，因此镜像从那里提供。GitHub 上的 [Server 发布](https://github.com/olivaresai/olivares-server/releases)包含相同的校验和文件、发布说明以及指向每个镜像的链接。

在把 ISO 写入安装介质或启动磁盘镜像之前，请按照[验证 Server 镜像](https://docs.olivares.ai/how-to/verify-a-release/#verifying-a-server-image)操作：

1. 用 Server 工作流在该发布标签上的身份，验证 `SHA256SUMS-server` 的 cosign 签名。
2. 对照这张经过认证的表，检查你的 ISO、qcow2 或 OVA 的 SHA-256。

Server 的签名身份与[托管资格验证](#托管资格验证)中所述的 Olivares AI Community RPM 签名身份不同。

## 从启动到浏览器

1. **安装或启动镜像**：在一台已联网的机器上安装 ISO，或启动 qcow2 或 OVA 磁盘镜像（[`appliance/INSTALL.md`](/appliance/INSTALL.md) 分别介绍了每一种方式，以及使用应答文档的无人值守安装）。
2. **查看主机自己的屏幕。** 它显示设置地址 `https://ADDRESS:8443/setup`，以及服务器自有证书颁发机构的指纹；在你信任该机构之前，浏览器会发出警告。
3. **读取一次性设置令牌。** 在已安装的主机上，运行 `sudo cat /var/lib/olivares-appliance/setup-token`。没有主机管理员的磁盘镜像会在它自己的屏幕上显示该令牌。
4. **从另一台机器打开该地址，** 将证书颁发机构的指纹与主机屏幕上的指纹比对，信任它，输入设置令牌并创建第一个管理员。
5. **连接一个工具并邀请你的团队。** 在 **AI 工具** 下登录一个 AI 工具或添加本地模型，启动一个会话，并在 **人员** 下添加人员。

## 这里有什么

| 路径 | 内容 |
|---|---|
| `appliance/answers/` | 离线应答工具。它验证一份应答文档并输出计划。 |
| `appliance/cmd/`, `appliance/layer/` | 首次启动、主机控制台和授权更新通道。 |
| `appliance/images/` | 镜像配方（KIWI）、ISO、qcow2 和 OVA 的组装，以及固定版本的构建工具链。 |
| `appliance/selinux/` | SELinux 策略模块，以及生成和检查它的工具。 |
| `appliance/test/` | 启动测试集和配方测试。 |
| `packaging/nfpm/`, `scripts/` | 基础软件包定义，以及软件包仓库脚本。 |

[`appliance/README.md`](/appliance/README.md) 详细说明应答文档、首次启动和主机控制台。

## 构建和测试

该配方是针对产品源码 [olivaresai/olivares](https://github.com/olivaresai/olivares) 编写的：其 Go 代码从该仓库的 `core/` 导入软件包。请把本仓库的顶层目录按相同路径复制到该仓库的检出副本中，然后在 `appliance/` 下运行该模块的测试；该目录为此带有自己的 Go 工作区：

```sh
git clone https://github.com/olivaresai/olivares-server
git clone --branch "$(awk '!/^#/ && NF {print $1}' olivares-server/RELEASE-VERSION)" https://github.com/olivaresai/olivares
cp -r olivares-server/appliance olivares-server/packaging olivares-server/scripts olivares/
cd olivares/appliance && go test ./...
```

部分配方测试会读取发布镜像的构建所用的发布工作流。这些工作流及其发布辅助程序随许可分发版本一同维护，因此这些测试在此处跳过，在该构建中运行。

构建镜像需要支持 KVM 的主机，以及固定在 `appliance/images/toolchain/` 中的工具链。请按照 [`appliance/images/toolchain/README.md`](/appliance/images/toolchain/README.md) 操作。

## 托管资格验证

资格验证工作流接受一个已发布的 Olivares AI Community 版本（X.Y.Z，默认 <!-- release -->1.0.0<!-- /release -->）。它先验证 RPM，再用一次性签名密钥构建一体机软件包，然后运行镜像和安装程序的启动检查。

Cosign 以固定的 Go 模块版本安装，并通过 Go 的模块校验和数据库验证。发布签名使用 Sigstore 的无密钥信任根：证书身份必须是 `https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/<version>`，其 OIDC 签发者必须是 `https://token.actions.githubusercontent.com`。这固定的是签名工作流和标签身份，而不是存储的公钥。经过认证的 `checksums.txt` 必须同时覆盖下载的 RPM 和 `release-commit.txt`。克隆的产品标签必须解析到该记录的提交，其 `core/` 和 `sdk/` 模块才能进入构建；被移动的标签会使资格验证失败。即使用 `tee` 保存了输出，流水线失败仍然是失败。

## 版本与就地升级

Olivares AI Server 安装的是 Olivares AI Community。Olivares AI Engineer 和 Olivares AI Business 使用同一个授权软件包。企业通过 Olivares AI Enterprise 合同约定在 Olivares AI Business 基础上增加的功能与服务。许可服务和授权软件包与本配方分别分发。

安装许可证并将服务器绑定到该购买（`olivares license connect start`，由购买所有者在客户门户中批准）后，镜像的 `olivares-entitled-repo` 辅助程序会让软件包管理器从该许可证所授权的渠道获取这些软件包，而 `olivares-edition.service` 会在运行中的一体机上把 Olivares AI Community 软件包换成所许可版本的软件包，并保留其数据。移除许可证后会换回。没有任何镜像包含 Olivares AI Engineer 或 Olivares AI Business 软件包。

## 本仓库如何生成

本仓库在每次发布时由 Olivares AI 开发源码生成。请不要在此处提交拉取请求：在此处所做的更改会被下一次发布删除。请在 [olivaresai/olivares](https://github.com/olivaresai/olivares/issues) 报告问题并提出更改建议。

## 许可证

AGPL-3.0-only。参见 `LICENSE`、`DISCLAIMER.md` 和 `NOTICE`。要报告漏洞，请按照 `SECURITY.md` 操作。
