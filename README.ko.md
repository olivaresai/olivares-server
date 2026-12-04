<!-- SPDX-FileCopyrightText: 2026 Olivares AI -->
<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**언어:** [English](./README.md) · [Español](./README.es.md) · [简体中文](./README.zh.md) · [Русский](./README.ru.md) · [日本語](./README.ja.md) · [Deutsch](./README.de.md) · [Français](./README.fr.md) · [Українська](./README.uk.md) · **한국어** · [Português](./README.pt.md)

# Olivares AI Server

<div align="center">
<a href="https://olivares.ai/server"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/server-hero-dark.webp">
  <img src="assets/server-hero-light.webp" alt="Olivares AI Server: 네트워크에 연결된 AlmaLinux 10 어플라이언스가 온라인 상태로, 8443 포트에서 HTTPS로 Olivares AI 콘솔을 어떤 브라우저에든 제공하는 모습" width="840">
</picture></a>
</div>

**Olivares AI Server**는 Olivares AI™ 어플라이언스입니다. SELinux가 enforcing 모드인 AlmaLinux 10 이미지로, Olivares AI와 `8443` 포트의 웹 콘솔, 호스트 자체를 위한 로컬 콘솔, 제품을 시작하는 최초 부팅 설정을 설치합니다. 하드웨어나 가상 머신에 한 번 설치하면 네트워크의 모든 사람이 데스크톱에 아무것도 설치하지 않고 어떤 브라우저에서든 공식 AI 도구와 로컬 모델을 사용합니다.

이 저장소에는 Olivares AI Community 어플라이언스의 **레시피**가 들어 있습니다. 이미지를 빌드하는 데 쓰이는 소스, 이미지 정의, 서비스 유닛, SELinux 정책, 테스트입니다.

## 이미지 형식

| 형식 | 사용하는 경우 | 첫 번째 관리자를 만드는 곳 |
|---|---|---|
| **ISO** (Anaconda 설치 프로그램) | 하드웨어나 가상 머신에 설치하며, 설치 프로그램에서 디스크, 호스트 이름, 관리자를 정하려는 경우. | 설치 프로그램의 사용자 생성 화면 |
| **qcow2** 디스크 | KVM, libvirt 또는 Proxmox에서 가상 머신으로 실행하는 경우. | cloud-init 시드, 또는 시드를 주지 않으면 제품 콘솔의 첫 실행 |
| **OVA** | OVF를 읽는 하이퍼바이저로 가져오는 경우. | cloud-init 시드, OVA의 `olivares-appliance-answers` 속성, 또는 제품 콘솔의 첫 실행 |

머신에 필요한 것, 무인 설치를 위한 응답 문서, 포트, 업데이트: [`appliance/INSTALL.md`](/appliance/INSTALL.md).

## 이미지 다운로드와 검증

같은 릴리스의 이미지(ISO, qcow2 또는 OVA), `SHA256SUMS-server`, `SHA256SUMS-server.sig`, `SHA256SUMS-server.pem`을 <!-- release -->[downloads.olivares.ai/server/1.0.0](https://downloads.olivares.ai/server/1.0.0/)<!-- /release -->에서 다운로드하세요. GitHub 릴리스 파일은 2 GiB를 넘을 수 없으므로 이미지는 이곳에서 제공됩니다. GitHub의 [Server 릴리스](https://github.com/olivaresai/olivares-server/releases)에는 같은 체크섬 파일, 릴리스 노트, 각 이미지로 가는 링크가 있습니다.

ISO를 설치 미디어에 쓰거나 디스크 이미지를 시작하기 전에 [Server 이미지 검증](https://docs.olivares.ai/how-to/verify-a-release/#verifying-a-server-image)을 따르세요.

1. 릴리스 태그에서의 Server 워크플로 ID로 `SHA256SUMS-server`의 cosign 서명을 검증합니다.
2. 인증된 그 표와 대조해 ISO, qcow2 또는 OVA의 SHA-256을 확인합니다.

Server 서명 ID는 [호스팅 환경 적격성 검증](#호스팅-환경-적격성-검증)에 설명된 Olivares AI Community RPM 서명 ID와 다릅니다.

## 부팅부터 브라우저까지

1. **이미지를 설치하거나 시작합니다.** 네트워크에 연결된 머신에서 ISO를 설치하거나 qcow2 또는 OVA 디스크 이미지를 시작합니다([`appliance/INSTALL.md`](/appliance/INSTALL.md)에서 각 방법과 응답 문서를 사용한 무인 설치를 다룹니다).
2. **호스트 자체 화면을 읽습니다.** 화면에 설정 주소 `https://ADDRESS:8443/setup`, 그리고 서버 자체 인증 기관의 지문이 표시되며, 이 인증 기관을 신뢰할 때까지 브라우저는 경고합니다.
3. **일회용 설정 토큰을 읽습니다.** 설치된 호스트에서는 `sudo cat /var/lib/olivares-appliance/setup-token`을 실행합니다. 호스트 관리자가 없는 디스크 이미지는 토큰을 자체 화면에 표시합니다.
4. **다른 머신에서 그 주소를 열고**, 인증 기관의 지문을 호스트 화면의 지문과 비교해 신뢰한 다음, 설정 토큰을 입력하고 첫 번째 관리자를 만듭니다.
5. **도구를 연결하고 팀을 초대합니다.** **AI 도구**에서 AI 도구에 로그인하거나 로컬 모델을 추가하고, 세션을 시작한 다음, **사용자**에서 사람을 추가합니다.

## 구성 내용

| 경로 | 내용 |
|---|---|
| `appliance/answers/` | 오프라인 answers 도구입니다. answers 문서 하나를 검증하고 계획을 출력합니다. |
| `appliance/cmd/`, `appliance/layer/` | 최초 부팅, 호스트 콘솔, 라이선스 업데이트 채널입니다. |
| `appliance/images/` | 이미지 레시피(KIWI), ISO, qcow2, OVA 조립, 그리고 고정된 빌드 툴체인입니다. |
| `appliance/selinux/` | SELinux 정책 모듈과 이를 생성하고 검사하는 도구입니다. |
| `appliance/test/` | 부팅 테스트 묶음과 레시피 테스트입니다. |
| `packaging/nfpm/`, `scripts/` | 기본 패키지 정의와 패키지 저장소 스크립트입니다. |

[`appliance/README.md`](/appliance/README.md)에 answers 문서, 최초 부팅, 호스트 콘솔이 자세히 설명되어 있습니다.

## 빌드와 테스트

이 레시피는 [olivaresai/olivares](https://github.com/olivaresai/olivares)의 제품 소스를 기준으로 작성되었습니다. Go 코드가 해당 저장소의 `core/`에 있는 패키지를 임포트합니다. 이 저장소의 최상위 디렉터리를 해당 저장소의 체크아웃에 같은 경로로 복사한 다음, 이 용도로 자체 Go 워크스페이스를 갖춘 `appliance/`에서 모듈의 테스트를 실행하세요.

```sh
git clone https://github.com/olivaresai/olivares-server
git clone --branch "$(awk '!/^#/ && NF {print $1}' olivares-server/RELEASE-VERSION)" https://github.com/olivaresai/olivares
cp -r olivares-server/appliance olivares-server/packaging olivares-server/scripts olivares/
cd olivares/appliance && go test ./...
```

일부 레시피 테스트는 이미지를 게시하는 빌드의 릴리스 워크플로를 읽습니다. 그 워크플로와 게시 헬퍼는 라이선스가 적용되는 배포판과 함께 관리되므로, 해당 테스트는 여기서는 건너뛰고 그 빌드에서 실행됩니다.

이미지를 빌드하려면 KVM을 지원하는 호스트와 `appliance/images/toolchain/`에 고정된 툴체인이 필요합니다. [`appliance/images/toolchain/README.md`](/appliance/images/toolchain/README.md)를 따르세요.

## 호스팅 환경 적격성 검증

적격성 검증 워크플로는 게시된 Olivares AI Community 릴리스(X.Y.Z, 기본값 <!-- release -->1.0.0<!-- /release -->)를 대상으로 합니다. 일회용 서명 키로 어플라이언스 패키지를 빌드하기 전에 RPM을 검증하고, 그다음 이미지와 설치 프로그램의 부팅 검사를 실행합니다.

Cosign은 고정된 Go 모듈 버전으로 설치되며, Go의 모듈 체크섬 데이터베이스를 통해 검증됩니다. 릴리스 서명은 Sigstore의 키리스 신뢰 루트를 사용합니다. 인증서 ID는 `https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/<version>`이어야 하고, OIDC 발급자는 다음과 같아야 합니다: `https://token.actions.githubusercontent.com`. 이렇게 고정되는 것은 저장된 공개 키가 아니라 서명 워크플로와 태그 ID입니다. 인증된 `checksums.txt`는 다운로드한 RPM과 `release-commit.txt`를 모두 포함해야 합니다. 복제한 제품 태그는 그 `core/` 및 `sdk/` 모듈이 빌드에 들어가기 전에 기록된 그 커밋을 가리켜야 하며, 이동된 태그는 적격성 검증에 실패합니다. 파이프라인 실패는 그 출력을 `tee`로 저장하더라도 실패로 남습니다.

## 에디션과 제자리 업그레이드

Olivares AI Server는 Olivares AI Community를 설치합니다. Olivares AI Engineer와 Olivares AI Business는 동일한 라이선스 패키지를 사용합니다. Olivares AI Enterprise 계약은 기업이 Olivares AI Business에 더해 합의하는 기능과 서비스를 정합니다. 라이선스 서비스와 라이선스 패키지는 이 레시피와 별도로 배포됩니다.

라이선스가 설치되어 있고 서버가 구매에 연결되어 있으면(`olivares license connect start`, 구매 소유자가 고객 포털에서 승인) 이미지의 `olivares-entitled-repo` 헬퍼가 패키지 관리자로 하여금 라이선스가 사용 권한을 부여하는 채널에서 해당 패키지를 가져오게 하고, `olivares-edition.service`가 실행 중인 어플라이언스에서 Olivares AI Community 패키지를 라이선스된 에디션의 패키지로 교체하며 데이터는 그대로 유지합니다. 라이선스를 제거하면 다시 원래대로 교체됩니다. 어떤 이미지에도 Olivares AI Engineer 또는 Olivares AI Business 패키지는 들어 있지 않습니다.

## 이 저장소가 만들어지는 방식

이 저장소는 릴리스마다 Olivares AI 개발 소스에서 생성됩니다. 여기에 풀 리퀘스트를 열지 마세요. 여기서 한 변경은 다음 릴리스에서 제거됩니다. 문제 보고와 변경 제안은 [olivaresai/olivares](https://github.com/olivaresai/olivares/issues)에 해 주세요.

## 라이선스

AGPL-3.0-only입니다. `LICENSE`, `DISCLAIMER.md`, `NOTICE`를 참조하세요. 취약점을 신고하려면 `SECURITY.md`를 따르세요.
