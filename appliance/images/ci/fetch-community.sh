#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Download one published RPM and authenticate its exact release's signed manifest.
set -euo pipefail
version=${1:?usage: fetch-community.sh VERSION NEW_DIRECTORY}
out=${2:?usage: fetch-community.sh VERSION NEW_DIRECTORY}
bash "$(dirname "$0")/validate-community-release.sh" "$version"
mkdir "$out"
cd "$out"
rpm="olivares_${version}_linux_amd64.rpm"
for name in "$rpm" release-commit.txt checksums.txt checksums.txt.sig checksums.txt.pem; do
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --proto-redir '=https' \
    "https://github.com/olivaresai/olivares/releases/download/$version/$name" -o "$name"
done
cosign verify-blob --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity "https://github.com/olivaresai/olivares/.github/workflows/release.yml@refs/tags/$version" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
# Select exactly one signed entry. An absent or duplicate entry must not pass an empty checksum check.
: > product.sha256
for name in "$rpm" release-commit.txt; do
  awk -v name="$name" '$2 == name || $2 == "*" name { print; n++ } END { if (n != 1) exit 1 }' checksums.txt >> product.sha256
done
sha256sum --check --strict product.sha256
commit=$(cat release-commit.txt)
[[ $commit =~ ^[0-9a-f]{40}$ ]] || exit 2
