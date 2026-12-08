#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Fetch, cryptographically authenticate, and prepare Olivares AI Server RPMs for public keyless signing.

Supply-chain boundary:
  1. The checked-out repository RELEASE-VERSION must equal --version (bare MAJOR.MINOR.PATCH).
  2. The download origin is permanently locked to https://downloads.olivares.ai/server/<version>/
     (no user-overridable host or URL flag exists on the CLI).
  3. Downloads the upstream SHA256SUMS-server and the two Server RPMs
     (olivares-appliance-base_<version>_linux_amd64.rpm and
     olivares-appliance-selinux_<version>_linux_noarch.rpm) over HTTPS (rejecting non-HTTPS redirects)
     and verifies both RPM digests against the upstream SHA256SUMS-server.
  4. Cryptographically verifies BOTH RPMs' OpenPGP signatures via `rpmkeys --checksig` against the
     pinned production package repository key shipped in this repository
     (`appliance/images/kiwi/channel-keys/release.asc`, fingerprint pinned in
     `appliance/images/kiwi/package-repository-key.json`). Unsigned or wrongly signed RPMs are refused.
  5. Writes a fresh `SHA256SUMS-server` in `--out-dir` containing ONLY the two inspected,
     OpenPGP-authenticated RPM rows, so the public keyless signature attests strictly to the files
     this workflow verified, leak-gated, and published (never uninspected ISO/qcow2/OVA rows).

Producer contract:
  The upstream Server appliance build is the producer of record for the two OpenPGP-signed RPMs and
  must publish them alongside SHA256SUMS-server at https://downloads.olivares.ai/server/<version>/
  after running the full upstream leak gate of record.

Exit codes:
  0  both RPMs fetched, digest-verified, OpenPGP-authenticated, and scoped SHA256SUMS-server written
  1  refused (version mismatch, digest mismatch, invalid/unsigned RPM OpenPGP signature, invalid manifest)
  2  unable to look (missing gpg/rpmkeys, missing key/descriptor, network/HTTP error, non-HTTPS URL)
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

OFFICIAL_DOWNLOADS_ROOT = "https://downloads.olivares.ai/server/"
SEMVER_RE = re.compile(r"^([1-9]|1[0-9]|2[0-4])\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$")
FPR_RE = re.compile(r"^[0-9A-F]{40}$")
CHUNK = 1024 * 1024


class Refused(Exception):
    pass


class Unable(Exception):
    pass


def required_rpm_names(version: str) -> tuple[str, ...]:
    return (
        f"olivares-appliance-base_{version}_linux_amd64.rpm",
        f"olivares-appliance-selinux_{version}_linux_noarch.rpm",
    )


def read_release_version(repo_root: Path) -> str:
    rv_path = repo_root / "RELEASE-VERSION"
    if not rv_path.is_file():
        raise Unable(f"missing {rv_path}")
    lines = [
        line.strip()
        for line in rv_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if len(lines) != 1:
        raise Unable(f"{rv_path} must contain exactly one version line")
    return lines[0]


def load_pinned_release_key(repo_root: Path) -> tuple[Path, str]:
    """Return (armored_public_key_path, expected_40hex_fingerprint) from the checked-out repository."""
    descriptor_path = repo_root / "appliance/images/kiwi/package-repository-key.json"
    key_path = repo_root / "appliance/images/kiwi/channel-keys/release.asc"
    if not descriptor_path.is_file():
        raise Unable(f"missing pinned repository key descriptor: {descriptor_path}")
    if not key_path.is_file():
        raise Unable(f"missing pinned repository public key file: {key_path}")
    try:
        descriptor = json.loads(descriptor_path.read_text(encoding="utf-8"))
    except ValueError as err:
        raise Unable(f"malformed {descriptor_path}: {err}") from None
    fpr = str(descriptor.get("release_fingerprint") or "").strip().upper()
    if not FPR_RE.fullmatch(fpr):
        raise Unable(f"invalid release_fingerprint in {descriptor_path}: {fpr!r}")
    return key_path, fpr


def assert_key_file_matches_fingerprint(key_path: Path, expected_fpr: str) -> None:
    """Confirm key_path holds exactly one primary OpenPGP key whose fingerprint equals expected_fpr."""
    gpg = shutil.which("gpg")
    if not gpg:
        raise Unable("gpg is not on PATH (required to verify pinned repository public key)")
    proc = subprocess.run(
        [gpg, "--batch", "--show-keys", "--with-colons", str(key_path)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise Unable(f"gpg could not inspect {key_path}: {proc.stderr.strip()[:200]}")
    primary_fprs: list[str] = []
    saw_pub = False
    for line in proc.stdout.splitlines():
        fields = line.split(":")
        rec = fields[0] if fields else ""
        if rec == "pub":
            saw_pub = True
        elif rec == "fpr" and saw_pub and len(fields) > 9:
            primary_fprs.append(fields[9].strip().upper())
            saw_pub = False
    if primary_fprs != [expected_fpr]:
        raise Refused(
            f"pinned key file {key_path.name} fingerprints {primary_fprs!r} do not match expected {expected_fpr}"
        )


def verify_rpm_openpgp_signatures(rpm_paths: list[Path], key_path: Path, expected_fpr: str) -> None:
    """Verify every RPM's OpenPGP signature against ONLY the pinned public key using an isolated rpmdb."""
    rpmkeys = shutil.which("rpmkeys")
    if not rpmkeys:
        raise Unable("rpmkeys is not on PATH (fail-closed: cannot authenticate RPM OpenPGP signatures)")
    assert_key_file_matches_fingerprint(key_path, expected_fpr)

    with tempfile.TemporaryDirectory(prefix="olivares-rpmkeys-") as tmp:
        dbpath = Path(tmp) / "rpmdb"
        dbpath.mkdir(mode=0o700)
        imp = subprocess.run(
            [rpmkeys, "--dbpath", str(dbpath), "--import", str(key_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if imp.returncode != 0:
            raise Unable(f"rpmkeys --import failed (exit {imp.returncode}): {imp.stderr.strip()[:200]}")

        for rpm in rpm_paths:
            chk = subprocess.run(
                [rpmkeys, "--dbpath", str(dbpath), "--checksig", "--verbose", str(rpm)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            combined = (chk.stdout or "") + "\n" + (chk.stderr or "")
            if chk.returncode != 0:
                raise Refused(
                    f"RPM OpenPGP signature check failed for {rpm.name} (exit {chk.returncode}): {combined.strip()[:300]}"
                )
            upper = combined.upper()
            for bad_marker in ("NOT OK", "NOKEY", "MISSING KEYS", "BAD"):
                if bad_marker in upper:
                    raise Refused(f"RPM OpenPGP signature check rejected {rpm.name} ({bad_marker}): {combined.strip()[:300]}")
            has_pgp_ok = bool(
                re.search(r"(?i)header\b.*\bsignature:\s*ok\b", combined)
                or re.search(r"(?i)v[34]\s+\S+\s+signature\b.*:\s*ok\b", combined)
            )
            if not has_pgp_ok:
                raise Refused(
                    f"RPM {rpm.name} has no verified OpenPGP header signature under key {expected_fpr}: {combined.strip()[:300]}"
                )


def parse_sha256sums(text: str) -> dict[str, str]:
    table: dict[str, str] = {}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip("\r\n")
        if not line:
            continue
        m = SUM_LINE_RE.fullmatch(line)
        if not m:
            raise Refused(f"SHA256SUMS-server line {lineno} has invalid format: {line!r}")
        digest, name = m.group(1), m.group(2)
        if name in table:
            raise Refused(f"SHA256SUMS-server lists {name} more than once")
        if name in (".", "..") or "/" in name or "\\" in name:
            raise Refused(f"SHA256SUMS-server contains unsafe filename {name!r}")
        table[name] = digest
    if not table:
        raise Refused("SHA256SUMS-server is empty")
    return table


def _validate_url(url: str, *, allow_loopback_http: bool = False) -> None:
    parsed = urllib.parse.urlparse(url)
    if allow_loopback_http:
        if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
            return
        raise Unable(f"loopback test mode refuses non-loopback URL: {url}")
    if parsed.scheme == "https" and parsed.netloc.lower() == "downloads.olivares.ai" and parsed.path.startswith("/server/"):
        return
    raise Unable(f"refusing download URL outside locked https://downloads.olivares.ai/server/ origin: {url}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_loopback_http: bool):
        super().__init__()
        self.allow_loopback_http = allow_loopback_http

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_url(newurl, allow_loopback_http=self.allow_loopback_http)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_file(url: str, dest: Path, *, allow_loopback_http: bool = False) -> str:
    _validate_url(url, allow_loopback_http=allow_loopback_http)
    opener = urllib.request.build_opener(_SafeRedirectHandler(allow_loopback_http))
    req = urllib.request.Request(url, headers={"User-Agent": "olivares-server-release-verifier"})
    hasher = hashlib.sha256()
    try:
        with opener.open(req, timeout=120) as resp, dest.open("wb") as fout:
            if getattr(resp, "status", 200) != 200:
                raise Unable(f"unexpected HTTP status {resp.status} for {url}")
            while True:
                buf = resp.read(CHUNK)
                if not buf:
                    break
                hasher.update(buf)
                fout.write(buf)
    except Unable:
        raise
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as err:
        raise Unable(f"failed to download {url}: {err}") from None
    return hasher.hexdigest()


def prepare_server_release(
    version: str,
    repo_root: Path,
    out_dir: Path,
    *,
    _loopback_test_url: str | None = None,
    _key_override: tuple[Path, str] | None = None,
) -> list[str]:
    if not SEMVER_RE.fullmatch(version or ""):
        raise Refused(f"release version must be bare MAJOR.MINOR.PATCH (got {version!r})")
    stamped = read_release_version(repo_root)
    if stamped != version:
        raise Refused(f"RELEASE-VERSION is {stamped!r}, expected {version!r}")

    allow_loopback = _loopback_test_url is not None
    root_url = (_loopback_test_url if allow_loopback else f"{OFFICIAL_DOWNLOADS_ROOT}{version}/").rstrip("/") + "/"
    _validate_url(root_url, allow_loopback_http=allow_loopback)

    key_path, expected_fpr = _key_override if _key_override is not None else load_pinned_release_key(repo_root)
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="olivares-srv-stage-") as stage_tmp:
        stage = Path(stage_tmp)
        upstream_sums_path = stage / "SHA256SUMS-server.upstream"
        download_file(root_url + "SHA256SUMS-server", upstream_sums_path, allow_loopback_http=allow_loopback)
        upstream_sums = parse_sha256sums(upstream_sums_path.read_text(encoding="utf-8"))

        staged_rpms: list[tuple[str, str, Path]] = []
        for rpm_name in required_rpm_names(version):
            if rpm_name not in upstream_sums:
                raise Refused(f"upstream SHA256SUMS-server is missing required package {rpm_name}")
            staged = stage / rpm_name
            actual = download_file(root_url + rpm_name, staged, allow_loopback_http=allow_loopback)
            expected = upstream_sums[rpm_name]
            if actual != expected:
                raise Refused(f"SHA-256 mismatch for {rpm_name}: got {actual}, expected {expected}")
            staged_rpms.append((rpm_name, actual, staged))

        # Authenticate BOTH RPMs cryptographically against the pinned production OpenPGP key BEFORE writing output.
        verify_rpm_openpgp_signatures([p for _, _, p in staged_rpms], key_path, expected_fpr)

        # Write verified RPMs and a scoped SHA256SUMS-server covering ONLY the inspected, authenticated RPMs.
        scoped_rows: list[str] = []
        verified_names = ["SHA256SUMS-server"]
        for rpm_name, digest, staged in sorted(staged_rpms, key=lambda item: item[0]):
            shutil.copyfile(staged, out_dir / rpm_name)
            scoped_rows.append(f"{digest}  {rpm_name}\n")
            verified_names.append(rpm_name)
        (out_dir / "SHA256SUMS-server").write_text("".join(scoped_rows), encoding="utf-8")
        return verified_names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True, help="bare MAJOR.MINOR.PATCH Server release tag")
    parser.add_argument("--repo-root", type=Path, default=Path("."), help="checked-out repository root")
    parser.add_argument("--out-dir", type=Path, required=True, help="output directory for verified publication files")
    args = parser.parse_args(argv)
    try:
        files = prepare_server_release(
            version=args.version,
            repo_root=args.repo_root.resolve(),
            out_dir=args.out_dir.resolve(),
        )
    except Refused as err:
        print(f"verify-and-prepare-server-release: REFUSED — {err}", file=sys.stderr)
        return 1
    except Unable as err:
        print(f"verify-and-prepare-server-release: UNABLE TO LOOK — {err}", file=sys.stderr)
        return 2
    print(f"verify-and-prepare-server-release: CLEAN — authenticated and verified {', '.join(files)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
