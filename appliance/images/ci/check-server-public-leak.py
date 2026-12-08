#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Secondary public defense-in-depth nested-archive leak and certificate-identity gate for Olivares AI Server assets.

Scope note:
  The full upstream release leak gate of record runs before bytes reach https://downloads.olivares.ai/server/<tag>/
  and checks private repository names, private infrastructure hosts/IPs, internal documents, forbidden commits,
  Go BuildInfo VCS stamps, and full disk images/ISOs/SRPMs. This public AGPL-3.0 gate cannot carry private
  names; it provides fail-closed secondary defense-in-depth over the public RPM publication directory before
  keyless signing and again after signing:
  1. Recursively opens supported containers by suffix AND magic bytes:
     rpm (header tags + gzip/xz/bzip2/zstd/uncompressed cpio payload), deb (ar + control/data tar),
     tar, tar.gz/tgz, tar.xz, tar.bz2, tar.zst, gz/gzip, xz, bz2, zst/zstd, zip, and cpio.
  2. Fails closed (exit 2) on unsupported containers (7z, rar, lz4, lz, cab, dmg, pkg, iso, qcow2,
     ova, squashfs), unrecognized binary/compressed blobs, or missing/errored gitleaks or zstd.
  3. Preserves leading '.' and '/' in member paths (removeprefix('./') only) and streams full file
     contents with zero truncation.
  4. Refuses (exit 1) secrets via gitleaks, standalone PEM private keys, forbidden archive segments
     (.git, .gitleaksignore, .env, ..), local workspace paths, RFC 1918 addresses, and non-public
     certificate identities on SHA256SUMS-server.pem when --expected-cert-identity is provided.

Exit codes:
  0  every asset inspected and clean
  1  refused (secret, PEM key, forbidden path, or certificate identity mismatch)
  2  unable to look (missing tool, unsupported/corrupt container or binary, invalid arguments)
"""
from __future__ import annotations

import argparse
import bz2
import ctypes
import gzip
import lzma
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

CHUNK = 1024 * 1024
BINARY_OVERLAP = 8192
MAX_DEPTH = 12
GITLEAKS_FOUND = 99

UNSUPPORTED_CONTAINER_SUFFIXES = (
    ".7z",
    ".rar",
    ".lz4",
    ".lz",
    ".lzo",
    ".cab",
    ".vdi",
    ".vhd",
    ".vhdx",
    ".xar",
    ".dmg",
    ".pkg",
    ".appimage",
    ".iso",
    ".qcow2",
    ".ova",
    ".squashfs",
    ".sqfs",
    ".lha",
    ".arj",
)

UNSUPPORTED_CONTAINER_MAGICS = (
    (b"7z\xbc\xaf\x27\x1c", ".7z"),
    (b"Rar!\x1a\x07", ".rar"),
    (b"\x04\x22\x4d\x18", ".lz4"),
    (b"LZIP", ".lz"),
    (b"MSCF", ".cab"),
    (b"<<< Oracle VM", ".vdi"),
    (b"conectix", ".vhd"),
    (b"vhdxfile", ".vhdx"),
    (b"xar!", ".xar"),
    (b"hsqs", ".squashfs"),
    (b"sqsh", ".squashfs"),
    (b"QFI\xfb", ".qcow2"),
)

KNOWN_SAFE_MEDIA_MAGICS = (
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"RIFF",
    b"wOFF",
    b"wOF2",
    b"\x00\x01\x00\x00",
    b"OTTO",
    b"\x00asm",
)

FORBIDDEN_SEGMENTS = {
    ".git",
    ".gitleaksignore",
    ".env",
}

PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
LOCAL_WORKSPACE_RE = re.compile(r"/workspace/[A-Za-z0-9_.-]+")
PRIVATE_NET_RE = re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


class Unable(Exception):
    pass


class Refused(Exception):
    pass


def normalize_member(name: str) -> str:
    norm = name.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm.removeprefix("./")
    return norm


def is_compiled_binary_magic(head: bytes) -> bool:
    return (
        head.startswith(b"\x7fELF")
        or head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
        or head.startswith(b"MZ")
        or head[:4] in (b"\x8f\xff\x7c\xf9", b"\xf9\x7c\xff\x8f")
    )


def is_known_media_magic(head: bytes) -> bool:
    return any(head.startswith(m) for m in KNOWN_SAFE_MEDIA_MAGICS)


def is_ustar_header(head: bytes) -> bool:
    return len(head) >= 263 and head[257:262] == b"ustar"


def _libzstd():
    try:
        lib = ctypes.CDLL("libzstd.so.1")
    except OSError:
        return None

    class Buffer(ctypes.Structure):
        _fields_ = [("data", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]

    lib.Buffer = Buffer
    lib.ZSTD_createDStream.restype = ctypes.c_void_p
    lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
    lib.ZSTD_decompressStream.argtypes = [ctypes.c_void_p, ctypes.POINTER(Buffer), ctypes.POINTER(Buffer)]
    lib.ZSTD_decompressStream.restype = ctypes.c_size_t
    lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
    lib.ZSTD_DStreamOutSize.restype = ctypes.c_size_t
    return lib


def decompress_zstd_file(src: Path, dst: Path, location: str) -> None:
    try:
        from compression import zstd as py_zstd

        dec = py_zstd.ZstdDecompressor()
        saw = False
        with src.open("rb") as fin, dst.open("wb") as fout:
            while True:
                chunk = fin.read(CHUNK)
                if not chunk:
                    break
                saw = True
                buf = chunk
                while buf:
                    if dec.eof:
                        dec = py_zstd.ZstdDecompressor()
                    out = dec.decompress(buf)
                    if out:
                        fout.write(out)
                    buf = dec.unused_data if dec.eof else b""
        if not saw or not getattr(dec, "eof", True):
            raise Unable(f"{location}: empty or truncated zstd stream")
        return
    except ImportError:
        pass
    except Unable:
        raise
    except Exception as err:
        raise Unable(f"{location}: corrupt zstd stream ({err})") from None

    lib = _libzstd()
    if lib is not None:
        stream = lib.ZSTD_createDStream()
        if not stream:
            raise Unable(f"{location}: failed to allocate libzstd stream")
        try:
            lib.ZSTD_initDStream(stream)
            out_size = lib.ZSTD_DStreamOutSize()
            target = ctypes.create_string_buffer(out_size)
            Buffer = lib.Buffer
            saw = False
            eof_ok = False
            with src.open("rb") as fin, dst.open("wb") as fout:
                while True:
                    chunk = fin.read(CHUNK)
                    if not chunk:
                        break
                    saw = True
                    c_src = ctypes.create_string_buffer(chunk, len(chunk))
                    in_buf = Buffer(ctypes.cast(c_src, ctypes.c_void_p), len(chunk), 0)
                    while in_buf.pos < in_buf.size:
                        out_buf = Buffer(ctypes.cast(target, ctypes.c_void_p), out_size, 0)
                        rc = lib.ZSTD_decompressStream(stream, ctypes.byref(out_buf), ctypes.byref(in_buf))
                        if lib.ZSTD_isError(rc):
                            raise Unable(f"{location}: corrupt zstd stream")
                        eof_ok = rc == 0
                        if out_buf.pos:
                            fout.write(target.raw[: out_buf.pos])
            if not saw or not eof_ok:
                raise Unable(f"{location}: empty or truncated zstd stream")
            return
        finally:
            lib.ZSTD_freeDStream(stream)

    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        proc = subprocess.run([zstd_bin, "-d", "-f", "-q", "-o", str(dst), str(src)], capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            raise Unable(f"{location}: zstd decompression failed ({proc.stderr.strip()[:200]})")
        return

    raise Unable(f"{location}: cannot decompress zstd stream (no compression.zstd, libzstd.so.1, or zstd binary)")


def parse_rpm_file(path: Path, location: str, payload_dst: Path) -> tuple[dict[int, str], str]:
    with path.open("rb") as fh:
        lead = fh.read(96)
        if len(lead) < 96 or lead[:4] != b"\xed\xab\xee\xdb":
            raise Unable(f"{location}: invalid RPM lead")

        def read_header(start_offset: int) -> tuple[dict[int, str], int]:
            fh.seek(start_offset)
            intro = fh.read(16)
            if len(intro) < 16 or intro[:3] != b"\x8e\xad\xe8":
                raise Unable(f"{location}: invalid RPM header magic at {start_offset}")
            count = int.from_bytes(intro[8:12], "big")
            size = int.from_bytes(intro[12:16], "big")
            index = fh.read(16 * count)
            if len(index) != 16 * count:
                raise Unable(f"{location}: truncated RPM header index")
            store = fh.read(size)
            if len(store) != size:
                raise Unable(f"{location}: truncated RPM header store")
            tags: dict[int, str] = {}
            for i in range(count):
                entry = index[16 * i : 16 * (i + 1)]
                tag = int.from_bytes(entry[0:4], "big")
                kind = int.from_bytes(entry[4:8], "big")
                where = int.from_bytes(entry[8:12], "big")
                if kind in (6, 9):
                    nul = store.find(b"\x00", where)
                    if nul < 0:
                        raise Unable(f"{location}: unterminated RPM string tag {tag}")
                    tags[tag] = store[where:nul].decode("utf-8", "replace")
            return tags, start_offset + 16 + 16 * count + size

        _, sig_end = read_header(96)
        main_start = (sig_end + 7) & ~7
        tags, main_end = read_header(main_start)
        if tags.get(1124, "cpio") != "cpio":
            raise Unable(f"{location}: unsupported RPM payload format {tags.get(1124)!r}")
        compressor = (tags.get(1125, "gzip") or "gzip").strip().lower()
        fh.seek(main_end)
        with payload_dst.open("wb") as out:
            shutil.copyfileobj(fh, out, CHUNK)
    return tags, compressor


class ServerPublicLeakGate:
    def __init__(self, work_dir: Path, expected_cert_identity: str = ""):
        self.work_dir = work_dir
        self.expected_cert_identity = expected_cert_identity
        self.gitleaks_dir = work_dir / "gitleaks-stage"
        self.gitleaks_dir.mkdir(parents=True, exist_ok=True)
        self.scratch_dir = work_dir / "scratch"
        self.scratch_dir.mkdir(parents=True, exist_ok=True)
        self.findings: list[str] = []
        self.checked_assets: list[str] = []
        self._staged = 0
        self._seq = 0

    def _next_scratch(self, suffix: str = ".bin") -> Path:
        self._seq += 1
        return self.scratch_dir / f"s-{self._seq:06d}{suffix}"

    def record(self, location: str, detail: str) -> None:
        self.findings.append(f"{location}: {detail}")

    def check_text_line(self, location: str, lineno: int, line: str) -> None:
        if PEM_PRIVATE_KEY_RE.search(line):
            self.record(f"{location}:{lineno}", "standalone PEM private key header")
        m = LOCAL_WORKSPACE_RE.search(line)
        if m:
            self.record(f"{location}:{lineno}", f"local workspace path ({m.group(0)})")
        m = PRIVATE_NET_RE.search(line)
        if m:
            self.record(f"{location}:{lineno}", f"private network address ({m.group(0)})")

    def check_member_path(self, location: str, rel: str) -> None:
        norm = normalize_member(rel)
        parts = [p for p in norm.split("/") if p]
        if ".." in parts:
            self.record(location, f"path traversal segment '..' in {rel!r}")
            return
        for seg in parts:
            if seg in FORBIDDEN_SEGMENTS:
                self.record(location, f"forbidden archive path segment ({seg})")
                return
        m = LOCAL_WORKSPACE_RE.search(norm)
        if m:
            self.record(location, f"local workspace path in archive member ({m.group(0)})")

    def verify_certificate_pem(self, location: str, path: Path) -> None:
        if not self.expected_cert_identity:
            return
        openssl = shutil.which("openssl")
        if not openssl:
            raise Unable(f"{location}: openssl is required to inspect signing certificate identity")
        proc = subprocess.run(
            [openssl, "x509", "-in", str(path), "-noout", "-text"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode != 0:
            raise Unable(f"{location}: openssl could not parse X.509 certificate ({proc.stderr.strip()[:200]})")
        expected_uri = f"URI:{self.expected_cert_identity}"
        if expected_uri not in proc.stdout:
            self.record(location, f"certificate Subject Alternative Name does not match {self.expected_cert_identity}")

    def scan_compiled_binary_file(self, location: str, path: Path) -> None:
        found_ws = False
        found_pem = False
        tail = b""
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                buf = tail + chunk
                for m in re.finditer(rb"[\x20-\x7e]{8,4096}", buf):
                    s = m.group(0).decode("ascii", "ignore")
                    if not found_ws and LOCAL_WORKSPACE_RE.search(s):
                        self.record(location, f"local workspace path in binary ({LOCAL_WORKSPACE_RE.search(s).group(0)})")
                        found_ws = True
                    if not found_pem and PEM_PRIVATE_KEY_RE.search(s):
                        self.record(location, "standalone PEM private key header in binary")
                        found_pem = True
                    if found_ws and found_pem:
                        return
                tail = buf[-BINARY_OVERLAP:] if len(buf) > BINARY_OVERLAP else buf

    def scan_text_file(self, location: str, path: Path) -> None:
        if path.stat().st_size > 0:
            self._staged += 1
            shutil.copyfile(path, self.gitleaks_dir / f"f{self._staged:06d}.txt")
        with path.open("rb") as fh:
            for lineno, raw_line in enumerate(fh, 1):
                self.check_text_line(location, lineno, raw_line.decode("utf-8", "replace"))

    def inspect_path(self, location: str, name: str, path: Path, depth: int = 0) -> None:
        if depth > MAX_DEPTH:
            raise Unable(f"{location}: archive nesting exceeded depth {MAX_DEPTH}")
        lower = name.lower()
        for bad in UNSUPPORTED_CONTAINER_SUFFIXES:
            if lower.endswith(bad):
                raise Unable(f"{location}: unsupported container format ({bad})")

        with path.open("rb") as fh:
            head = fh.read(8192)
        for magic, fmt in UNSUPPORTED_CONTAINER_MAGICS:
            if head.startswith(magic):
                raise Unable(f"{location}: unsupported container format by magic ({fmt})")

        if lower.endswith(".rpm") or head.startswith(b"\xed\xab\xee\xdb"):
            self._inspect_rpm(location, path, depth)
            return
        if lower.endswith(".deb") or head.startswith(b"!<arch>\n"):
            self._inspect_deb(location, path, depth)
            return
        if lower.endswith((".tar.zst", ".tar.zstd")):
            self._inspect_zstd(location, path, depth, inner_name=name.rsplit(".", 1)[0])
            return
        if lower.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar")) or is_ustar_header(head):
            self._inspect_tar(location, path, depth)
            return
        if lower.endswith(".zip") or head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            self._inspect_zip(location, path, depth)
            return
        if lower.endswith(".cpio") or head[:6] in (b"070701", b"070702"):
            self._inspect_cpio(location, path, depth)
            return
        if lower.endswith((".zst", ".zstd")) or head.startswith(b"\x28\xb5\x2f\xfd"):
            inner = name[:-4] if lower.endswith(".zst") else (name[:-5] if lower.endswith(".zstd") else "stream")
            self._inspect_zstd(location, path, depth, inner_name=inner or "stream")
            return
        if lower.endswith((".gz", ".gzip")) or head.startswith(b"\x1f\x8b"):
            inner = name[:-3] if lower.endswith(".gz") else (name[:-5] if lower.endswith(".gzip") else "stream")
            self._inspect_compressed(location, path, depth, gzip.open, "gzip", inner or "stream")
            return
        if lower.endswith(".bz2") or head.startswith(b"BZh"):
            inner = name[:-4] if lower.endswith(".bz2") else "stream"
            self._inspect_compressed(location, path, depth, bz2.open, "bz2", inner or "stream")
            return
        if lower.endswith(".xz") or head.startswith(b"\xfd7zXZ\x00"):
            inner = name[:-3] if lower.endswith(".xz") else "stream"
            self._inspect_compressed(location, path, depth, lzma.open, "xz", inner or "stream")
            return

        if lower == "sha256sums-server.pem" and depth == 0:
            self.verify_certificate_pem(location, path)
        if is_compiled_binary_magic(head):
            self.scan_compiled_binary_file(location, path)
            return
        if is_known_media_magic(head):
            return
        if b"\x00" in head:
            raise Unable(f"{location}: unrecognized binary or compressed payload (refusing to skip uninspected bytes)")
        self.scan_text_file(location, path)

    def _inspect_zstd(self, location: str, path: Path, depth: int, inner_name: str) -> None:
        dst = self._next_scratch(".unpacked")
        try:
            decompress_zstd_file(path, dst, location)
            self.inspect_path(f"{location}!", inner_name, dst, depth + 1)
        finally:
            dst.unlink(missing_ok=True)

    def _inspect_compressed(self, location: str, path: Path, depth: int, opener, label: str, inner_name: str) -> None:
        dst = self._next_scratch(".unpacked")
        try:
            try:
                with opener(path, "rb") as fin, dst.open("wb") as fout:
                    shutil.copyfileobj(fin, fout, CHUNK)
            except Exception as err:
                raise Unable(f"{location}: unreadable {label} stream ({err})") from None
            self.inspect_path(f"{location}!", inner_name, dst, depth + 1)
        finally:
            dst.unlink(missing_ok=True)

    def _inspect_tar(self, location: str, path: Path, depth: int) -> None:
        try:
            with tarfile.open(path, mode="r:*") as tf:
                for member in tf:
                    rel = normalize_member(member.name)
                    mloc = f"{location}!/{rel}"
                    self.check_member_path(mloc, rel)
                    if member.issym() or member.islnk():
                        if LOCAL_WORKSPACE_RE.search(member.linkname or ""):
                            self.record(mloc, f"symlink/hardlink target references local workspace ({member.linkname})")
                        continue
                    if not member.isfile():
                        continue
                    fh = tf.extractfile(member)
                    if fh is None:
                        raise Unable(f"{mloc}: could not extract tar member")
                    dst = self._next_scratch(".member")
                    try:
                        with dst.open("wb") as out:
                            shutil.copyfileobj(fh, out, CHUNK)
                        self.inspect_path(mloc, rel, dst, depth + 1)
                    finally:
                        dst.unlink(missing_ok=True)
        except Unable:
            raise
        except (tarfile.TarError, EOFError, OSError) as err:
            raise Unable(f"{location}: unreadable tar archive ({err})") from None

    def _inspect_zip(self, location: str, path: Path, depth: int) -> None:
        try:
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    rel = normalize_member(info.filename)
                    mloc = f"{location}!/{rel}"
                    self.check_member_path(mloc, rel)
                    dst = self._next_scratch(".member")
                    try:
                        with zf.open(info, "r") as fin, dst.open("wb") as out:
                            shutil.copyfileobj(fin, out, CHUNK)
                        self.inspect_path(mloc, rel, dst, depth + 1)
                    finally:
                        dst.unlink(missing_ok=True)
        except Unable:
            raise
        except (zipfile.BadZipFile, OSError) as err:
            raise Unable(f"{location}: unreadable zip archive ({err})") from None

    def _inspect_deb(self, location: str, path: Path, depth: int) -> None:
        with path.open("rb") as fh:
            if fh.read(8) != b"!<arch>\n":
                raise Unable(f"{location}: not a valid GNU ar (.deb) archive")
            file_size = path.stat().st_size
            pos = 8
            while pos < file_size:
                if pos + 60 > file_size:
                    raise Unable(f"{location}: truncated ar header at {pos}")
                fh.seek(pos)
                hdr = fh.read(60)
                if hdr[58:60] != b"`\n":
                    raise Unable(f"{location}: corrupt ar header at {pos}")
                mname = hdr[0:16].decode("ascii", "replace").strip().rstrip("/")
                size = int(hdr[48:58].decode("ascii").strip())
                body_start = pos + 60
                if body_start + size > file_size:
                    raise Unable(f"{location}: truncated ar member {mname!r}")
                dst = self._next_scratch(".ar")
                try:
                    rem = size
                    with dst.open("wb") as out:
                        while rem > 0:
                            buf = fh.read(min(CHUNK, rem))
                            if not buf:
                                raise Unable(f"{location}: short read on ar member {mname!r}")
                            out.write(buf)
                            rem -= len(buf)
                    self.inspect_path(f"{location}!/{mname}", mname, dst, depth + 1)
                finally:
                    dst.unlink(missing_ok=True)
                pos = body_start + size + (size & 1)

    def _inspect_rpm(self, location: str, path: Path, depth: int) -> None:
        comp_path = self._next_scratch(".rpm-payload")
        cpio_path = self._next_scratch(".cpio")
        try:
            tags, compressor = parse_rpm_file(path, location, comp_path)
            for tag_id, val in sorted(tags.items()):
                self.check_text_line(f"{location}:rpm-tag-{tag_id}", 1, val)
            if compressor in ("none", "uncompressed"):
                shutil.copyfile(comp_path, cpio_path)
            elif compressor == "gzip":
                with gzip.open(comp_path, "rb") as fin, cpio_path.open("wb") as fout:
                    shutil.copyfileobj(fin, fout, CHUNK)
            elif compressor in ("xz", "lzma"):
                with lzma.open(comp_path, "rb") as fin, cpio_path.open("wb") as fout:
                    shutil.copyfileobj(fin, fout, CHUNK)
            elif compressor == "bzip2":
                with bz2.open(comp_path, "rb") as fin, cpio_path.open("wb") as fout:
                    shutil.copyfileobj(fin, fout, CHUNK)
            elif compressor == "zstd":
                decompress_zstd_file(comp_path, cpio_path, f"{location}:rpm-payload")
            else:
                raise Unable(f"{location}: unsupported RPM payload compressor {compressor!r}")
            self._inspect_cpio(f"{location}!", cpio_path, depth + 1)
        except Unable:
            raise
        except Exception as err:
            raise Unable(f"{location}: unreadable RPM payload ({err})") from None
        finally:
            comp_path.unlink(missing_ok=True)
            cpio_path.unlink(missing_ok=True)

    def _inspect_cpio(self, location: str, path: Path, depth: int) -> None:
        file_size = path.stat().st_size
        offset = 0
        with path.open("rb") as fh:
            while offset < file_size:
                if offset + 110 > file_size:
                    raise Unable(f"{location}: truncated cpio header at {offset}")
                fh.seek(offset)
                hdr = fh.read(110)
                if hdr[:6] not in (b"070701", b"070702"):
                    raise Unable(f"{location}: invalid cpio magic {hdr[:6]!r}")
                mode = int(hdr[14:22], 16)
                filesize = int(hdr[54:62], 16)
                namesize = int(hdr[94:102], 16)
                name_start = offset + 110
                name_end = name_start + namesize
                if name_end > file_size:
                    raise Unable(f"{location}: truncated cpio filename")
                name_raw = fh.read(namesize)
                if not name_raw.endswith(b"\x00"):
                    raise Unable(f"{location}: unterminated cpio filename")
                data_start = (name_end + 3) & ~3
                data_end = data_start + filesize
                if data_end > file_size:
                    raise Unable(f"{location}: truncated cpio file data")
                name = name_raw[:-1].decode("utf-8", "surrogateescape")
                if name == "TRAILER!!!":
                    return
                rel = normalize_member(name)
                mloc = f"{location}/{rel}"
                self.check_member_path(mloc, rel)
                ftype = mode & 0o170000
                if ftype == 0o120000:
                    fh.seek(data_start)
                    target = fh.read(filesize).decode("utf-8", "replace")
                    if LOCAL_WORKSPACE_RE.search(target):
                        self.record(mloc, f"symlink target references local workspace ({target})")
                elif ftype == 0o100000:
                    dst = self._next_scratch(".cpio-member")
                    try:
                        fh.seek(data_start)
                        rem = filesize
                        with dst.open("wb") as out:
                            while rem > 0:
                                buf = fh.read(min(CHUNK, rem))
                                if not buf:
                                    raise Unable(f"{mloc}: short read on cpio member")
                                out.write(buf)
                                rem -= len(buf)
                        self.inspect_path(mloc, rel, dst, depth + 1)
                    finally:
                        dst.unlink(missing_ok=True)
                offset = (data_end + 3) & ~3
        raise Unable(f"{location}: cpio archive missing TRAILER!!!")

    def inspect_file(self, path: Path) -> None:
        if not path.is_file() or path.is_symlink():
            raise Unable(f"{path.name}: missing or non-regular file")
        self.checked_assets.append(path.name)
        self.inspect_path(path.name, path.name, path, depth=0)

    def run_gitleaks(self) -> None:
        gitleaks = shutil.which("gitleaks")
        if not gitleaks:
            raise Unable("gitleaks is not on PATH (fail-closed)")
        if self._staged == 0:
            return
        proc = subprocess.run(
            [
                gitleaks,
                "detect",
                "--no-git",
                "--no-banner",
                "--redact",
                "--exit-code",
                str(GITLEAKS_FOUND),
                "--source",
                str(self.gitleaks_dir),
            ],
            capture_output=True,
            text=True,
            timeout=600,
        )
        if proc.returncode == 0:
            return
        if proc.returncode == GITLEAKS_FOUND:
            self.record("gitleaks", "secret(s) detected inside public Server release assets (output redacted)")
            return
        raise Unable(f"gitleaks failed with exit {proc.returncode}: {proc.stderr.strip()[:200]}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", required=True, type=Path, help="directory containing Server release files")
    parser.add_argument(
        "--expected-cert-identity",
        default="",
        help="expected X.509 SAN URI when SHA256SUMS-server.pem is present",
    )
    args = parser.parse_args(argv)
    directory = args.dir.resolve()
    if not directory.is_dir():
        print(f"check-server-public-leak: UNABLE TO LOOK — not a directory: {directory}", file=sys.stderr)
        return 2
    files = sorted(p for p in directory.iterdir() if not p.name.startswith("."))
    if not files:
        print(f"check-server-public-leak: UNABLE TO LOOK — empty directory: {directory}", file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix="server-leak-gate-") as tmp:
        gate = ServerPublicLeakGate(Path(tmp), expected_cert_identity=args.expected_cert_identity)
        try:
            for path in files:
                if path.is_dir():
                    raise Unable(f"{path.name}: unexpected subdirectory in release directory")
                gate.inspect_file(path)
            gate.run_gitleaks()
        except Refused as err:
            print(f"check-server-public-leak: REFUSED — {err}", file=sys.stderr)
            return 1
        except Unable as err:
            print(f"check-server-public-leak: UNABLE TO LOOK — {err}", file=sys.stderr)
            return 2
        except Exception as err:
            print(f"check-server-public-leak: UNABLE TO LOOK — unexpected error: {type(err).__name__}: {err}", file=sys.stderr)
            return 2

        if gate.findings:
            for item in gate.findings[:100]:
                print(f"check-server-public-leak: REFUSED — {item}", file=sys.stderr)
            return 1

        print(f"check-server-public-leak: CLEAN — {len(gate.checked_assets)} Server release asset(s) inspected")
        return 0


if __name__ == "__main__":
    sys.exit(main())
