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
     rpm (gzip/xz/bzip2/zstd/uncompressed cpio payload), deb (ar + control/data tar),
     tar, tar.gz/tgz, tar.xz, tar.bz2, tar.zst, gz/gzip, xz, bz2, zst/zstd, zip, and cpio.
     The text that is in none of an archive's files goes through the rules of a text file too: every string of
     an rpm's headers (install scripts, triggers, changelog, descriptions) and what the links of an archive point to.
  2. Fails closed (exit 2) on unsupported containers (7z, rar, lz4, lz, cab, dmg, pkg, iso, qcow2,
     ova, squashfs), unrecognized binary/compressed blobs, or missing/errored gitleaks or zstd.
  3. Preserves leading '.' and '/' in member paths (removeprefix('./') only) and streams full file
     contents with zero truncation.
  4. Refuses (exit 1) secrets via gitleaks (in a text, and in the strings of a compiled program), a PEM private key
     header in a text file, a private key in a compiled program (a header and its body, or a body alone; a header that
     a message or a parser names, with no body after it, is not a key), forbidden archive segments
     (.git, .gitleaksignore, .env, ..), local workspace paths, a commit in a Go program's build information (the
     Server's programs are built without it), RFC 1918 addresses, the .io domain of our name (ours is
     olivares.ai), and non-public
     certificate identities on SHA256SUMS-server.pem when --expected-cert-identity is provided.

Exit codes:
  0  every asset inspected and clean
  1  refused (secret, PEM key, forbidden path, or certificate identity mismatch)
  2  unable to look (missing tool, unsupported/corrupt container or binary, invalid arguments)
"""
from __future__ import annotations

import argparse
import base64
import bz2
import ctypes
import gzip
import hashlib
import json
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
MAX_DEPTH = 12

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

PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 _-]+ )?(?:PRIVATE|TESTING) KEY(?: BLOCK)?-----", re.I)
LOCAL_WORKSPACE_RE = re.compile(r"/workspace/[A-Za-z0-9_.-]+")
# The Server's programs are built with -buildvcs=false: a commit in their build information is the private build tree's.
GO_VCS_STAMP_RE = re.compile(rb"\tvcs\.revision=[0-9a-f]{7,64}")
# Our domain is olivares.ai. Files put strings end to end, so the name counts whatever follows it.
WRONG_DOMAIN_RE = re.compile(r"olivares\.io", re.I)
PRIVATE_NET_RE = re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


# >>> private-key judge. The same lines stand in scripts/release/check-release-assets-leak.py and in
# appliance/images/ci/check-server-public-leak.py (each must run alone); test_leak_gate_private_keys.py compares them.
# A compiled program may name a PEM header in a message or hand it to a parser (OpenSSH, GnuTLS and every Go program
# that links an SDK do): the header is not a key. A key is a header and the body after it, or a body alone.
# Sample keys that a library publishes in its own source and the linker copies into our programs: the SHA-256 of the exact
# block, from BEGIN to END, and where it is published. Nothing else admits a key, and one file may hold each only once.
PUBLIC_TEST_KEYS = {
    "8cee609888800efd19ea312ebfca9b66575f1d95c2cc88846c018efbfe671501":
        "Go standard library, net/http/internal/testcert/testcert.go: LocalhostKey, the key of a test certificate",
    "1baeac79a6986396ba786d67029f862b71f0a15956527bcb2ae41a99906d806e":
        "github.com/stripe/goproxy, certs.go and key.pem: the demonstration CA key",
}
KEY_HEADER_RE = re.compile(rb"-----BEGIN ([A-Za-z0-9 _-]{0,100}?(?:PRIVATE|TESTING) KEY(?: BLOCK)?)-----", re.I)
KEY_WINDOW = 65536  # an RSA-16384 key in PEM is under 13 KiB
# What can stand between two lines of a body: white space, NUL, quotes and commas of a list, or an escaped line end.
_KEY_GAP = rb"(?:[\s\x00\"'`,]|\\+(?:[nrt]|x0[9aAdD]|u000[9aAdD])|%0[aAdD]|&#(?:10|13|x[aAdD]);)"
_KEY_FIELD_RE = re.compile(_KEY_GAP + rb"*[A-Za-z][A-Za-z0-9-]{1,40}:[ \t]*[^\r\n\\\x00]{0,200}(?=" + _KEY_GAP + rb")")
_KEY_TOKEN_RE = re.compile(_KEY_GAP + rb"*([A-Za-z0-9+/=]+)")
# How JSON, JavaScript, HTML and URLs write the +, / and = of a body. The match starts at the first of several backslashes,
# so a long run of them is read once.
_KEY_ESCAPE_RE = re.compile(
    rb"(?<!\\)\\+(?:[+/=]|(?:u00|x)(?:2[bBfF]|3[dD])|u\{0*(?:2[bBfF]|3[dD])\}|0(?:53|57|75))|%(?:25)*(?:2[bBfF]|3[dD])|"
    rb"&(?:amp;)*(?:#0*(?:43|47|61)|#[xX]0*(?:2[bBfF]|3[dD])|plus|sol|equals);")
_KEY_MIN_BODY = 40  # the shortest real body, an Ed25519 key, has 64 characters
# The first characters of a key body in base64 when its header is missing or stands elsewhere: PKCS#8 (RSA, EC, Edwards,
# encrypted), PKCS#1, SEC1 and OpenSSH. A certificate or a public key starts differently.
KEY_BODY_B64_RE = re.compile(
    rb"MII[A-Za-z0-9+/]{3}IBADANBgkqhkiG9w0BAQEFAAS[A-Za-z0-9+/]|MII[A-Za-z0-9+/]{3}IBAAK[BC][A-Za-z0-9+/]|"
    rb"MI[GH][A-Za-z0-9+/]AgEAMB[AM]GByqGSM49AgEG|MHcCAQEEI|MIGkAgEBBD|MIHcAgEBBE|"
    rb"MC4CAQAwBQYDK2V[uw]BCIEI|MEcCAQAwBQYDK2VxBDsEO|MII[A-P][A-Za-z0-9+/]{4}BgkqhkiG9w0BBQ|"
    rb"MI[GH][A-Za-z0-9+/]MF[A-Za-z0-9+/]GCSqGSIb3DQEF|b3BlbnNzaC1rZXktdjEA"
)
KEY_BODY_DER_RE = re.compile(
    rb"\x30\x82..\x02\x01\x00\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x04\x82|"
    rb"\x30\x82[\x01-\x20].\x02\x01\x00\x02\x82[\x00-\x10].\x00[\x80-\xff]|"
    rb"\x02\x01\x00\x30[\x10\x13]\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06[\x05\x08]|"
    rb"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65[\x6e\x70]\x04\x22\x04\x20|"
    rb"\x30\x47\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x71\x04\x3b\x04\x39|"
    rb"\x30(?:\x77|\x81[\x80-\xff])\x02\x01\x01\x04(?:\x20.{32}|\x30.{48}|\x42.{66})\xa0[\x05-\x0a]\x06[\x03-\x08]|"
    rb"openssh-key-v1\x00\x00\x00\x00[\x04-\x20](?:none|aes|chacha|3des)",
    re.DOTALL,
)
PEM_IN_B64_RE = re.compile(rb"LS0tLS1CRUdJTi[A-Za-z0-9+/]{24,}={0,2}")


# Starts of keys that our own public source carries as fixtures: a connector must refuse an inline credential, and the
# secret scanner's allowlist names the same strings. Each ends before the first private value of its kind of key. The
# SHA-256 of the exact block (BEGIN to END) or of the exact base64 run, then the kind, the number of bytes it decodes to
# and where it is published. A run one character longer, or the same start with the rest of a key after it, is another
# hash and is refused; check_key_prefixes() refuses to run with an entry that reaches a private value.
PUBLIC_KEY_PREFIXES = {
    "4eaacc72852aa39bda552b6b94a246a9ce69ce6356fea245842a69e13685f612": ("RSA-2048 PKCS#8", 40,
               "olivaresai/olivares 1.0.5: .github/linters/gitleaks.toml:284 and connectors/snowflake/snowflake_test.go:63"),
    "2d742314208a74563e3f7ff61260f1e576b28b643ff612b8b0767f4a7dd3c35f": ("RSA-2048 PKCS#8", 48,
               "olivaresai/olivares 1.0.5: .github/linters/gitleaks.toml:287 and connectors/salesforce/salesforce_test.go:60"),
}
# The DER every key of a kind starts with (None: any byte) and the byte where its first private value can begin. An
# RSA-2048 PKCS#8 key: SEQUENCE, version, rsaEncryption, OCTET STRING, RSAPrivateKey SEQUENCE, version, then the modulus
# (257 bytes with its leading zero) and the public exponent 65537, both public: the private exponent starts at byte 299.
KEY_PREFIX_KINDS = {
    "RSA-2048 PKCS#8": ((0x30, 0x82, 0x04, None, 0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
                         0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04, 0x82, 0x04, None, 0x30, 0x82, 0x04, None, 0x02, 0x01,
                         0x00, 0x02, 0x82, 0x01, 0x01, 0x00), 299),
}
_KEY_RUN_RE = re.compile(rb"[A-Za-z0-9+/=]+")


def check_key_prefixes(table) -> None:
    """Refuse a list of key starts that names an unknown kind or reaches the private values of its kind."""
    for digest, (kind, length, origin) in table.items():
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or kind not in KEY_PREFIX_KINDS or not origin:
            raise ValueError(f"PUBLIC_KEY_PREFIXES: invalid entry {digest!r}")
        start, private_from = KEY_PREFIX_KINDS[kind]
        if not len(start) * 2 // 3 <= length < private_from:
            raise ValueError(f"PUBLIC_KEY_PREFIXES: {digest[:12]} decodes to {length} bytes; a {kind} key's private "
                             f"values begin at byte {private_from}, and a start shorter than {len(start) * 2 // 3} "
                             "bytes does not show its kind")


def _key_body_follows(data, start: int) -> bool:
    """True when what follows a header is a key body: lines of base64 (40 characters or more), after any PEM fields."""
    limit = min(len(data), start + KEY_WINDOW)
    at = start
    while field := _KEY_FIELD_RE.match(data, at, limit):
        at = field.end()
    body_start = at
    total = 0
    tokens = []
    while token := _KEY_TOKEN_RE.match(data, at, limit):
        tok = token.group(1)
        tokens.append(tok)
        total += len(tok)
        at = token.end()
        if total >= _KEY_MIN_BODY:
            if all(len(t) >= 16 for t in tokens[:-1]) and (len(tokens) > 1 or len(tok) >= 16):
                return True
            joined = b"".join(tokens)
            if KEY_BODY_B64_RE.match(joined):
                return True
            if (len(tokens) >= 2 and all(len(t) >= 8 for t in tokens[:-1])
                    and any(65 <= b <= 90 for b in joined) and any(97 <= b <= 122 for b in joined)
                    and any(b in b"0123456789+/=" for b in joined)):
                return True
        if len(tok) < 16 and len(tokens) > 32:
            break  # prose or a short line that is not a wrapped key body
    # Lines broken shorter than 16 characters: still a body when nothing but base64 stands before the END line.
    end = data.find(b"-----END ", body_start, limit)
    if end < 0:
        return False
    inner = re.sub(_KEY_GAP, b"", bytes(data[body_start:end]))
    return len(inner) >= _KEY_MIN_BODY and re.fullmatch(rb"[A-Za-z0-9+/=]+", inner) is not None


def undo_escapes(data) -> bytes:
    """These bytes with every escaped +, / and = as the character itself."""
    def one(m):
        text = re.sub(rb"^%(?:25)+", b"%", m.group(0).lower())
        if text[-1:] in b"+/=":
            return text[-1:]
        return b"+" if re.search(rb"2b|43|53|plus", text) else b"=" if re.search(rb"3d|61|75|equals", text) else b"/"
    return _KEY_ESCAPE_RE.sub(one, data)


def private_keys(data) -> list:
    """Every private key in these bytes: (offset, kind, SHA-256 of its exact PEM block or base64 run, or "").

    They are read as they are, and again with the escapes of base64 undone: an escape ends a run of base64."""
    found = _keys_as_written(data)
    if _KEY_ESCAPE_RE.search(data):
        for offset, kind, digest in _keys_as_written(undo_escapes(data)):
            removed = 0  # by the escapes before it
            for m in _KEY_ESCAPE_RE.finditer(data):
                if m.start() - removed >= offset:
                    break
                removed += m.end() - m.start() - 1
            if (offset + removed, kind, digest) not in found:
                found.append((offset + removed, kind, digest))
    return found


def _keys_as_written(data) -> list:
    found, blocks = [], []
    for m in KEY_HEADER_RE.finditer(data):
        if not _key_body_follows(data, m.end()):
            continue
        close = b"-----END " + m.group(1) + b"-----"
        end = data.find(close, m.end(), m.end() + KEY_WINDOW)
        stop = end + len(close) if end >= 0 else m.end()
        digest = hashlib.sha256(bytes(data[m.start():stop])).hexdigest() if end >= 0 else ""
        blocks.append((m.start(), stop))
        found.append((m.start(), m.group(1).decode("ascii"), digest))
    for m in KEY_BODY_B64_RE.finditer(data):
        if not any(a <= m.start() < b for a, b in blocks) and _key_body_follows(data, m.start()):
            run = _KEY_RUN_RE.match(data, m.start())
            found.append((m.start(), "key body without its header", hashlib.sha256(bytes(run.group(0))).hexdigest()))
    for m in KEY_BODY_DER_RE.finditer(data):
        found.append((m.start(), "binary (DER or OpenSSH) key", ""))
    for m in PEM_IN_B64_RE.finditer(data):
        chunk = bytes(data[m.start():m.start() + min(m.end() - m.start(), KEY_WINDOW) // 4 * 4])
        try:
            inner = base64.b64decode(chunk)
        except ValueError:
            inner = b""
        if any(_key_body_follows(inner, h.end()) for h in KEY_HEADER_RE.finditer(inner)):
            found.append((m.start(), "PEM key in base64", ""))
    return found

def _key_body(data, offset: int) -> bytes:
    """The base64 of the key private_keys() found at offset: the body of its block, or the run that starts there."""
    header = KEY_HEADER_RE.match(data, offset)
    if header is None:
        run = _KEY_RUN_RE.match(data, offset)
        return bytes(run.group(0)) if run else b""
    end = data.find(b"-----END " + header.group(1) + b"-----", header.end(), header.end() + KEY_WINDOW)
    return re.sub(_KEY_GAP, b"", bytes(data[header.end():end])) if end >= 0 else b""


def _listed_key_start(data, offset: int, digest: str) -> bool:
    """Whether the key at offset is a start listed in PUBLIC_KEY_PREFIXES: its hash, its kind and its length."""
    entry = PUBLIC_KEY_PREFIXES.get(digest)
    if entry is None:
        return False
    kind, length, _ = entry
    start, private_from = KEY_PREFIX_KINDS[kind]
    body = _key_body(data, offset)
    body = body[:len(body) - (len(body) % 4 == 1)]  # a lone last character carries no whole byte
    try:
        der = base64.b64decode(body + b"=" * (-len(body) % 4), validate=True)
    except ValueError:
        return False
    return (len(der) == length < private_from and len(der) >= len(start) * 2 // 3
            and all(want is None or got == want for got, want in zip(der, start)))


# The rows of the two lists above that admitted something in this process.
KEYS_USED = set()


def refused_keys(data) -> list:
    """private_keys() without the first copy of each sample key of PUBLIC_TEST_KEYS and of each listed key start."""
    seen, out = set(), []
    for offset, kind, digest in private_keys(data):
        if digest and digest not in seen and (digest in PUBLIC_TEST_KEYS or _listed_key_start(data, offset, digest)):
            seen.add(digest)
            KEYS_USED.add(digest)
            continue
        out.append((offset, kind))
    return out


def unused_key_rows() -> list:
    """The rows of PUBLIC_TEST_KEYS and PUBLIC_KEY_PREFIXES that admitted nothing in this process, with their origin."""
    rows = {**PUBLIC_TEST_KEYS, **{digest: entry[2] for digest, entry in PUBLIC_KEY_PREFIXES.items()}}
    return sorted((digest, origin) for digest, origin in rows.items() if digest not in KEYS_USED)


try:
    check_key_prefixes(PUBLIC_KEY_PREFIXES)
except ValueError as _err:
    print(f"{Path(sys.argv[0]).name}: UNABLE TO LOOK — {_err}", file=sys.stderr)
    sys.exit(2)
# <<< private-key judge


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


def parse_rpm_file(path: Path, location: str, payload_dst: Path) -> tuple[list[tuple[str, str]], str]:
    """(the strings of both headers, each tag with its name here; the payload's compressor). Writes the payload to
    payload_dst. The strings of a tag that holds several (the changelog, the trigger scripts) are one to a line."""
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
                if kind in (6, 8, 9):  # STRING, STRING_ARRAY, I18NSTRING (one string per language)
                    strings = []
                    # A STRING is one string whatever its count says; a list can hold none.
                    for _ in range(1 if kind == 6 else int.from_bytes(entry[12:16], "big")):
                        nul = store.find(b"\x00", where)
                        if nul < 0:
                            raise Unable(f"{location}: unterminated RPM string tag {tag}")
                        strings.append(store[where:nul].decode("utf-8", "replace"))
                        where = nul + 1
                    tags[tag] = "\n".join(strings)
            return tags, start_offset + 16 + 16 * count + size

        signature, sig_end = read_header(96)
        main_start = (sig_end + 7) & ~7
        tags, main_end = read_header(main_start)
        if tags.get(1124, "cpio") != "cpio":
            raise Unable(f"{location}: unsupported RPM payload format {tags.get(1124)!r}")
        compressor = (tags.get(1125, "gzip") or "gzip").strip().lower()
        fh.seek(main_end)
        with payload_dst.open("wb") as out:
            shutil.copyfileobj(fh, out, CHUNK)
    strings = [(f"rpm-signature-tag-{tag}", text) for tag, text in sorted(signature.items())]
    return strings + [(f"rpm-tag-{tag}", text) for tag, text in sorted(tags.items())], compressor


# >>> signing-certificate reader: byte for byte the same in scripts/release/check-release-assets-leak.py and
# appliance/images/ci/check-server-public-leak.py (each must run alone); test_leak_gate_certificates.py compares them.
# cosign's --output-certificate writes the certificate Sigstore issued as the base64 of its PEM; a PEM is read as well.
PEM_CERT_BEGIN, PEM_CERT_END = b"-----BEGIN CERTIFICATE-----\n", b"-----END CERTIFICATE-----\n"
SAN_FIELD = "Subject Alternative Name (2.5.29.17)"
SIGNING_IDENTITY_FIELDS = {  # where Sigstore writes the workflow that signed: the extension's name, and its OID in DER
    SAN_FIELD: bytes.fromhex("551d11"),
    "Build Signer URI (1.3.6.1.4.1.57264.1.9)": bytes.fromhex("2b0601040183bf300109"),
    "Build Config URI (1.3.6.1.4.1.57264.1.18)": bytes.fromhex("2b0601040183bf300112"),
}


def der_encode(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 0x80:
        return bytes((tag, size)) + content
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes((tag, 0x80 | len(raw))) + raw + content


def der_element(data: bytes, at: int, end: int) -> tuple:
    """(tag, content start, content end) of the element at AT; ValueError when it does not fit before END."""
    if end - at < 2:
        raise ValueError("a truncated element")
    tag, size = data[at], data[at + 1]
    at += 2
    if size & 0x80:
        width = size & 0x7F
        if not 1 <= width <= 4 or at + width > end:
            raise ValueError("a length DER does not write")
        size = int.from_bytes(data[at:at + width], "big")
        at += width
    if tag & 0x1F == 0x1F or at + size > end:
        raise ValueError("an element no certificate holds")
    return tag, at, at + size


def der_children(data: bytes, at: int, end: int) -> list:
    out = []
    while at < end:
        out.append(der_element(data, at, end))
        at = out[-1][2]
    return out


def der_reencoded(data: bytes, at: int, end: int) -> bytes:
    """Every element from AT to END, parsed and written again as DER writes it."""
    return b"".join(der_encode(tag, der_reencoded(data, a, b) if tag & 0x20 else data[a:b])
                    for tag, a, b in der_children(data, at, end))


def one_certificate(raw: bytes) -> bytes:
    """The DER of RAW when it is exactly one certificate, as PEM or as the base64 of that PEM, with nothing before,
    inside or after it. Anything else is a ValueError."""
    pem = raw
    if not raw.startswith(PEM_CERT_BEGIN):
        pem = base64.b64decode(raw, validate=True)
        if base64.b64encode(pem) != raw:
            raise ValueError("not the base64 of one PEM certificate")
    der = base64.b64decode(pem.removeprefix(PEM_CERT_BEGIN).partition(PEM_CERT_END)[0])
    text = base64.b64encode(der)
    lines = b"".join(text[i:i + 64] + b"\n" for i in range(0, len(text), 64))
    if PEM_CERT_BEGIN + lines + PEM_CERT_END != pem:
        raise ValueError("bytes before, inside or after one PEM certificate")
    if len(der_children(der, 0, len(der))) != 1 or der_reencoded(der, 0, len(der)) != der:
        raise ValueError("not one DER element that encodes to the same bytes")
    return der


def signing_identity_fields(der: bytes, identity: str) -> dict:
    """{field: (start, end) of IDENTITY in DER}, for each SIGNING_IDENTITY_FIELDS extension that the certificate carries
    once and whose whole value is IDENTITY: one URI name in the SAN, one UTF8String in the others."""
    want = identity.encode("ascii")
    _tag, at, end = der_element(der, 0, len(der))
    _tag, at, end = der_element(der, at, end)  # tbsCertificate
    values = {}
    for tag, a, b in der_children(der, at, end):
        if tag == 0xA3:  # [3] EXPLICIT SEQUENCE OF Extension
            _tag, a, b = der_element(der, a, b)
            for _tag, first, last in der_children(der, a, b):
                parts = der_children(der, first, last)
                values.setdefault(der[parts[0][1]:parts[0][2]], []).append(parts[-1][1:])
    out = {}
    for field, oid in SIGNING_IDENTITY_FIELDS.items():
        whole = der_encode(0x30, der_encode(0x86, want)) if field == SAN_FIELD else der_encode(0x0C, want)
        found = values.get(oid, [])
        if len(found) == 1 and der[found[0][0]:found[0][1]] == whole:
            out[field] = (found[0][1] - len(want), found[0][1])
    return out


# <<< signing-certificate reader


class ServerPublicLeakGate:
    def __init__(self, work_dir: Path, expected_cert_identity: str = ""):
        self.work_dir = work_dir
        self.expected_cert_identity = expected_cert_identity
        self.certificate_checked = False
        self.gitleaks_dir = work_dir / "gitleaks-stage"
        self.gitleaks_dir.mkdir(parents=True, exist_ok=True)
        self.programs_dir = work_dir / "gitleaks-programs"
        self.programs_dir.mkdir(parents=True, exist_ok=True)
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
        m = WRONG_DOMAIN_RE.search(line)
        if m:
            self.record(f"{location}:{lineno}", f"wrong-domain ({m.group(0)})")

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
        self.certificate_checked = True
        try:
            der = one_certificate(path.read_bytes())
            fields = signing_identity_fields(der, self.expected_cert_identity)
        except (ValueError, IndexError) as err:
            self.record(location, f"not exactly one X.509 certificate and nothing else ({err})")
            return
        proc = subprocess.run([openssl, "x509", "-inform", "DER", "-noout"], input=der, capture_output=True, timeout=30)
        if proc.returncode != 0:
            raise Unable(f"{location}: openssl could not parse X.509 certificate "
                         f"({proc.stderr.decode('utf-8', 'replace').strip()[:200]})")
        for field in SIGNING_IDENTITY_FIELDS:
            if field not in fields:
                self.record(location, f"certificate {field} is not exactly {self.expected_cert_identity}")

    def scan_compiled_binary_file(self, location: str, path: Path) -> None:
        data = path.read_bytes()
        self._staged += 1
        (self.programs_dir / f"f{self._staged:06d}.txt").write_bytes(b"\n".join(re.findall(rb"[\x20-\x7e]{4,}", data)) + b"\n")
        m = re.search(LOCAL_WORKSPACE_RE.pattern.encode("ascii"), data)
        if m:
            self.record(location, f"local workspace path in binary ({m.group(0).decode('ascii')})")
        for offset, kind in refused_keys(data):
            self.record(location, f"private key in binary ({kind}, at {offset:#x})")
        m = re.search(WRONG_DOMAIN_RE.pattern.encode("ascii"), data, re.I)
        if m:
            self.record(location, f"wrong-domain in binary ({m.group(0).decode('ascii')})")
        m = GO_VCS_STAMP_RE.search(data)
        if m:
            self.record(location, f"Go build information names the commit it was built from ({m.group(0).decode('ascii')})")

    def scan_text(self, location: str, data: bytes) -> None:
        """The rules that read a text whole: the secret scan, which run_gitleaks runs once over all of them, and a key."""
        if data:
            self._staged += 1
            (self.gitleaks_dir / f"f{self._staged:06d}.txt").write_bytes(data)
        for offset, kind in refused_keys(data):
            self.record(location, f"private key in text ({kind}, at {offset:#x})")

    def scan_text_file(self, location: str, path: Path) -> None:
        data = path.read_bytes()
        self.scan_text(location, data)
        for lineno, raw_line in enumerate(data.splitlines(), 1):
            self.check_text_line(location, lineno, raw_line.decode("utf-8", "replace"))

    def scan_strings(self, location: str, strings: list[tuple[str, str]]) -> None:
        """Text of an archive that is in none of its files, as (where it is, text): the rules of a text file read it."""
        self.scan_text(location, "\n".join(text for _, text in strings).encode("utf-8", "surrogateescape"))
        for where, text in strings:
            for lineno, line in enumerate(text.splitlines(), 1):
                self.check_text_line(where, lineno, line)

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
        if is_compiled_binary_magic(head) or is_known_media_magic(head):
            self.scan_compiled_binary_file(location, path)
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
        links: list[tuple[str, str]] = []
        try:
            with tarfile.open(path, mode="r:*") as tf:
                for member in tf:
                    rel = normalize_member(member.name)
                    mloc = f"{location}!/{rel}"
                    self.check_member_path(mloc, rel)
                    if member.issym() or member.islnk():
                        links.append((f"{mloc} (link target)", member.linkname or ""))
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
        self.scan_strings(f"{location}! (link targets)", links)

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
            strings, compressor = parse_rpm_file(path, location, comp_path)
            self.scan_strings(f"{location} (rpm header)", [(f"{location}:{tag}", text) for tag, text in strings])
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
        links: list[tuple[str, str]] = []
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
                    self.scan_strings(f"{location} (link targets)", links)
                    return
                rel = normalize_member(name)
                mloc = f"{location}/{rel}"
                self.check_member_path(mloc, rel)
                ftype = mode & 0o170000
                if ftype == 0o120000:
                    fh.seek(data_start)
                    links.append((f"{mloc} (link target)", fh.read(filesize).decode("utf-8", "surrogateescape")))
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
        if not shutil.which("gitleaks"):
            raise Unable("gitleaks is not on PATH (fail-closed)")
        # scripts/scan-secrets.py reads every file whole and holds the scanner to its version. It stands beside a copy of
        # this gate, or in the scripts directory of the repository. The rules for a compiled program stand beside it.
        here = Path(__file__).resolve()
        places = [here.with_name("scan-secrets.py")] + [p / "scripts/scan-secrets.py" for p in here.parents[3:4]]
        script = next((p for p in places if p.is_file()), None)
        if script is None:
            raise Unable("missing scan-secrets.py: the secret scan")
        self._scan_secrets(script, self.gitleaks_dir, [], "public Server release assets")
        rules = script.with_name("artifact-secrets-binary.toml")
        if any(self.programs_dir.iterdir()) and not rules.is_file():
            raise Unable(f"missing {rules.name}: the secret rules for compiled programs")
        self._scan_secrets(script, self.programs_dir, ["--config", str(rules)], "the compiled programs of the assets")

    def _scan_secrets(self, script: Path, staged: Path, config: list[str], where: str) -> None:
        if not any(staged.iterdir()):
            return
        report = self.work_dir / f"{staged.name}.json"
        proc = subprocess.run([sys.executable, "-IB", str(script), "--source", str(staged), "--report", str(report), *config],
                              capture_output=True, text=True, timeout=3700)
        if proc.returncode not in (0, 1) or not report.is_file():
            raise Unable(f"the secret scan did not finish (exit {proc.returncode}): {proc.stderr.strip()[-200:]}")
        found = json.loads(report.read_text(encoding="utf-8"))
        if bool(found) != (proc.returncode == 1):
            raise Unable("the secret scan's report does not match its exit code")
        # A program may name a PEM header without a key: scan_compiled_binary_file judges the keys of a program.
        if staged == self.programs_dir:
            found = [leak for leak in found if leak["RuleID"] != "private-key"]
        if found:
            self.record("gitleaks", f"secret(s) detected inside {where} (output redacted)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", required=True, type=Path, help="directory containing Server release files")
    parser.add_argument(
        "--expected-cert-identity",
        default="",
        help="the signing identity SHA256SUMS-server.pem must carry, whole, in its SAN, Build Signer and Build Config fields",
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
            if args.expected_cert_identity and not gate.certificate_checked:
                raise Unable("--expected-cert-identity was given and there is no SHA256SUMS-server.pem to check")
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
