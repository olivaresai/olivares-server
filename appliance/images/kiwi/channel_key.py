#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
# Additional terms under AGPL-3.0-only section 7(a) disclaim warranty and limit liability: see DISCLAIMER.md at the repository root.
"""channel_key.py CHANNEL KEY_FILE — the package-repository key file an image trusts after it is installed, checked against
its channel before any build reads it.

An image proves the whole chain of trust with its channel's key: the key file the build is given is installed at
/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository (the KIWI overlay, or the Anaconda medium's file the kickstart's
%post installs), and the installed system verifies every later Olivares package with it. The delivery's own key, which
verifies the packages at build time, is a separate input and is never installed in its place.

CHANNEL is one of the channels package-repository-key.json pins: release (release_fingerprint, the production key) or
rc-test (rc_test_fingerprint, the rehearsal key of the private candidate channel, and rc_test_package_fingerprint, the
RC-TEST key its publisher signs the channel's rpms with); channel-keys/ beside this script holds both channels' files.
KEY_FILE is one OpenPGP public key block, armored or binary, that holds exactly the channel's keys: the release key alone,
or the rehearsal key and the RC-TEST package key.

A channel is one thing: its key, its product repository file and its licensing service origin (channel_routes of
package-repository-key.json) are checked together. The repository file must have one [olivares] section, both signature
checks on, the trusted key's path and skip_if_unavailable=1; the release channel's is enabled and its image writes no
licensing endpoint (the product's default is its origin); another channel's names <origin>/dnf/v1/, is disabled, and
its image writes its origin to /etc/olivares-appliance/licensing-endpoint. On success it prints one line:

  FINGERPRINT BASEURL ENDPOINT REPOSITORY_FILE

ENDPOINT being the origin the image writes, or - when it writes none, and REPOSITORY_FILE the absolute path of the file
the image's /etc/yum.repos.d/olivares.repo must hold.

  exit 0  the file holds exactly the channel's public keys, and the channel's route agrees with it
  exit 1  refused: the file holds another key, one key too many or too few, more than one key block, a secret key, or no
          key; or the channel's repository file and licensing origin disagree
  exit 2  it cannot run: an unknown channel, or a key file that is missing or unreadable"""
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delivery_check import key_fingerprint, packets, unarmor  # noqa: E402

PINS = Path(__file__).resolve().parent / "package-repository-key.json"
ROOT = Path(__file__).resolve().parents[3]
ORIGIN = re.compile(r"https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[1-9][0-9]{0,4})?")
# The channel names a build takes, and the fields of package-repository-key.json that pin the keys of each one's file, the
# channel's repository key first. The rc-test channel's rpms are signed by its own package key, so its file holds both
# (dnf checks a package against every key of its repository's gpgkey file).
CHANNELS = {"release": ("release_fingerprint",), "rc-test": ("rc_test_fingerprint", "rc_test_package_fingerprint")}
ARMOR = re.compile(rb"-----BEGIN PGP ([A-Z ]+)-----")
PUBLIC_KEY, SECRET_KEY, SECRET_SUBKEY = 6, 5, 7


def channel_fingerprints(channel):
    """The fingerprints package-repository-key.json pins for CHANNEL's key file, its repository key first; KeyError for a
    channel it does not name."""
    pins = json.loads(PINS.read_text())
    return [pins[field].upper() for field in CHANNELS[channel]]


def repository_settings(text):
    """The [olivares] section of a repository file as {key: [values]}; ValueError unless it is the file's one section."""
    sections, settings = [], {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            sections.append(line)
            continue
        key, equals, value = line.partition("=")
        if not equals or not sections:
            raise ValueError("the line %r is not key=value in a section" % line)
        settings.setdefault(key.strip(), []).append(value.strip())
    if sections != ["[olivares]"]:
        raise ValueError("it holds the sections %s, not [olivares] alone" % (", ".join(sections) or "none"))
    return settings


def channel_route(channel):
    """(baseurl, endpoint, repository file) of CHANNEL, endpoint being "-" when its image writes none; ValueError when its
    repository file and licensing origin disagree with each other or with the key the image trusts."""
    pins = json.loads(PINS.read_text())
    route = pins["channel_routes"][channel]
    origin, writes = route["licensing_origin"], route["licensing_endpoint_file"]
    if not isinstance(origin, str) or not ORIGIN.fullmatch(origin) or not isinstance(writes, bool):
        raise ValueError("the %s channel's licensing origin is not one https origin: %r" % (channel, origin))
    path = (ROOT / route["repository_file"]).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("the %s channel's repository file is outside the repository: %s" % (channel, path))
    settings = repository_settings(path.read_text())
    want = {"gpgcheck": "1", "repo_gpgcheck": "1", "skip_if_unavailable": "1", "gpgkey": "file://" + pins["image_key_path"],
            "enabled": "0" if writes else "1"}
    for key, value in want.items():
        if settings.get(key) != [value]:
            raise ValueError("%s sets %s to %s, not %s" % (path, key, settings.get(key, ["nothing"]), value))
    baseurl = settings.get("baseurl", [])
    if len(baseurl) != 1 or not baseurl[0].startswith("https://") or any(c.isspace() for c in baseurl[0]):
        raise ValueError("%s does not name one https baseurl" % path)
    if writes and baseurl[0] != origin + "/dnf/v1/":
        raise ValueError("%s names %s, not the %s channel's repository %s/dnf/v1/" % (path, baseurl[0], channel, origin))
    if not writes and baseurl[0].startswith(origin + "/"):
        raise ValueError("%s names the licensing service %s, which serves no repository without a credential" % (path, origin))
    return baseurl[0], origin if writes else "-", path


def public_keys(data):
    """The fingerprints of the public keys DATA holds, in order; ValueError when it is not one key block, holds a secret
    key, or no key."""
    blocks = ARMOR.findall(data)
    if blocks and blocks != [b"PUBLIC KEY BLOCK"]:
        raise ValueError("the file holds %d armored blocks (%s), not one public key block"
                         % (len(blocks), ", ".join(b.decode() for b in blocks)))
    found = list(packets(unarmor(data)))
    tags = [tag for tag, _ in found]
    if SECRET_KEY in tags or SECRET_SUBKEY in tags:
        raise ValueError("the file holds a secret key")
    keys = [key_fingerprint(body) for tag, body in found if tag == PUBLIC_KEY]
    if not keys:
        raise ValueError("the file holds no public key")
    return keys


def main(argv):
    if len(argv) != 2:
        print("usage: channel_key.py release|rc-test KEY_FILE", file=sys.stderr)
        return 2
    channel, key = argv
    if channel not in CHANNELS:
        print("channel_key.py: the channel is %s, not %r" % (" or ".join(CHANNELS), channel), file=sys.stderr)
        return 2
    try:
        data = Path(key).read_bytes()
    except OSError as error:
        print("channel_key.py: no key for the %s channel: %s" % (channel, error), file=sys.stderr)
        return 2
    expected = channel_fingerprints(channel)
    try:
        actual = public_keys(data)
    except (ValueError, IndexError) as error:
        print("channel_key.py: refused: %s: %s" % (key, error), file=sys.stderr)
        return 1
    if sorted(actual) != sorted(expected):
        print("channel_key.py: refused: %s holds the key%s %s; the %s channel's key is %s%s"
              % (key, "s" if len(actual) > 1 else "", ", ".join(actual), channel, expected[0],
                 "".join(" with its package key %s" % extra for extra in expected[1:])), file=sys.stderr)
        return 1
    try:
        baseurl, endpoint, repository = channel_route(channel)
    except (ValueError, OSError, KeyError) as error:
        print("channel_key.py: refused: the %s channel's repository and licensing origin: %s" % (channel, error),
              file=sys.stderr)
        return 1
    print(expected[0], baseurl, endpoint, repository)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
