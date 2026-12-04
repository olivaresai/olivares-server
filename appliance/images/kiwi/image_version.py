# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Translate a product version to or from the version stored in an image RPM."""
import re
import sys
from pathlib import Path

RELEASE = re.compile(r"0\.[1-9][0-9]*|(?:[1-9]|1[0-9]|2[0-4])\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")


def convert_version(value, *, from_rpm=False):
    if from_rpm and value == "0.0.0~dev":
        return "0.0.0-dev"
    if value == "0.0.0-dev" or RELEASE.fullmatch(value):
        return value
    separator, replacement = ("~rc.", "-rc.") if from_rpm else ("-rc.", "~rc.")
    base, found, number = value.partition(separator)
    if found and re.fullmatch("[1-9][0-9]*", number) and RELEASE.fullmatch(base) and not base.startswith("0."):
        return base + replacement + number
    raise ValueError(f"invalid image {'RPM' if from_rpm else 'product'} version: {value!r}")


def native_build_version(value, release_file=None):
    native = convert_version(value)
    if native != value:
        source = release_file if release_file is not None else Path(__file__).resolve().parents[3] / "RELEASE-VERSION"
        series = [row.strip() for row in source.read_text().splitlines() if row.strip() and not row.startswith("#")]
        if series != [value.split("-rc.")[0]]:
            raise ValueError("candidate series differs from RELEASE-VERSION")
    return native


if __name__ == "__main__":
    try:
        print(native_build_version(sys.argv[1]))
    except (OSError, ValueError) as error:
        sys.exit(str(error))
