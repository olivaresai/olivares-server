# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""What the installer's storage plan erases, for the erase confirmation (tui/spokes/erase_confirmation.py).

Plain Python on plain values, so the appliance tests run it without Anaconda: an action is a dict with the fields of
Anaconda's DeviceActionData (type, object, what, name, mount), a disk a dict with name, model and size (a text)."""
import hashlib
import re

# Destroying an empty partition table loses nothing: a disk's partitions show their own destroy actions. Nor does
# destroying a format blivet cannot name («Unknown», or «unformatted»): a disk or partition with no partition table,
# file system or signature, which is what a blank disk has before the plan writes its first partition table (Anaconda
# 40.22.3.57 lists it as «destroy format Unknown» on the disk, measured). A partition so described still shows its own
# «destroy device» action.
TABLE = "partition table"
EMPTY = ("unknown", "unformatted")


def disk_of(name, disks):
    """The disk that device NAME is or is a partition of (vda, vda1, nvme0n1p2, md127p1), or None (a logical volume)."""
    for disk in sorted(disks, key=len, reverse=True):
        if name == disk or re.fullmatch(re.escape(disk) + r"p?[0-9]+", name):
            return disk
    return None


def erased(actions, disks):
    """{disk or None: [(device, [what it held, ...]), ...]}: each existing device or format the plan destroys, by disk.
    An empty dict when the plan destroys nothing that held data."""
    found = {}
    for action in actions:
        if action.get("type") != "destroy":
            continue
        what = action.get("what") or ""
        if action.get("object") == "format" and (what.startswith(TABLE) or what.lower() in EMPTY):
            continue
        name = action.get("name") or ""
        held = found.setdefault(disk_of(name, disks), {}).setdefault(name, [])
        if action.get("object") == "format" and what:
            mount = action.get("mount") or ""
            held.append(what + (" " + mount if mount else ""))
    return {disk: sorted((name, sorted(set(held))) for name, held in devices.items()) for disk, devices in found.items()}


def names(plan):
    """What the person types to confirm: the name of each disk the plan erases, or «erase» when it erases only devices
    of no disk by name."""
    named = sorted(disk for disk in plan if disk)
    return named or (["erase"] if plan else [])


def digest(plan):
    """One value for one plan: a confirmation holds while the plan it confirmed stays the same."""
    return hashlib.sha256(repr(sorted((str(disk), devices) for disk, devices in plan.items())).encode()).hexdigest()


def typed(text, plan):
    """True when TEXT names exactly the disks the plan erases, in any order."""
    wanted = names(plan)
    return bool(wanted) and sorted((text or "").split()) == wanted


def describe(plan, disks, systems):
    """The lines the spoke shows: each disk the plan erases with its model and size, what each of its partitions holds,
    and the installed systems on what it erases. DISKS: {name: {"model": text, "size": text}}; SYSTEMS: [(name,
    [device, ...]), ...] as Anaconda finds them."""
    lines = []
    destroyed = {name for devices in plan.values() for name, _ in devices}
    for disk in sorted(plan, key=lambda d: (d is None, d or "")):
        if disk:
            info = disks.get(disk, {})
            head = ", ".join(part for part in (info.get("model"), info.get("size")) if part)
            lines.append("%s%s" % (disk, " (%s)" % head if head else ""))
        else:
            lines.append("Volumes on these disks")
        for name, held in plan[disk]:
            lines.append("  %s: %s" % (name, ", ".join(held) if held else "everything on it"))
    on = sorted({system for system, devices in systems
                 if any(d in destroyed or disk_of(d, [x for x in plan if x]) for d in devices)})
    if on:
        lines.append("Installed systems erased: " + ", ".join(on))
    return lines
