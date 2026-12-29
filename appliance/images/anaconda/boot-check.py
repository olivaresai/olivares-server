#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""boot-check.py --iso PATH|URL --sha256 HEX [--disk QCOW2] [--work DIR]: install an Olivares AI Server installer ISO once
in a VM, as a person would, and say whether it holds. The same script runs on a rehearsal ISO (publish=false) and, at
the release, on the published ISO named by its sha256, before any download link is published.

The VM is KVM with UEFI (OVMF), a blank 40 GiB disk and a network, and no seed: no kickstart, no answer and no kernel
argument of ours. The guest has no outbound network (QEMU restrict=on), so the install has the ISO's own repository and
nothing else, as on a machine with no internet; the host still reaches the guest's 8443 through a forwarded port.
--online leaves the outbound network open to tell a network cause from another, and installs-offline then fails.
--package-lock LOCK requires LOCK to be the package lock the ISO carries (check locked-base-packages). --channel-key KEY requires
the package-repository key the installed system trusts (/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository) to be
KEY byte for byte: the channel's key the build was given (check trusts-channel-key). The script reads the installer's screen from the shell Anaconda offers on TTY2 (the kernel's copy of
TTY1, written to the serial port) and answers the Installation Summary the way a person does: the disk, then an
administrator with a password made for this run and never written down. After the install it logs in on the installed
system's serial console as that administrator. The serial console can damage a character, so the guest sends the package
list, the audited denials and the installer's failed units with their digest; an answer that does not match it is asked
for again, and one that never does fails its check. Checks, each PASS or FAIL:

  boots-without-seed      the installer reaches its Installation Summary with nothing given to it
  asks-before-erasing     the summary pauses before touching the disk (Installation Destination [!] on the server
                          ISO, [x] or [!] on the GNOME ISO where autopart keeps clearpart --none) with zero disk bytes
                          written until the person has chosen it
  installs-offline        the install finishes (Installation complete) while the guest has no outbound network
  no-failed-unit          `systemctl --failed` lists no unit, in the installer and on the installed system after its
                          first boot; the evidence keeps each failed unit's systemctl status and journal of the boot
  locked-base-packages    the installed system's base RPMs (rpm -qa, less the product's own packages and gpg-pubkey)
                          are exactly those the ISO's own package lock (/package-lock.json, the build's record) names
                          from its BaseOS and AppStream, and the kernel it booted (uname -r) is a kernel of that lock
  tty1-shows-address      what the installed system's tty1 shows (the issue banner agetty renders) names
                          https://ADDRESS:8443/setup, and ADDRESS is the guest's own (the one setup-answers-on-8443
                          verifies the 8443 leaf for): the banner and the certificate's names never drift apart. On the
                          desktop installer's system tty1 is gdm (INSTALL.md), so its banner is read where agetty
                          draws it there, the serial console
  no-selinux-denial       the installed system enforces SELinux and, since its boot, audited no denial other than the rows
                          of appliance/selinux/expected-denials.tsv (read with sudo as the administrator)
  setup-answers-on-8443   from the host, over TLS verified with the server's own CA (the one GET /v1/server/ca.crt
                          hands out) for the guest's address: GET /v1/server-info says setup_required true, and
                          GET https://GUEST:8443/setup answers 200 with a non-empty HTML page (the server answers every
                          unknown path with the console's page and 200, so the status alone proves nothing)
  person-created          first-boot setup with the root-only setup token (sent from the guest, so the token never
                          leaves it), then an administrator signs in and creates a person, who signs in
  person-terminal-opens   that person opens a terminal in their own folder through the API the console uses, and its
                          shell runs as olivares_terminal_t
  person-home-write-read  the shell writes a file in the person's home and reads it back; the file is
                          olivares_person_home_t
  person-terminal-no-avc  the system is enforcing and `ausearch -m AVC,USER_AVC,SELINUX_ERR -ts <check start>` (sudo, as
                          the administrator) holds no record naming either type
  erase-needs-the-disk-name  the same ISO, booted again on the disk the install wrote (through an overlay: that disk is
                          never written) once the installed system has shut down (systemctl poweroff), where an
                          operating system now is: with the disk picked again and «Use All
                          Space», the summary marks «Erase confirmation» [!] naming the disk and refuses to begin; the
                          spoke lists the disk with what it erases; a wrong name confirms nothing; the disk's name marks
                          it [x]. From the disk picked again to the confirmed spoke the guest writes nothing to it
                          (qemu's own count of its writes). Before that the installer scans the disk, twice: it mounts
                          the installed XFS file systems read-only, which makes XFS write to their logs. The second
                          scan writes no more than the first; nothing is discarded at any time; and in every reading
                          each byte that differs from the installed disk lies in one of those logs (or is the log
                          position and checksum in that file system's superblock). The installation is never begun

The host's own administration, from the host through ports forwarded to the guest (9090, and 18080 for a
container), after the administrator binds the guest's interface to the olivares-management zone as appliance/README.md
says (Cockpit answers nowhere else):

  cockpit-signs-in        Cockpit's sign-in (PAM) lets the administrator in: GET /cockpit/login with basic
                          authentication answers 200 with a session cookie and a CSRF token
  cockpit-pages-answer    for that session, the firewall, network, storage and updates pages are served, and the D-Bus
                          service each one drives (firewalld, NetworkManager, UDisks2, PackageKit) answers through the
                          session's own bridge (an external channel running busctl as the signed-in administrator)
  first-admin-on-iso      the account made in Anaconda's User creation spoke is a wheel member and signs in to Cockpit
  first-admin-on-disk-image  --disk: the seedless disk image, booted as it ships (no seed), shows the setup token on
                          tty1; the product's first run (POST /v1/setup, the new administrator's sign-in, then POST
                          /v1/setup/host-admin) makes the host administrator, who signs in on the serial console (a
                          wheel member) and to Cockpit
  tty1-token-until-first-admin  --disk: tty1 shows the setup token while no administrator exists and not once the host
                          administrator does (tty1's text read from the kernel's copy, /dev/vcs1), and the serial
                          console never shows it
  one-ca-8443-9090        a TLS handshake with 8443 and one with 9090, each trusting only the CA the product hands out
                          (GET /v1/server/ca.crt) for the guest's address, both succeed
  published-port-survives-reload  a port Docker publishes (-p 18080) answers from the host before and after
                          `firewall-cmd --reload`

--disk is the Server's KIWI disk image; it boots in a second VM once the first has stopped, and is never written. Nobody
can sign in to read its tty1 before its first administrator exists, so that VM is handed one observer unit as an SMBIOS
credential (the boot battery's mechanism), which copies the kernel's copy of tty1 to a second serial port (tty1.log).
Exit 0 when every check passes, 1 when one fails, 2 when the VM could not run. The evidence (each screen read, the unit
lists, the setup page's answer and the CA's fingerprint) is DIR/boot-check.json. Every serial.log under DIR and the
evidence leave the run with each one-time setup token blanked (olst_REDACTED): the job uploads them, and the disk image's
tty1.log holds its token. Needs qemu-system-x86_64, qemu-img, OVMF (/usr/share/OVMF) and /dev/kvm."""
import argparse
import base64
import bisect
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

OVMF = Path("/usr/share/OVMF")
CHECKS = ("boots-without-seed", "asks-before-erasing", "installs-offline", "no-failed-unit", "locked-base-packages",
          "tty1-shows-address",
          "no-selinux-denial", "setup-answers-on-8443", "cockpit-signs-in", "cockpit-pages-answer", "first-admin-on-iso",
          "first-admin-on-disk-image", "tty1-token-until-first-admin", "one-ca-8443-9090", "published-port-survives-reload")
# The address QEMU's user network gives the guest by DHCP. The server's certificate names its interface addresses, and
# a person opens the address the banner shows, so the setup page is verified for this name.
GUEST = "10.0.2.15"
# The package lock build.sh puts at the ISO's root: the NEVRA and repository path of every RPM its media carry.
PACKAGE_LOCK = "/package-lock.json"
# The packages whose version-release.arch is a kernel's uname -r.
KERNEL_PACKAGES = ("kernel", "kernel-core")
# The package-repository key the installed system trusts: its channel's (kickstart %post, KIWI overlay).
TRUSTED_KEY = "/etc/pki/rpm-gpg/RPM-GPG-KEY-olivares-package-repository"
EXPECTED_DENIALS = Path(__file__).resolve().parents[2] / "selinux/expected-denials.tsv"
BEGIN, END = "@@CHECK-BEGIN@@", "@@CHECK-END@@"
# What is typed to print them: a console that echoes the command line must not show the markers themselves.
# A key is held KEY_HOLD_MS and the next one sent KEY_INTERVAL seconds after it: released before the next is pressed.
KEY_HOLD_MS, KEY_INTERVAL, INSTALLER_SHELL_TRIES = 30, 0.10, 3
SAY_BEGIN, SAY_END = "echo @@CHECK-BEG''IN@@", "echo @@CHECK-EN''D@@"
# The serial console the checks read is also PID 1's and the kernel's (console=ttyS0): a status line such as «[  OK  ]
# Finished kdump.service» can arrive between the markers. Each line a command prints carries a tag, and only tagged lines
# are its answer. The tag is split in what is typed, as the markers are.
STATE_TAG, UNIT_TAG, LINE_TAG = "@@STATE ", "@@UNIT ", "@@LINE "
TAG_STATE, TAG_UNIT, TAG_LINE = "sed 's/^/@@S''TATE /'", "sed 's/^/@@U''NIT /'", "sed 's/^/@@L''INE /'"
LIST_FAILED = "systemctl --failed --no-pager --plain --no-legend 2>&1"
FAILED_UNITS = LIST_FAILED + " | " + TAG_UNIT
INSTALLER_CMDLINE = "cat /proc/cmdline 2>&1 | " + TAG_LINE
INSTALLER_RPMS = "rpm -qa | sort | " + TAG_LINE
INSTALLER_LORAX_PACKAGES = "cat /root/lorax-packages.log 2>&1 | " + TAG_LINE
# What a failed unit's systemctl status and its journal of this boot say, so a red names its cause: its last
# JOURNAL_LINES lines, each tagged as the command's, for at most JOURNALED_UNITS units. Only a unit name is typed.
JOURNAL_TAG, TAG_JOURNAL = "@@JOURNAL ", "sed 's/^/@@J''OURNAL /'"
JOURNAL_LINES, JOURNALED_UNITS = 60, 5
# The serial console can double or drop a character: one «6.12..0» in 560 packages failed an image build whose packages
# were the locked ones, and in a list that passes when it names nothing bad, one can hide what it names. The guest sends
# such an answer with the digest of the text it holds (sent_whole), and it is read up to WHOLE_READINGS times (whole).
DIGEST_TAG, TAG_DIGEST = "@@DIGEST ", "sed 's/^/@@D''IGEST /'"
WHOLE_READINGS = 3
INSTALLED_RPMS = "rpm -qa --qf '%{NAME}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}|%{ARCH}\\n' | sort"
# The SELinux mode and the audited denials, one answer: neither counts without the other. ausearch reads a start date in
# its own locale, and the installed system's is en_US.UTF-8: it runs in the C locale, the one a caller writes the date in.
AUDIT = "getenforce; %s env LC_ALL=C ausearch --input-logs -m AVC,USER_AVC,SELINUX_ERR -ts %s </dev/null 2>&1"
UNIT_NAME = re.compile(r"[A-Za-z0-9@_.:-]+\.(service|socket|target|mount|automount|swap|path|timer|device|scope|slice)")
HUB = r"'b' to begin installation"
# The kickstart mkksiso embeds at the ISO's root (anaconda/build.sh: mkksiso --ks /work/olivares.ks), and the boot
# menu UEFI firmware reads.
KICKSTART = "/olivares.ks"
GRUB_CFG = "/EFI/BOOT/grub.cfg"
# GRUB's menu on the serial port, before its timeout boots the default entry.
GRUB_MENU = "to edit the commands"
SHIFTED = {"|": "backslash", ">": "dot", "_": "minus", ":": "semicolon", "@": "2", "&": "7", "*": "8", "$": "4", "?": "slash",
           "(": "9", ")": "0", '"': "apostrophe", "+": "equal", "^": "6"}
PLAIN = {" ": "spc", "-": "minus", "/": "slash", ".": "dot", ";": "semicolon", "=": "equal", "\n": "ret", ",": "comma",
         "'": "apostrophe", "[": "bracket_left", "]": "bracket_right"}
# The text of TTY1 from the kernel's copy of that console (/dev/vcsa1: rows, columns, cursor, then character and
# attribute bytes), printed one line per row. The installer image has python3 (Anaconda) but no fold.
SCREEN = ("python3 -c 'd=open(\"/dev/vcsa1\",\"rb\").read();c=d[1];t=d[4::2];"
          "[print(t[i:i+c].decode(\"latin1\").rstrip()) for i in range(0,len(t),c)]'")
# The guest's `sync`, answered only when it succeeded.
SYNCED = "sync && echo synced | " + TAG_LINE
# qemu's counts of what the guest did to its disk. qemu 8.2.2 counts no discard of a virtio disk (measured): the overlay
# drops what the guest discards (discard=unmap), and disk_changes sees that it reads as zeros. qemu drops whole clusters
# only, so the overlay's are 4 KiB and not the default 64: a smaller discard is not seen.
OVERLAY_CLUSTER = 4096
WRITE_COUNTS = ("wr_bytes", "wr_operations")
OTHER_COUNTS = ("unmap_bytes", "unmap_operations", "failed_wr_operations", "failed_unmap_operations")
# CHANGED_MOST: a scan changes about 8200 sectors (measured); far more is no scan, and is not worth listing.
SECTOR, CHUNK, CHANGED_MOST = 512, 1 << 20, 1 << 17
DISK = "disk"
USER = "bootcheck"
# The guest ports the host reaches besides 8443: Cockpit, and the port a container publishes.
COCKPIT, PUBLISHED = 9090, 18080
# The product administrator the disk image's first run makes (POST /v1/setup), before the host administrator.
DISK_ADMIN_EMAIL = "bootcheck@example.com"
# Cockpit's pages the row names (/cockpit/@localhost/PACKAGE/PAGE, the package by its manifest's name), each with the
# D-Bus property of the service the page drives and what that property says when the service works.
PAGES = (
    ("firewall", "network/firewall.html",
     ("org.fedoraproject.FirewallD1", "/org/fedoraproject/FirewallD1", "org.fedoraproject.FirewallD1", "state"),
     r's "RUNNING"'),
    ("network", "network/index.html",
     ("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager", "org.freedesktop.NetworkManager", "State"),
     r"u (50|60|70)"),  # connected: local, site or global
    ("storage", "storage/index.html",
     ("org.freedesktop.UDisks2", "/org/freedesktop/UDisks2/Manager", "org.freedesktop.UDisks2.Manager", "Version"),
     r's "[0-9][0-9.]*"'),
    ("updates", "updates/index.html",
     ("org.freedesktop.PackageKit", "/org/freedesktop/PackageKit", "org.freedesktop.PackageKit", "BackendName"),
     r's "[a-z0-9-]+"'),
)
# The administrator's step that opens Cockpit to a network (appliance/README.md, the management zone): the interface
# that holds the guest's global IPv4 address into olivares-management, then a reload. Not the default route's: the
# offline guest (QEMU restrict=on) has none.
MANAGE = ("iface=$(ip -o -4 addr show scope global | awk '{print $2; exit}'); sudo firewall-cmd --permanent "
          "--zone=olivares-management --change-interface=$iface && sudo firewall-cmd --reload && echo bound $iface")
# A container that publishes PUBLISHED, from an image made here of links into the host's /usr (the guest may reach no
# registry): python3's HTTP server. Its SELinux label is off, so what is measured is the firewall alone.
PUBLISH = ("d=$(mktemp -d) && ln -s usr/bin $d/bin && ln -s usr/lib64 $d/lib64 && ln -s usr/lib $d/lib "
           "&& mkdir $d/usr && tar -C $d -c . | sudo docker import - bootcheck/usr >/dev/null && sudo docker run -d "
           "--name bootcheck-port --security-opt label=disable -v /usr:/usr:ro -p {0}:{0} bootcheck/usr "
           "/usr/bin/python3 -m http.server {0} && echo published").format(PUBLISHED)
RELOAD = "sudo firewall-cmd --reload && sleep 5 && echo reloaded"
TOKEN = re.compile(r"one-time setup token: (\S+)")
# The disk image's tty1, which shows the setup token while no administrator exists and is read by nobody before one
# does: an observer unit, handed to systemd as an SMBIOS credential (the boot battery's mechanism), copies the kernel's
# copy of tty1 (/dev/vcs1, cut in rows of the width /dev/vcsa1 gives) to the second serial port whenever it changes.
# Test harness only: the image does not carry it, and it writes nothing on the guest. The token stays off the serial
# console, which the checks read and the product never gives it.
TTY1_BEGIN, TTY1_END = "@@tty1-begin", "@@tty1-end"
TTY1_UNIT = """[Unit]
Description=boot check: copy tty1's text to the second serial port (test harness)
ConditionPathExists=!/etc/initrd-release
[Service]
Type=simple
ExecStart=/bin/sh -c 'old=; while :; do now=$$(fold -w $$(od -An -j1 -N1 -tu1 /dev/vcsa1) /dev/vcs1); if [ "$$now" != "$$old" ]; then echo %s; printf "%%%%s\\n" "$$now"; echo %s; old=$$now; fi; sleep 2; done >/dev/ttyS1'
""" % (TTY1_BEGIN, TTY1_END)
TTY1_WANTS = "[Unit]\nWants=olivares-boot-check-tty1.service\n"
# The product's one-time setup token (core/secure/setup.go), blanked as compose-ready.yml blanks its logs.
SETUP_TOKEN = re.compile(rb"olst_[A-Za-z0-9_-]+")
BLANK = b"olst_REDACTED"


class VM:
    def __init__(self, work, iso, port, offline=False, forwards=(), disk=False, backing=None):
        """A VM that boots ISO on a blank disk or, with DISK, boots ISO as its disk (a disk image, never written: QEMU
        snapshot=on), or with BACKING, boots ISO on an overlay of that disk (what an earlier install wrote, never
        written itself). The host's PORT reaches the guest's 8443, and each (host, guest) pair of FORWARDS another port."""
        self.work, self.serial, self.backing = work, work / "serial.log", backing
        if disk:
            drives = ["-drive", "file=%s,if=virtio,format=qcow2,snapshot=on" % iso]
        else:
            create = ["-o", "cluster_size=%d" % OVERLAY_CLUSTER, "-b", str(backing), "-F", "qcow2"] if backing else []
            subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", *create, str(work / "disk.qcow2"),
                            *(() if backing else ("40G",))], check=True)
            drives = ["-drive", "file=%s,media=cdrom,readonly=on" % iso,
                      "-drive", "file=%s,if=virtio,format=qcow2,id=%s%s" % (work / "disk.qcow2", DISK,
                                                                            ",discard=unmap" if backing else "")]
        forwarded = "".join(",hostfwd=tcp:127.0.0.1:%d-:%d" % pair for pair in forwards)
        shutil.copy(OVMF / "OVMF_VARS_4M.fd", work / "vars.fd")
        subprocess.run([
            "qemu-system-x86_64", "-name", "olivares-boot-check", "-enable-kvm", "-machine", "q35", "-cpu", "host",
            "-smp", "2", "-m", "4096",
            "-drive", "if=pflash,format=raw,readonly=on,file=%s" % (OVMF / "OVMF_CODE_4M.fd"),
            "-drive", "if=pflash,format=raw,file=%s" % (work / "vars.fd"),
            *drives,
            "-nic", "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:%d-:8443%s%s" % (
                port, forwarded, ",restrict=on" if offline else ""),
            "-vga", "std", "-display", "none",
            "-chardev", "socket,id=serial0,path=%s,server=on,wait=off,logfile=%s" % (work / "serial.sock", self.serial),
            "-serial", "chardev:serial0",
            *(self.tty1_observer() if disk else ()),
            "-qmp", "unix:%s,server=on,wait=off" % (work / "qmp.sock"), "-pidfile", str(work / "qemu.pid"), "-daemonize",
        ], check=True)
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(str(work / "qmp.sock"))
        self.stream = self.sock.makefile("rw")
        self.stream.readline()
        self.qmp("qmp_capabilities")
        self.console = socket.socket(socket.AF_UNIX)
        self.console.connect(str(work / "serial.sock"))
        threading.Thread(target=self.drain, daemon=True).start()

    def tty1_observer(self):
        """The disk image's second serial port, logged to tty1.log, and the observer unit that copies tty1 to it."""
        credential = "type=11,value=io.systemd.credential.binary:systemd.%s=%s"
        return ["-chardev", "file,id=tty1,path=%s" % (self.work / "tty1.log"), "-serial", "chardev:tty1",
                "-smbios", credential % ("extra-unit.olivares-boot-check-tty1.service",
                                         base64.b64encode(TTY1_UNIT.encode()).decode()),
                "-smbios", credential % ("unit-dropin.multi-user.target", base64.b64encode(TTY1_WANTS.encode()).decode())]

    def tty1(self):
        """What the disk image's tty1 shows: the last whole copy the observer sent, each row without its trailing
        blanks, or "" before the first."""
        try:
            text = (self.work / "tty1.log").read_bytes().decode("latin-1").replace("\r", "")
        except OSError:
            return ""
        whole = re.findall(r"(?ms)^%s\n(.*?)\n%s$" % (TTY1_BEGIN, TTY1_END), text)
        return "\n".join(row.rstrip() for row in whole[-1].split("\n")).strip("\n") if whole else ""

    def qmp(self, name, **arguments):
        self.stream.write(json.dumps({"execute": name, "arguments": arguments}) + "\n")
        self.stream.flush()
        while True:
            reply = json.loads(self.stream.readline())
            if "return" in reply or "error" in reply:
                return reply

    def drain(self):
        """Read the serial socket's copy as fast as qemu writes it, so a guest writing its console never waits for this
        script between two reads. qemu keeps the text in the log file, which log() reads."""
        try:
            while self.console.recv(65536):
                pass
        except OSError:
            pass  # the socket closed: the VM stopped

    def log(self):
        """The serial port's text so far, from qemu's log file."""
        return self.serial.read_bytes().decode(errors="replace").replace("\r", "")

    def keys(self, *names):
        # QMP send-key holds the keys 100 ms unless told otherwise; with the next key sent 80 ms later the two overlap
        # and the guest drops characters (a typed "for i in" arrived as "fi in" on the Server installer's console).
        # Each key is released before the next one is pressed.
        self.qmp("send-key", keys=[{"type": "qcode", "data": name} for name in names], **{"hold-time": KEY_HOLD_MS})
        time.sleep(KEY_INTERVAL)

    def type(self, text):
        for char in text:
            if char in SHIFTED:
                self.keys("shift", SHIFTED[char])
            elif char in PLAIN:
                self.keys(PLAIN[char])
            elif char.isupper():
                self.keys("shift", char.lower())
            elif char.isalnum():
                self.keys(char)
            else:
                raise ValueError("no key for %r" % char)

    def between(self, mark, seconds):
        for _ in range(seconds):
            text = self.log()[mark:]
            if BEGIN in text and END in text.split(BEGIN, 1)[1]:
                return text.split(BEGIN, 1)[1].split(END, 1)[0]
            time.sleep(1)
        return None

    def installer_shell(self, command):
        """Run COMMAND in the root shell on TTY2 (a separate virtual console, so nothing typed there reaches the
        installer's prompt), its output on the serial port; then back to TTY1."""
        self.keys("ctrl", "alt", "f2")
        time.sleep(1)
        text = None
        for _ in range(INSTALLER_SHELL_TRIES):
            # Cancel any partial line or unclosed quote left on TTY2's bash prompt by a dropped keystroke before typing.
            self.keys("ctrl", "c")
            self.keys("ret")
            time.sleep(1)
            mark = len(self.log())
            self.type("%s >/dev/ttyS0; %s >/dev/ttyS0 2>&1; %s >/dev/ttyS0\n" % (SAY_BEGIN, command, SAY_END))
            text = self.between(mark, 60)
            if text is not None:
                break
        self.keys("ctrl", "alt", "f1")
        time.sleep(1)
        return text  # None when nothing came back: unmeasured, never an empty answer

    def screen(self):
        """What TTY1 shows now: the part of Anaconda's main window after its last ==== rule (earlier screens stay above
        it), read until two reads agree (a read taken while the window redraws can repeat characters)."""
        last = None
        for _ in range(4):
            text = self.installer_shell(SCREEN) or ""
            if text == last:
                break
            last = text
            time.sleep(2)
        return re.split(r"(?m)^={20,}$", last or "")[-1]

    def answer(self, text, settle=4):
        """Type into Anaconda's main window (TTY1, tmux window 1) and return the screen it then shows."""
        self.keys("ctrl", "alt", "f1")
        time.sleep(1)
        self.keys("ctrl", "b")
        self.keys("1")
        time.sleep(1)
        self.type(text)
        time.sleep(settle)
        return self.screen()

    def console_write(self, text):
        self.console.sendall(text.encode())

    @contextlib.contextmanager
    def flushed(self):
        """The VM stopped, for as long as its disk's file is read: qemu may still hold the tables of clusters the guest
        wrote, and a stop flushes them."""
        if "return" not in self.qmp("stop"):
            raise ValueError("qemu did not stop the VM")
        try:
            yield
        finally:
            self.qmp("cont")

    def disk_written(self):
        with self.flushed():
            extents = disk_extents(self.work / "disk.qcow2")
        # The VM's own writes: on an overlay, what its backing disk holds is depth 1 and was not written by this VM.
        return sum(extent["length"] for extent in extents if extent["data"] and extent.get("depth", 0) == 0)

    def disk_counts(self):
        """What the guest did to its disk since the VM started, as qemu counts it: a write over what an earlier one wrote
        counts too, which the disk's extents do not show."""
        for row in self.qmp("query-blockstats")["return"]:
            if row.get("device") == DISK:
                return {name: row["stats"][name] for name in WRITE_COUNTS + OTHER_COUNTS}
        raise ValueError("qemu counts nothing for the drive %s" % DISK)

    def disk_changes(self):
        """The sectors whose content on this VM's disk is not the backing disk's, {offset: (installed, now)}, and that
        disk's reader. What the overlay does not hold is the backing disk's by definition."""
        installed = DiskReader(self.backing)
        if installed.read(SECTOR, 8) != b"EFI PART":
            raise ValueError("no partition table was read on the installed disk")
        changed = {}
        with self.flushed():
            now = DiskReader(self.work / "disk.qcow2")
            for extent in now.extents:
                if extent.get("depth", 0) or not extent.get("present", True):
                    continue
                for start in range(extent["start"], extent["start"] + extent["length"], CHUNK):
                    length = min(CHUNK, extent["start"] + extent["length"] - start)
                    old, new = installed.read(start, length), now.read(start, length)
                    if old != new:
                        changed.update({start + at: (old[at:at + SECTOR], new[at:at + SECTOR])
                                        for at in range(0, length, SECTOR)
                                        if old[at:at + SECTOR] != new[at:at + SECTOR]})
                    if len(changed) > CHANGED_MOST:
                        raise ValueError("more than %d sectors changed" % CHANGED_MOST)
        return changed, installed

    def stop(self):
        """Stop qemu and wait (up to 30 s) until it has exited, so it writes nothing more to the serial log."""
        try:
            pid = int((self.work / "qemu.pid").read_text())
            os.kill(pid, signal.SIGTERM)
            (self.work / "qemu.pid").unlink()  # a second stop signals nothing
            for _ in range(60):
                os.kill(pid, 0)
                time.sleep(0.5)
        except (OSError, ValueError):
            pass
        try:
            self.console.shutdown(socket.SHUT_RDWR)  # wakes the drain thread's recv
        except OSError:
            pass
        self.console.close()


def blank_setup_tokens(work):
    """Every serial.log and tty1.log under WORK with each setup token blanked: what the run leaves there is uploaded."""
    for log in [*work.rglob("serial.log"), *work.rglob("tty1.log")]:
        text = log.read_bytes()
        if SETUP_TOKEN.search(text):
            log.write_bytes(SETUP_TOKEN.sub(BLANK, text))


def item(screen, label):
    """The number Anaconda shows before LABEL, or None."""
    found = re.search(r"(\d+)\) (?:\[.\] )?%s" % re.escape(label), screen)
    return found.group(1) if found else None


def wait_for(vm, pattern, seconds, step=20):
    deadline, text = time.time() + seconds, ""
    while time.time() < deadline:
        text = vm.screen()
        if re.search(pattern, text):
            return text
        time.sleep(step)
    return text


def choose_destination(vm, hub, steps):
    """The disk, as a person picks it: the Installation Destination spoke, the disk if it is not selected yet, then on
    through the partitioning screens with their defaults (on a blank disk, its free space)."""
    screen = vm.answer(item(hub, "Installation Destination") + "\n")
    steps.append(screen)
    disk = re.search(r"(\d+)\) \[ \] DISK", screen)
    if disk:
        screen = vm.answer(disk.group(1) + "\n")
        steps.append(screen)
    screen = vm.answer("c\n")
    steps.append(screen)
    for _ in range(4):
        if re.search(HUB, screen):
            return screen
        screen = vm.answer("c\n")
        steps.append(screen)
    return screen


def choose_all_space(vm, hub, steps):
    """The disk again, as a person picks it, then «Use All Space» in Partitioning Options: the plan that erases what the
    disk holds now. On through the other partitioning screens with their defaults."""
    screen = vm.answer(item(hub, "Installation Destination") + "\n")
    steps.append(screen)
    disk = re.search(r"(\d+)\) \[ \] DISK", screen)
    if disk:
        screen = vm.answer(disk.group(1) + "\n")
        steps.append(screen)
    screen = vm.answer("c\n")
    steps.append(screen)
    for _ in range(5):
        if re.search(HUB, screen):
            return screen
        choice = item(screen, "Use All Space")
        if choice and not re.search(r"\d+\) \[x\] Use All Space", screen):
            screen = vm.answer(choice + "\n")
            steps.append(screen)
        screen = vm.answer("c\n")
        steps.append(screen)
    return screen


def disk_extents(path):
    """What `qemu-img map` says of the disk PATH, its backing disks included."""
    return json.loads(subprocess.run(["qemu-img", "map", "-U", "--output=json", str(path)],
                                     capture_output=True, text=True, check=True).stdout)


class DiskReader:
    """The content a qcow2 disk file holds itself (an overlay's backing disk apart), read at the guest's offsets."""

    def __init__(self, path):
        self.extents, self.path = disk_extents(path), path
        self.own = [extent for extent in self.extents if extent["data"] and extent.get("depth", 0) == 0]
        self.starts = [extent["start"] for extent in self.own]

    def read(self, start, length):
        content = bytearray(length)  # what the file does not hold as data reads as zeros
        with open(self.path, "rb") as image:
            for extent in self.own[max(bisect.bisect_right(self.starts, start) - 1, 0):]:
                if extent["start"] >= start + length:
                    break
                first, end = max(start, extent["start"]), min(start + length, extent["start"] + extent["length"])
                if first < end:
                    image.seek(extent["offset"] + first - extent["start"])
                    data = image.read(end - first)
                    if len(data) != end - first:
                        raise ValueError("%s is shorter than its map" % self.path)
                    content[first - start:end - start] = data
        return bytes(content)


def xfs_log(start, superblock, installed):
    """The [first, end) bytes of the log of the XFS file system at START, from its SUPERBLOCK (xfs_dsb, big-endian), or
    None: not a file system's first superblock (its copies are marked sb_inprogress, as mkfs writes them), or no log
    record header there. A log that wrapped can begin in the middle of a record, so the header is looked for in all of
    it. Raises ValueError when the superblock puts the log outside its file system: no region is read from it."""
    if superblock[:4] != b"XFSB" or superblock[126]:
        return None
    block, group, blocks = (struct.unpack(">I", superblock[at:at + 4])[0] for at in (4, 84, 96))
    size, log, bits = *(struct.unpack(">Q", superblock[at:at + 8])[0] for at in (8, 48)), superblock[124]
    if log == 0:
        raise ValueError("the XFS file system at %d has its log on another device" % start)
    first = start + ((log >> bits) * group + (log & ((1 << bits) - 1))) * block
    end = first + blocks * block
    if end > start + size * block:
        raise ValueError("the XFS file system at %d puts its log beyond its own end" % start)
    for at in range(first, end, CHUNK):
        part = installed.read(at, min(CHUNK, end - at))
        if any(part[sector:sector + 4] == b"\xfe\xed\xba\xbe" for sector in range(0, len(part), SECTOR)):
            return first, end
    return None


def without_log_position(superblock):
    """SUPERBLOCK without what a read-only mount changes in it: sb_crc and sb_lsn."""
    return superblock[:224] + superblock[228:240] + superblock[248:]


def outside_logs(changed, installed):
    """The offsets of the CHANGED sectors that a read-only mount of the INSTALLED XFS file systems does not explain."""
    logs = {start: xfs_log(start, old, installed) for start, (old, _) in changed.items()}
    logs = {start: log for start, log in logs.items() if log}
    return [start for start, (old, new) in sorted(changed.items())
            if not any(first <= start < end for first, end in logs.values())
            and not (start in logs and without_log_position(old) == without_log_position(new))]


def disk_state(vm):
    """What VM's disk took so far: qemu's counts, and the changed sectors the installer's own scan does not explain. The
    guest's `sync` first, so a write counts in the step that made it; read until two readings agree, so a scan still
    running ends in the step that began it. {"error": why} when it could not be measured."""
    last = None
    for _ in range(6):
        if "synced" not in tagged(vm.installer_shell(SYNCED), LINE_TAG):
            return {"error": "the installer's shell did not answer its sync"}
        try:
            counts, (changed, installed) = vm.disk_counts(), vm.disk_changes()
            outside = outside_logs(changed, installed)
        except (OSError, ValueError, LookupError, struct.error, subprocess.CalledProcessError) as error:
            return {"error": "%s: %s" % (type(error).__name__, error)}
        state = {"counts": counts, "changed_sectors": len(changed), "outside_logs": len(outside),
                 "outside_logs_first": outside[:20]}
        if state == last:
            return state
        last = state
    return dict(state, error="the disk was still being written")


def disk_untouched(before, picked, end):
    """Whether the three readings say that nothing but the installer's own scans touched the disk, and only before the
    person's answers to the summary."""
    if any("error" in state or state["outside_logs"] for state in (before, picked, end)):
        return False
    first, second, last = (state["counts"] for state in (before, picked, end))
    return (second == last and not any(last[name] for name in OTHER_COUNTS)
            and all(second[name] - first[name] <= first[name] for name in WRITE_COUNTS))


def erase_confirmation(vm, checks, evidence, commands=None):
    """erase-needs-the-disk-name, on VM: the ISO booted again on an overlay of the installed disk."""
    record = evidence["erase"]
    if commands:
        record["grub_commands_typed"] = boot_from_grub(vm, commands)
    else:
        deadline = time.time() + 600
        while time.time() < deadline and "Booting `" not in vm.log():
            time.sleep(5)
    time.sleep(180)
    hub = wait_for(vm, HUB, 1500)
    record["summary"] = hub
    if not re.search(HUB, hub):
        return
    record["disk_at_summary"] = before = disk_state(vm)
    steps = record.setdefault("answers", [])
    hub = choose_all_space(vm, hub, steps)
    record["summary_after_destination"] = hub
    record["disk_after_destination"] = picked = disk_state(vm)
    asked = bool(re.search(r"\[!\] %s" % ERASE_SPOKE, hub)) and "Erases vda: not confirmed" in hub
    refused = vm.answer("b\n", settle=10)
    record["begin_refused"] = refused
    still_hub = bool(re.search(HUB, refused)) and bool(re.search(r"\[!\] %s" % ERASE_SPOKE, refused))
    spoke = vm.answer(item(refused, ERASE_SPOKE) + "\n") if item(refused, ERASE_SPOKE) else ""
    record["spoke"] = spoke
    listed = "This erases:" in spoke and bool(re.search(r"(?m)^vda \(", spoke)) and "type vda" in spoke
    wrong = vm.answer(WRONG_DISK + "\n")
    record["wrong_name"] = wrong
    kept = "does not name the disks this erases" in wrong
    back = vm.answer("c\n")
    record["after_wrong_name"] = back
    kept = kept and bool(re.search(r"\[!\] %s" % ERASE_SPOKE, back))
    spoke = vm.answer(item(back, ERASE_SPOKE) + "\n") if item(back, ERASE_SPOKE) else ""
    confirmed = vm.answer("vda\n")
    record["after_disk_name"] = confirmed
    done = bool(re.search(r"\[x\] %s" % ERASE_SPOKE, confirmed)) and "Confirmed: erases vda" in confirmed
    record["disk_at_end"] = end = disk_state(vm)
    record["verdicts"] = {"asked": asked, "begin_refused": still_hub, "listed": listed, "wrong_name_kept": kept,
                          "confirmed_by_name": done}
    # The installer looks for installed systems before its summary and again in the destination step: its read-only mounts
    # write to the XFS logs there. Nothing else may change, and the person's answers write nothing at all.
    record["disk_untouched"] = untouched = disk_untouched(before, picked, end)
    checks[ERASE_CHECK] = asked and still_hub and listed and kept and done and untouched


def check_erase(iso, work, offline, commands, checks, evidence):
    """The second boot of ISO, on an overlay of the disk the first install wrote (WORK/disk.qcow2), measured by
    erase_confirmation. Only after an install that finished: otherwise the disk holds no system and the check stays
    unmeasured (FAIL)."""
    if not re.search(COMPLETE, evidence.get("install_end") or "") or not (work / "disk.qcow2").is_file():
        return
    evidence["erase"] = {}
    if evidence.get("installed_powered_off") is not True:
        evidence["erase"]["installed_not_shut_down"] = (
            "The installed system did not shut down, so its file systems were not clean: the installer's scan then replays "
            "their logs and writes outside them. Sectors outside the logs here do not say that the installer erased.")
    sub = work / "erase"
    sub.mkdir()
    try:
        vm = VM(sub, iso, free_port(), offline=offline, backing=work / "disk.qcow2")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        evidence["erase"]["vm_error"] = str(error)
        checks[ERASE_CHECK] = False
        return
    try:
        erase_confirmation(vm, checks, evidence, commands)
        checks.setdefault(ERASE_CHECK, False)
    finally:
        vm.stop()


def create_administrator(vm, hub, password, steps):
    """An administrator, as a person creates one in the User creation spoke: create, name, password, administrator."""
    screen = vm.answer(item(hub, "User creation") + "\n")
    steps.append(screen)
    if re.search(r"\d+\) \[ \] Create user", screen):
        screen = vm.answer(item(screen, "Create user") + "\n")
        steps.append(screen)
    screen = vm.answer(item(screen, "User name") + "\n")
    screen = vm.answer(USER + "\n")
    steps.append(screen)
    number = item(screen, "Password")
    vm.answer(number + "\n", settle=2)
    vm.answer(password + "\n", settle=2)  # the prompt does not echo; the screen read holds no password
    screen = vm.answer(password + "\n")
    steps.append(screen)
    if re.search(r"\(yes/no\)", screen):
        screen = vm.answer("yes\n")
        steps.append(screen)
    if re.search(r"\d+\) \[ \] Administrator", screen):
        screen = vm.answer(item(screen, "Administrator") + "\n")
        steps.append(screen)
    screen = vm.answer("c\n")
    steps.append(screen)
    return screen


EMERGENCY = "You are in emergency mode"
COMPLETE = "Installation complete"  # an install that aborts also ends on "Press ENTER to exit"


# How long the installed system may take to offer its serial login after the installer reboots it. Alone on a lab
# host the GNOME ISO's system offered it 60 s after the install (run 3p, measured 2026-11-21); booted beside the server
# guest on the image job's runner it took longer than the 900 s this wait had, and the guest's limit (75 min) still
# leaves the checks their time after this one.
INSTALLED_LOGIN_SECONDS = 1800


def tagged(text, tag):
    """The lines of TEXT a command tagged with TAG, without the tag: a line that does not carry it is not the
    command's, and a console line before it on the same line is dropped with what precedes the tag."""
    plain = re.sub(r"\x1b\[[0-9;:?]*[A-Za-z]", "", text or "")
    return [line.split(tag, 1)[1].strip() for line in plain.splitlines() if tag in line]


def sent_whole(command):
    """COMMAND, its output held by the guest's shell and sent with the digest of that text. One group: installer_shell
    redirects only the last command of a list. echo and not printf: the installer's console has no key for a percent."""
    return '(o=$(%s); echo "$o" | %s; echo "$o" | sha256sum | %s)' % (command, TAG_LINE, TAG_DIGEST)


def whole(ask, command, again=None):
    """What COMMAND printed on the guest, exactly as the guest holds it, and what each reading of it gave. ASK types a
    command there and returns what the console showed, or None. The answer counts only when the digest the guest sent
    with it is the digest of what arrived. Otherwise it is asked for again (AGAIN, when the later questions differ), and
    after WHOLE_READINGS readings it is None: a damaged answer is never judged, so it neither passes nor hides anything.
    An answer that printed nothing is an empty line, never None."""
    readings = []
    for reading in range(WHOLE_READINGS):
        text = ask(sent_whole(again if again and reading else command))
        # Lines end at a newline alone: an audit record can hold the separators str.splitlines breaks at (0x1d).
        arrived = "".join(line.split(LINE_TAG, 1)[1] + "\n" for line in (text or "").split("\n") if LINE_TAG in line)
        if arrived and tagged(text, DIGEST_TAG) == [hashlib.sha256(arrived.encode()).hexdigest() + "  -"]:
            return arrived, readings + ["whole"]
        readings.append("nothing came back" if text is None else "not what its digest says")
    return None, readings


def failed_unit_journals(failed, run, sudo=""):
    """For each unit of FAILED (systemctl --failed's lines), what systemctl status and its journal of this boot say, read
    by RUN in the shell the list came from (with SUDO before each command), or None when nothing came back."""
    names = [line.split()[0] for line in failed if line.split() and UNIT_NAME.fullmatch(line.split()[0])]
    journals = {}
    for unit in names[:JOURNALED_UNITS]:
        # One group: installer_shell redirects what follows the command to the serial port, and that covers only the
        # last pipeline of a list.
        text = run("({s}systemctl status --no-pager --full --lines=0 {u} 2>&1 | {t}; {s}journalctl -b -u {u} --no-pager "
                   "-o short-monotonic 2>&1 | tail -n {n} | {t})".format(s=sudo, u=unit, n=JOURNAL_LINES, t=TAG_JOURNAL))
        journals[unit] = None if text is None else "\n".join(tagged(text, JOURNAL_TAG))
    return journals


def installed_failed_units(vm, password, mark, seconds=INSTALLED_LOGIN_SECONDS):
    """Log in on the installed system's serial console as the administrator and list its failed units. A first boot
    that falls into emergency mode has no login to offer (the root account is locked): its console's failed and timed
    out units are the answer, and the check stops there. The password is typed only at login's Password: prompt,
    which does not echo it; None when that prompt never comes."""
    started = time.time()
    deadline = started + seconds
    while not re.search(r"login: *$", vm.log()[mark:].rstrip(" ")):
        if EMERGENCY in vm.log()[mark:] or time.time() > deadline:
            vm.login_seconds = None
            return None  # no login was offered: nothing is typed, the password least of all
        vm.console_write("\n")
        time.sleep(15)
    vm.login_seconds = round(time.time() - started)  # the evidence keeps how long the installed system took
    mark = len(vm.log())
    vm.console_write(USER + "\n")
    for _ in range(90):  # a slow first boot asks late; typed before the prompt, the tty would echo the password
        if re.search(r"Password: *$", vm.log()[mark:].rstrip(" ")):
            break
        time.sleep(2)
    else:
        return None  # login never asked: nothing is typed, the password least of all
    vm.console_write(password + "\n")
    time.sleep(10)
    mark = len(vm.log())
    vm.console_write("%s; systemctl is-system-running --wait 2>&1 | %s; %s; %s\n"
                     % (SAY_BEGIN, TAG_STATE, FAILED_UNITS, SAY_END))
    return vm.between(mark, 600)


def installed_reads(vm, password):
    """On the administrator's serial console session: the SELinux mode and the audited denials since boot, read with
    sudo, then what tty1 shows (the issue banner agetty renders from /etc/issue.d) from the kernel's copy of that
    console, read with the sudo the first read opened. The password is typed only at sudo's own prompt, which does not
    echo it. Returns the banner, the audit (None when it never arrived whole) and what each reading of the audit gave."""
    audit, readings = whole(lambda command: console_run(vm, password, command),
                            AUDIT % ("sudo", "boot"), AUDIT % ("sudo -n", "boot"))
    mark = len(vm.log())
    vm.console_write("%s; sudo -n %s; %s\n" % (SAY_BEGIN, SCREEN, SAY_END))
    return vm.between(mark, 60), audit, readings


def console_run(vm, password, command, seconds=300):
    """Run COMMAND in the administrator's serial console session and return what it printed, or None when nothing came
    back. sudo's prompt, which does not echo, gets the password once."""
    mark = len(vm.log())
    vm.console_write("%s; %s; %s\n" % (SAY_BEGIN, command, SAY_END))
    deadline, typed = time.time() + seconds, False
    while time.time() < deadline:
        text = vm.log()[mark:]
        if BEGIN in text and END in text.split(BEGIN, 1)[1]:
            return text.split(BEGIN, 1)[1].split(END, 1)[0]
        if not typed and re.search(r"password for %s: *$" % USER, text.rstrip(" ")):
            vm.console_write(password + "\n")
            typed = True
        time.sleep(2)
    return None


def unexpected_denials(audit):
    """The denial records of AUDIT (ausearch output) that no row of expected-denials.tsv names by its source type,
    target type, class, permission and name: the record's name, path or, for a record with neither, its command must
    start with one of the names the row gives (a row that gives none names every object)."""
    rows = [line.split("\t") for line in EXPECTED_DENIALS.read_text().splitlines()
            if line and not line.startswith("#") and not line.startswith("deny\t")]
    expected = {}
    for row in rows:
        expected.setdefault(tuple(row[1:5]), []).extend(row[5].split() or [""])
    found = []
    for line in audit.splitlines():
        if not re.search(r"avc: +denied|type=SELINUX_ERR", line):
            continue
        perms = re.search(r"\{ ([^}]*) \}", line)
        field = {key: re.search(r"\b%s=(\S+)" % key, line) for key in ("scontext", "tcontext", "tclass", "name", "path", "comm")}
        types = [field[key].group(1).split(":")[2] if field[key] and field[key].group(1).count(":") >= 2 else ""
                 for key in ("scontext", "tcontext")]
        tclass = field["tclass"].group(1) if field["tclass"] else ""
        name = next((field[key].group(1).strip('"') for key in ("name", "path", "comm") if field[key]), "")
        if not perms or not all(any(name.startswith(n) for n in expected.get((types[0], types[1], tclass, perm), []))
                                for perm in perms.group(1).split()):
            found.append(line.strip())
    return found


def iso_read(iso, path, target):
    """The text of PATH on ISO (xorriso, which the host toolbox carries), or None and why not."""
    try:
        subprocess.run(["xorriso", "-osirrox", "on", "-indev", str(iso), "-extract", path, str(target)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return target.read_text(), None
    except (OSError, subprocess.CalledProcessError, UnicodeDecodeError) as error:
        return None, "%s could not be read from the ISO (%s)" % (path, error)


def text_boot(iso, work):
    """The GRUB commands that boot ISO's installer in text mode, or None; and why. The checks read and answer Anaconda's
    text installer on TTY1. A text kickstart (server.ks) runs it as the ISO boots. A graphical one (desktop.ks, the
    GNOME installer) starts the graphical installer, where nothing reads it; with no screen Anaconda
    falls back to text only after asking whether to use RDP, and choosing text there kills Anaconda 40.22.3.57
    («AnacondaError: Invalid DBus value 'None'»). So such an installer boots the ISO's own default
    entry from GRUB's command line with inst.text added: with a kickstart that is an automated text install, which
    Anaconda starts in text mode and asks nothing about RDP. Same kickstart, media and installed system; the GNOME
    installer's graphical screens are not what is checked. An ISO whose kickstart or menu cannot be read boots as it
    is, so it fails its checks rather than passing unread."""
    kickstart, why = iso_read(iso, KICKSTART, work / "installer.ks")
    if kickstart is None:
        return None, why
    if any(line.split()[:1] == ["text"] for line in kickstart.splitlines()):
        return None, "text kickstart"
    cfg, why = iso_read(iso, GRUB_CFG, work / "grub.cfg")
    if cfg is None:
        return None, why
    default = re.search(r'^set default="?(\d+)"?', cfg, re.M)
    # Top-level entries only: the Troubleshooting submenu's are indented.
    entries = re.findall(r"^menuentry '[^']*'[^{\n]*\{\n(.*?)^\}", cfg, re.M | re.S)
    index = int(default.group(1)) if default else 0
    if index >= len(entries):
        return None, "%s has no entry %d" % (GRUB_CFG, index)
    lines = [line.strip() for line in entries[index].splitlines() if line.strip()]
    if not any(line.split()[0] in ("linux", "linuxefi") for line in lines):
        return None, "%s entry %d has no linux line" % (GRUB_CFG, index)
    commands = [line + " inst.text" if line.split()[0] in ("linux", "linuxefi") else line for line in lines]
    return commands + ["boot"], "graphical kickstart: GRUB entry %d booted with inst.text" % index


def boot_from_grub(vm, commands):
    """At GRUB's menu, its command line (c), and COMMANDS typed there one by one. True when the menu was seen."""
    deadline = time.time() + 300
    while time.time() < deadline and GRUB_MENU not in vm.log():
        time.sleep(1)
    if GRUB_MENU not in vm.log():
        return False
    vm.keys("c")
    time.sleep(3)
    for command in commands:
        vm.type(command + "\n")
        # linux and initrd read their files before GRUB reads the next line; keys typed meanwhile could be lost.
        time.sleep(20 if command.split()[0] in ("linux", "linuxefi", "initrd", "initrdefi") else 3)
    return True


def iso_file(source, expected, work):
    if re.match(r"https?://", source):
        target = work / Path(source).name
        with urllib.request.urlopen(source, timeout=600) as response, open(target, "wb") as out:
            shutil.copyfileobj(response, out)
        source = target
    digest = hashlib.sha256()
    with open(source, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    if digest.hexdigest() != expected.lower():
        raise SystemExit("boot-check: %s has sha256 %s, not the expected %s" % (source, digest.hexdigest(), expected))
    return Path(source).resolve()


def fetch(port, path, context):
    """GET PATH as a browser that opened https://GUEST:8443 does, through the host PORT forwarded to the guest's 8443:
    the TLS name is the guest's address, not the forwarded one."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw, \
            context.wrap_socket(raw, server_hostname=GUEST) as tls:
        tls.sendall(("GET %s HTTP/1.1\r\nHost: %s:8443\r\nConnection: close\r\n\r\n" % (path, GUEST)).encode())
        response = http.client.HTTPResponse(tls)
        response.begin()
        return response.status, response.getheader("Content-Type", ""), response.read()


def setup_page(port, seconds):
    """The first setup page from the host side, as a person reaches it: the server's own CA downloaded with no trust yet
    (GET /v1/server/ca.crt answers before setup), then, trusting that CA alone, GET /v1/server-info (public) for
    setup_required and GET /setup. An answer is recorded only from connections whose certificate that CA signed for
    the guest's address."""
    untrusted = ssl.create_default_context()
    untrusted.check_hostname, untrusted.verify_mode = False, ssl.CERT_NONE  # the first visit has no trust yet
    found = {"ca_sha256": "", "setup_required": None, "answer": "", "content_type": "", "bytes": 0, "error": ""}
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            status, _, ca = fetch(port, "/v1/server/ca.crt", untrusted)
            if status != 200:
                found["error"] = "GET /v1/server/ca.crt: HTTP %d" % status
            else:
                ca = ca.decode()
                found["ca_sha256"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca)).hexdigest()
                trusted = ssl.create_default_context(cadata=ca)
                status, _, info = fetch(port, "/v1/server-info", trusted)
                if status != 200:
                    found["error"] = "GET /v1/server-info: HTTP %d" % status
                else:
                    info = json.loads(info)
                    found["setup_required"] = info.get("setup_required") if isinstance(info, dict) else None
                    status, kind, page = fetch(port, "/setup", trusted)
                    found.update(answer="HTTP %d" % status, content_type=kind, bytes=len(page.strip()), error="")
                    return found
        except (OSError, ValueError, http.client.HTTPException) as error:  # not up yet, or not verified: tried again
            found["error"] = str(error) or type(error).__name__
        time.sleep(15)
    return found


def untrusted():
    """A first visit's TLS: the appliance's certificate is its own CA's, which this side does not trust yet."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    return context


def request(port, guest, method, path, context=None, headers=None, body=None):
    """METHOD PATH as a browser on the guest's network sends it to https://GUEST:GUEST (plain HTTP when CONTEXT is
    None), through the host PORT forwarded there: the TLS name is the guest's address. The status, headers and body."""
    with socket.create_connection(("127.0.0.1", port), timeout=30) as raw:
        with context.wrap_socket(raw, server_hostname=GUEST) if context else raw as conn:
            lines = ["%s %s HTTP/1.1" % (method, path), "Host: %s:%d" % (GUEST, guest), "Connection: close"]
            lines += ["%s: %s" % header for header in (headers or {}).items()]
            if body is not None:
                lines += ["Content-Type: application/json", "Content-Length: %d" % len(body)]
            conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + (body or b""))
            response = http.client.HTTPResponse(conn)
            response.begin()
            return response.status, dict(response.getheaders()), response.read()


def ask(seconds, *args):
    """request(*ARGS) until it answers or SECONDS pass (a port that is not up yet refuses, or a proxy says 502 or 503);
    None when it never answered."""
    deadline = time.time() + seconds
    while True:
        try:
            answer = request(*args)
            if answer[0] not in (502, 503) or time.time() >= deadline:
                return answer
        except (OSError, http.client.HTTPException):
            if time.time() >= deadline:
                return None
        time.sleep(10)


def said(answer):
    return "HTTP %d" % answer[0] if answer else ""


def tls_leaf(port, context):
    """The SHA-256 of the certificate the guest's port forwarded at PORT presents in a handshake CONTEXT verifies."""
    with socket.create_connection(("127.0.0.1", port), timeout=30) as raw, \
            context.wrap_socket(raw, server_hostname=GUEST) as tls:
        return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()


def cockpit_login(port, account, password):
    """Cockpit's own sign-in (PAM), as cockpit-ws takes it from a client: GET /cockpit/login with basic authentication
    and X-Superuser: any, what Cockpit's login page sends by default («reuse my password for privileged tasks»), so a
    wheel administrator's session gets administrative access through sudo. The answer for the evidence, and the session
    (its cookie and the CSRF token its channels need) when it let ACCOUNT in, else None."""
    auth = base64.b64encode(("%s:%s" % (account, password)).encode()).decode()
    answer = ask(300, port, COCKPIT, "GET", "/cockpit/login", untrusted(), {"Authorization": "Basic " + auth,
                                                                           "X-Superuser": "any"})
    if not answer or answer[0] != 200:
        return {"answer": said(answer)}, None
    cookie = next((value for key, value in answer[1].items() if key.lower() == "set-cookie"), "").split(";", 1)[0]
    try:
        csrf = json.loads(answer[2]).get("csrf-token")
    except (ValueError, AttributeError):
        csrf = None
    session = {"Cookie": cookie, "csrf": csrf} if "=" in cookie and csrf else None
    return {"answer": said(answer), "session": session is not None}, session


def cockpit_pages(port, session):
    """Each page of PAGES for SESSION: the page as Cockpit serves it, and its service's property read by busctl through
    an external channel of the session's bridge (GET /cockpit/channel/CSRF?OPEN) opened with superuser: try, as
    Cockpit's own pages open their services (firewalld refuses its state to a limited session: polkit
    FirewallD1.config). The superuser bridge starts with sudo after the sign-in, so a refusal is read again a few times."""
    found = {}
    for name, page, (service, path, interface, prop), works in PAGES:
        cookie = {"Cookie": session["Cookie"]}
        served = ask(60, port, COCKPIT, "GET", "/cockpit/@localhost/" + page, untrusted(), cookie)
        opened = base64.b64encode(json.dumps({"payload": "stream", "err": "out", "superuser": "try", "spawn": [
            "busctl", "--system", "get-property", service, path, interface, prop]}).encode()).decode()
        for _ in range(6):
            read = ask(60, port, COCKPIT, "GET", "/cockpit/channel/%s?%s" % (session["csrf"], opened), untrusted(), cookie)
            answer = read[2].decode(errors="replace").strip() if read and read[0] == 200 else said(read)
            if "Not Authorized" not in (answer or ""):
                break
            time.sleep(3)
        found[name] = {"page": said(served), "service": answer,
                       "works": bool(served and served[0] == 200 and served[2].strip() and re.fullmatch(works, answer))}
    return found


def same_ca(vm):
    """The CA the product hands out (GET /v1/server/ca.crt on 8443, read with no trust yet), then one handshake with
    8443 and one with 9090, each trusting that CA alone for the guest's address: each port's certificate, or why the
    handshake was refused."""
    found = {"ca_sha256": "", "8443": "", "9090": ""}
    answer = ask(60, vm.port, 8443, "GET", "/v1/server/ca.crt", untrusted())
    if not answer or answer[0] != 200:
        found["error"] = "GET /v1/server/ca.crt: %s" % (said(answer) or "no answer")
        return found
    try:
        pem = answer[2].decode()
        found["ca_sha256"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        trusted = ssl.create_default_context(cadata=pem)
    except (ValueError, ssl.SSLError) as error:
        found["error"] = "the CA is not a certificate: %s" % error
        return found
    for port, guest in ((vm.port, "8443"), (vm.cockpit, "9090")):
        try:
            found[guest] = tls_leaf(port, trusted)
        except (OSError, ValueError) as error:
            found[guest + "_error"] = str(error) or type(error).__name__
    return found


def published_port(vm, password):
    """A port a container publishes, asked from the host before and after `firewall-cmd --reload`."""
    found = {"published": console_run(vm, password, PUBLISH)}
    found["before_reload"] = said(ask(60, vm.published, PUBLISHED, "GET", "/"))
    found["reload"] = console_run(vm, password, RELOAD)
    found["after_reload"] = said(ask(60, vm.published, PUBLISHED, "GET", "/"))
    return found


def host_checks(vm, password, checks, evidence):
    """Host administration checks on the installed system, in the administrator's serial session and from the host."""
    evidence["management_zone"] = console_run(vm, password, MANAGE)
    evidence["cockpit_login"], session = cockpit_login(vm.cockpit, USER, password)
    checks["cockpit-signs-in"] = session is not None
    if session:
        pages = evidence["cockpit_pages"] = cockpit_pages(vm.cockpit, session)
        checks["cockpit-pages-answer"] = all(page["works"] for page in pages.values())
    groups = evidence["administrator_groups"] = console_run(vm, password, "id -nG " + USER)
    checks["first-admin-on-iso"] = session is not None and "wheel" in (groups or "").split()
    ca = evidence["one_ca"] = same_ca(vm)
    checks["one-ca-8443-9090"] = bool(ca["8443"] and ca["9090"])
    port = evidence["published_port"] = published_port(vm, password)
    checks["published-port-survives-reload"] = (bool(re.search(r"(?m)^published$", port["published"] or ""))
                                                and bool(re.search(r"(?m)^reloaded$", port["reload"] or ""))
                                                and port["before_reload"] == port["after_reload"] == "HTTP 200")


def first_run(port, token, password):
    """The product console's first run, from the host as its page sends it: POST /v1/setup with the token the console
    shows, the new administrator's sign-in, then POST /v1/setup/host-admin with that session and the same token, which
    makes the host administrator USER. Each step's answer; never the token, the password or the session."""
    found, context = {}, untrusted()
    setup = ask(900, port, 8443, "POST", "/v1/setup", context, None, json.dumps(
        {"token": token, "email": DISK_ADMIN_EMAIL, "password": password, "backup_key_saved": True}).encode())
    found["setup"] = said(setup)
    if not setup or setup[0] != 201:
        found["refusal"] = setup[2].decode(errors="replace")[:300] if setup else ""
        return found
    signed = ask(60, port, 8443, "POST", "/v1/auth/login", context, None,
                 json.dumps({"email": DISK_ADMIN_EMAIL, "password": password}).encode())
    found["sign_in"] = said(signed)
    try:
        reply = json.loads(signed[2]) if signed and signed[0] == 200 else {}
    except ValueError:
        reply = {}
    session = reply.get("token") if isinstance(reply, dict) else None
    if not session:
        found["sign_in_fields"] = sorted(reply) if isinstance(reply, dict) else []
        return found
    made = ask(120, port, 8443, "POST", "/v1/setup/host-admin", context, {"Authorization": "Bearer " + session},
               json.dumps({"token": token, "account": USER, "password": password}).encode())
    found["host_admin"] = said(made)
    if made and made[0] != 201:
        found["refusal"] = made[2].decode(errors="replace")[:300]
    return found


def check_disk_image(vm, checks, evidence):
    """The seedless disk image as it ships: tty1 shows the setup token (no administrator exists yet) and the serial
    console does not; the product's first run makes the host administrator, after which tty1 shows it no more, and the
    administrator signs in on the serial console and to Cockpit."""
    password = secrets.token_urlsafe(18)
    found = evidence["disk_image"] = {}

    def on_tty1():
        shown = TOKEN.search(vm.tty1())
        return shown.group(1) if shown else None

    def on_serial():
        found["token_on_serial"] = bool(SETUP_TOKEN.search(vm.log().encode()))
        return found["token_on_serial"]

    deadline, token = time.time() + 1200, on_tty1()
    while not token and time.time() < deadline:
        time.sleep(15)  # console-setup writes the token once first boot has delivered it; tty1's getty then shows it
        token = on_tty1()
    found["token_on_tty1"] = bool(token)
    on_serial()
    if not token:
        return
    run = found["first_run"] = first_run(vm.port, token, password)
    if run.get("host_admin") != "HTTP 201":
        return
    # The host administrator's unit runs console-setup again on success: it removes the token's screen, and tty1's
    # getty clears the screen and shows its prompt again.
    deadline, gone = time.time() + 300, False
    while not gone and time.time() < deadline:
        screen = vm.tty1()
        gone = "login:" in screen and not SETUP_TOKEN.search(screen.encode())
        if not gone:
            time.sleep(5)
    found["token_gone_from_tty1"] = gone
    checks["tty1-token-until-first-admin"] = gone and not on_serial()
    found["installed_units"] = installed_failed_units(vm, password, len(vm.log()))
    if found["installed_units"] is None:
        return  # no console login: the account cannot be used
    groups = found["administrator_groups"] = console_run(vm, password, "id -nG " + USER)
    found["management_zone"] = console_run(vm, password, MANAGE)
    found["cockpit_login"], session = cockpit_login(vm.cockpit, USER, password)
    checks["first-admin-on-disk-image"] = "wheel" in (groups or "").split() and session is not None
    # The administrator's serial session, too, never showed the token.
    checks["tty1-token-until-first-admin"] = checks["tty1-token-until-first-admin"] and not on_serial()


def boot_disk_image(disk, work, offline, checks, evidence):
    """Boot DISK, the seedless disk image, in a VM of its own once the installer's has stopped."""
    if not disk or not disk.is_file():
        evidence["disk_image"] = {"error": "no seedless disk image at %s (--disk)" % disk}
        return
    work.mkdir()
    port, cockpit = free_port(), free_port()
    try:
        vm = VM(work, disk.resolve(), port, offline=offline, forwards=((cockpit, COCKPIT),), disk=True)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        evidence["disk_image"] = {"error": "the VM could not start: %s" % error}
        try:
            os.kill(int((work / "qemu.pid").read_text()), signal.SIGTERM)
        except (OSError, ValueError):
            pass
        return
    vm.port, vm.cockpit = port, cockpit
    try:
        check_disk_image(vm, checks, evidence)
    finally:
        vm.stop()


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# A person's terminal on the installed system, through the product: the API the console calls, reached on the forwarded
# port. The administrator's serial session stays where installed_failed_units left it.
ADMIN_EMAIL, PERSON_EMAIL = "bootcheck-admin@example.com", "bootcheck-person@example.com"
PERSON_CHECKS = ("person-created", "person-terminal-opens", "person-home-write-read", "person-terminal-no-avc")
CHECKS += PERSON_CHECKS
# The erase confirmation of the text installer (images/anaconda/addons/org_olivares_erase), measured on the disk the
# install wrote, through an overlay: the summary's spoke, the name that does not confirm and the one that does.
ERASE_CHECK, ERASE_SPOKE, WRONG_DISK = "erase-needs-the-disk-name", "Erase confirmation", "vdz"
CHECKS += (ERASE_CHECK,)
SETUP_TOKEN_FILE = "/var/lib/olivares-appliance/setup-token"
TERMINAL_DOMAIN, PERSON_HOME = "olivares_terminal_t", "olivares_person_home_t"
TERMINAL_FILE = "$HOME/boot-check-terminal.txt"


class Refused(Exception):
    """A step of the person's journey that did not answer as it must; its text goes to the evidence."""


def serial_run(vm, command, password=None, seconds=120):
    """Run COMMAND in the administrator's serial session; what it printed between the markers, or None. A sudo prompt
    is answered with PASSWORD, typed only at that prompt (it does not echo); with no prompt nothing is typed, and sudo's
    cached credentials serve."""
    mark = len(vm.log())
    vm.console_write("%s; %s; %s\n" % (SAY_BEGIN, command, SAY_END))
    answered = False
    for _ in range(seconds):
        text = vm.log()[mark:]
        if BEGIN in text and END in text.split(BEGIN, 1)[1]:
            return text.split(BEGIN, 1)[1].split(END, 1)[0]
        if password and not answered and re.search(r"password for %s: *$" % USER, text.rstrip(" ")):
            vm.console_write(password + "\n")
            answered = True
        time.sleep(1)
    return None


def guest_setup(vm, password, admin_password):
    """First-boot setup, the product's own way: POST /v1/setup with the one-time setup token. The request is sent from
    the guest's loopback, with the token read there from its root-only file, so the token reaches neither the serial
    log nor this host; the administrator's product password is typed only at read -s's prompt, which does not echo.
    Returns what curl printed, or None."""
    ready = serial_run(vm, "sudo -v && echo sudo-ready", password)
    if not ready or "sudo-ready" not in ready:
        return None
    mark = len(vm.log())
    vm.console_write("read -rs -p 'product pass''word: ' BC_PW; echo\n")
    for _ in range(60):
        if re.search(r"product password: *$", vm.log()[mark:].rstrip(" ")):
            break
        time.sleep(1)
    else:
        return None  # no prompt: nothing is typed, the password least of all
    vm.console_write(admin_password + "\n")
    body = ('{"token":"%s","email":"' + ADMIN_EMAIL + '","password":"%s","organization":"Boot check",'
            '"backup_key_saved":true}')
    return serial_run(vm, "printf '" + body + "' \"$(sudo -n cat " + SETUP_TOKEN_FILE + ")\" \"$BC_PW\" | "
                      "curl -sk -o /dev/null -w 'setup HTTP %{http_code}\\n' -H 'Content-Type: application/json' "
                      "--data-binary @- https://127.0.0.1:8443/v1/setup; unset BC_PW")


def unverified():
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # the appliance's own certificate is self-signed
    return context


def api_request(port, method, path, body, token, tenant):
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    if tenant:
        headers["X-Olivares-Tenant"] = tenant
    return urllib.request.Request("https://127.0.0.1:%d%s" % (port, path), method=method, headers=headers,
                                  data=None if body is None else json.dumps(body).encode())


def api(port, method, path, body=None, token=None, tenant=None):
    """One call to the installed system's API through the forwarded port: (status, the JSON answer or {})."""
    try:
        with urllib.request.urlopen(api_request(port, method, path, body, token, tenant), timeout=60,
                                    context=unverified()) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    try:
        answer = json.loads(raw or b"{}")
    except ValueError:
        answer = {}
    return status, answer if isinstance(answer, dict) else {}


def sse_output(stream, deadline):
    """The terminal's output from its server-sent events (out frames carry base64 chunks), until the end marker follows
    the begin marker, the shell exits, the stream ends or DEADLINE passes."""
    out = ""
    for raw in iter(stream.readline, b""):
        line = raw.decode(errors="replace").rstrip("\r\n")
        if line.startswith("event: exit"):
            break
        if line.startswith("data: ") and '"d"' in line:
            out += base64.b64decode(json.loads(line[6:])["d"]).decode(errors="replace")
            if BEGIN in out and END in out.split(BEGIN, 1)[1]:
                break
        if time.time() > deadline:
            break
    return out


def terminal_output(port, path, token, tenant, seconds):
    """Read the terminal's output stream from its first kept byte; None when the stream does not open."""
    try:
        with urllib.request.urlopen(api_request(port, "GET", path + "?from=0", None, token, tenant), timeout=30,
                                    context=unverified()) as response:
            return sse_output(response, time.time() + seconds)
    except urllib.error.HTTPError:
        return None


def expect(answer, status, what):
    if answer[0] != status:
        raise Refused("%s: HTTP %s %s" % (what, answer[0], answer[1].get("code") or answer[1].get("error") or ""))
    return answer[1]


def sign_in(port, email, password, what):
    token = expect(api(port, "POST", "/v1/auth/login", {"email": email, "password": password}), 200, what).get("token")
    if not token:
        raise Refused("%s: no session (a second factor is required?)" % what)
    return token


def create_person(port, admin_password, person_password, found):
    """The administrator signs in and creates a person (an editor of the organization setup made), as the console's
    People page does; the person signs in, choosing their own password when the product asks. Returns their session
    and the organization."""
    admin = sign_in(port, ADMIN_EMAIL, admin_password, "the administrator's sign-in")
    grants = expect(api(port, "GET", "/v1/auth/whoami", token=admin), 200, "the administrator's whoami").get("grants")
    if not grants:
        raise Refused("the administrator has no organization")
    tenant = grants[0]["tenant"]
    expect(api(port, "POST", "/v1/users", {"email": PERSON_EMAIL, "display_name": "Boot check person",
                                           "password": person_password, "tenant": tenant, "role": "editor"},
               token=admin, tenant=tenant), 201, "creating the person")
    token = sign_in(port, PERSON_EMAIL, person_password, "the person's sign-in")
    if expect(api(port, "GET", "/v1/auth/whoami", token=token), 200, "the person's whoami").get("password_change_required"):
        chosen = secrets.token_urlsafe(18)
        expect(api(port, "POST", "/v1/account/password", {"current_password": person_password, "new_password": chosen},
                   token=token), 204, "the person choosing their password")
        token = sign_in(port, PERSON_EMAIL, chosen, "the person's sign-in with their own password")
        found["person_chose_password"] = True
    return token, tenant


def terminal_journey(port, token, tenant, found):
    """The person opens a terminal in their own folder (My files), as the console's Terminal does, writes a file in
    their home, reads it back and prints the shell's domain and the file's label; then closes it. Returns the
    key=value lines the shell printed between the markers, or raises Refused."""
    folders = expect(api(port, "GET", "/v1/m/sessions/workspaces", token=token, tenant=tenant), 200,
                     "listing the person's folders").get("items") or []
    mine = [f for f in folders if f.get("name") == "My files" and "/files/tenant-" in (f.get("root_path") or "")]
    if not mine:
        raise Refused("the person has no folder of their own: %s" % [f.get("name") for f in folders])
    base = "/v1/m/sessions/workspaces/%s/terminals" % urllib.parse.quote(mine[0]["workspace_ref"], safe="")
    opened = expect(api(port, "POST", base, {"rows": 24, "cols": 120}, token=token, tenant=tenant), 201,
                    "opening the terminal")
    found["terminal"] = {key: opened.get(key) for key in ("terminal", "confinement", "shell")}
    terminal = "%s/%s" % (base, urllib.parse.quote(str(opened.get("terminal")), safe=""))
    nonce = secrets.token_hex(8)
    found["nonce"] = nonce
    try:
        expect(api(port, "POST", terminal + "/input", {"data": (
            "%s; echo \"domain=$(tr -d '\\0' </proc/self/attr/current)\"; printf '%%s\\n' %s > \"%s\"; echo \"read=$(cat \"%s\")\"; "
            "echo \"label=$(stat -c %%C \"%s\")\"; echo \"home=$HOME\"; %s\n"
            % (SAY_BEGIN, nonce, TERMINAL_FILE, TERMINAL_FILE, TERMINAL_FILE, SAY_END))},
            token=token, tenant=tenant), 200, "typing in the terminal")
        output = terminal_output(port, terminal + "/stream", token, tenant, 120)
    finally:
        found["terminal_closed"] = api(port, "DELETE", terminal, token=token, tenant=tenant)[0]
    found["terminal_output"] = output
    text = (output or "").replace("\r", "")
    if BEGIN not in text or END not in text.split(BEGIN, 1)[1]:
        raise Refused("the shell printed nothing between the markers")
    shown = text.split(BEGIN, 1)[1].split(END, 1)[0]
    return dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)


def person_terminal(vm, password, checks, evidence):
    """A person on the installed enforcing system opens a terminal through the product and writes in their home, and
    the audit since the check began holds no AVC, USER_AVC or SELINUX_ERR record for the terminal's domain or the
    home's type. Each part is a check; a missing tool, an unreachable API or a read that measured nothing is FAIL."""
    for name in PERSON_CHECKS:
        checks[name] = False
    found = evidence["person_terminal"] = {}
    started = serial_run(vm, "BC_START=$(date +%s); echo start=$BC_START")
    found["start"] = started
    if not started or not re.search(r"start=[0-9]+", started):
        found["error"] = "the guest's clock could not be read in the administrator's session"
        return
    try:
        admin_password, person_password = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
        setup = found["setup"] = guest_setup(vm, password, admin_password)
        if not setup or "setup HTTP 201" not in setup:
            raise Refused("first-boot setup from the guest did not answer 201: %r" % setup)
        token, tenant = create_person(vm.port, admin_password, person_password, found)
        checks["person-created"] = True
        shell = found["shell"] = terminal_journey(vm.port, token, tenant, found)
        checks["person-terminal-opens"] = (":%s:" % TERMINAL_DOMAIN) in shell.get("domain", "")
        checks["person-home-write-read"] = (shell.get("read") == found["nonce"]
                                            and (":%s:" % PERSON_HOME) in shell.get("label", ""))
    except (OSError, ValueError, KeyError, Refused) as error:
        found["error"] = "%s: %s" % (type(error).__name__, error)
    audit, found["audit_readings"] = whole(
        lambda command: serial_run(vm, command, password, seconds=300),
        AUDIT % ("sudo", "$(LC_ALL=C date -d @$BC_START +%x) $(LC_ALL=C date -d @$BC_START +%H:%M:%S)"))
    found["audit"] = audit
    if audit is None:
        return
    records = [line.strip() for line in audit.splitlines() if re.search(r"type=(AVC|USER_AVC|SELINUX_ERR)\b", line)]
    found["terminal_denials"] = [line for line in records
                                 if any(":%s:" % name in line for name in (TERMINAL_DOMAIN, PERSON_HOME))]
    checks["person-terminal-no-avc"] = (checks["person-terminal-opens"] and checks["person-home-write-read"]
                                        and bool(re.search(r"(?m)^Enforcing$", audit))
                                        and bool("<no matches>" in audit or records)
                                        and not found["terminal_denials"])


def check(vm, checks, evidence, commands=None):
    password = secrets.token_urlsafe(18)
    if commands:
        # A graphical kickstart's installer is booted in text mode from GRUB's command line (text_boot).
        evidence["grub_commands_typed"] = boot_from_grub(vm, commands)
    else:
        # No key before the installer runs: GRUB takes keys too (its menu boots the default entry by itself, and says
        # so on the serial port), and the media check and Anaconda's start follow.
        deadline = time.time() + 600
        while time.time() < deadline and "Booting `" not in vm.log():
            time.sleep(5)
    time.sleep(180)
    hub = wait_for(vm, HUB, 1500)
    cmdline = vm.installer_shell(INSTALLER_CMDLINE)
    evidence["installer_cmdline"] = None if cmdline is None else "\n".join(tagged(cmdline, LINE_TAG))
    evidence["summary"] = hub
    checks["boots-without-seed"] = bool(re.search(HUB, hub)) and "Installation" in hub
    if not checks["boots-without-seed"]:
        return
    written = vm.disk_written()
    evidence["disk_bytes_at_summary"] = written
    dest_pattern = r"\[[x!]\] Installation Destination" if commands else r"\[!\] Installation Destination"
    checks["asks-before-erasing"] = bool(re.search(dest_pattern, hub)) and written == 0
    listed, evidence["installer_failed_units_readings"] = whole(vm.installer_shell, LIST_FAILED)
    evidence["installer_failed_units"] = None if listed is None else listed.strip()
    if listed is not None:
        evidence["installer_failed_unit_journals"] = failed_unit_journals(listed.strip().splitlines(), vm.installer_shell)
    rpms = vm.installer_shell(INSTALLER_RPMS)
    evidence["installer_rpms"] = None if rpms is None else "\n".join(tagged(rpms, LINE_TAG))
    lorax = vm.installer_shell(INSTALLER_LORAX_PACKAGES)
    evidence["installer_lorax_packages"] = None if lorax is None else "\n".join(tagged(lorax, LINE_TAG))
    steps = evidence.setdefault("answers", [])
    if re.search(r"\[!\] Installation Destination", hub):
        hub = choose_destination(vm, hub, steps)
    hub = create_administrator(vm, hub, password, steps)
    if re.search(r"\[!\] %s" % ERASE_SPOKE, hub) and item(hub, ERASE_SPOKE):
        # A blank disk erases nothing: when the summary asks anyway, the spoke's screen names what it read.
        evidence["erase_spoke_on_blank_disk"] = vm.answer(item(hub, ERASE_SPOKE) + "\n")
        hub = vm.answer("c\n")
    evidence["disk_bytes_before_begin"] = vm.disk_written()
    steps.append(vm.answer("b\n"))
    done = wait_for(vm, COMPLETE + r"|Press ENTER to (quit|exit|reboot)", 3600, step=60)
    evidence["install_end"] = done
    checks["installs-offline"] = evidence.get("outbound_network_blocked") is True and COMPLETE in done
    if not re.search(r"Installation complete|Press ENTER", done):
        return
    vm.keys("ctrl", "alt", "f1")
    mark = len(vm.log())
    vm.keys("ret")  # the reboot into the installed system; nothing is typed on its consoles but the serial login
    units = installed_failed_units(vm, password, mark)
    evidence["installed_login_seconds"] = getattr(vm, "login_seconds", None)
    boot = re.sub(r"\x1b\[[0-9;:?]*[A-Za-z]", "", vm.log()[mark:])
    evidence["installed_boot_problems"] = [line.strip() for line in boot.splitlines()
                                           if re.search(r"FAILED|DEPEND|TIME \]|emergency mode", line)]
    if units is None:
        return
    evidence["installed_units"] = units
    states, failed = tagged(units, STATE_TAG), tagged(units, UNIT_TAG)
    state = states[0] if len(states) == 1 else ""
    evidence["installed_state"], evidence["installed_failed_units"] = state, "\n".join(failed)
    checks["no-failed-unit"] = (units is not None and evidence["installer_failed_units"] == ""
                                and evidence["installer_rpms"] is not None
                                and evidence["installer_lorax_packages"] is not None
                                and state == "running" and not failed)
    banner, audit, evidence["selinux_audit_readings"] = installed_reads(vm, password)
    evidence["tty1_banner"], evidence["selinux_audit"] = banner, audit
    if failed:  # the system journal is root's: read with the sudo installed_reads opened
        evidence["installed_failed_unit_journals"] = failed_unit_journals(
            failed, lambda command: console_run(vm, password, command, seconds=120), sudo="sudo ")
    # The address the banner sends people to must be the one the setup page's TLS is verified for below (GUEST, the
    # address QEMU's DHCP gives): the banner's address and the 8443 leaf's names are compared, never apart.
    address = r"https://([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+):8443/setup\b"
    shown = re.search(address, banner or "")
    evidence["banner_source"] = "tty1"
    if commands:
        # A graphical kickstart's system (the desktop) runs gdm on tty1 (INSTALL.md «1. Find the address»): its agetty
        # banner is the serial console's, printed before its login prompt. Only the installed system's agetty prints a
        # setup address (the installer never does), so its last one in the serial log is the installed system's.
        found = list(re.finditer(address, re.sub(r"\x1b\[[0-9;:?]*[A-Za-z]", "", vm.log())))
        shown = found[-1] if found else None
        evidence["banner_source"] = "serial console (tty1 is gdm)"
    evidence["banner_address"] = shown.group(1) if shown else None
    checks["tty1-shows-address"] = evidence["banner_address"] == GUEST
    if audit is not None:
        evidence["selinux_unexpected_denials"] = unexpected_denials(audit)
        checks["no-selinux-denial"] = (bool(re.search(r"(?m)^Enforcing$", audit))
                                       and bool(re.search(r"<no matches>", audit) or "avc:" in audit)
                                       and not evidence["selinux_unexpected_denials"])
    evidence["installed_rpms"], evidence["installed_rpms_readings"] = whole(
        lambda command: serial_run(vm, command, seconds=120), INSTALLED_RPMS)
    mark = len(vm.log())
    vm.console_write("%s; uname -r; %s\n" % (SAY_BEGIN, SAY_END))
    evidence["installed_kernel"] = vm.between(mark, 60)
    mark = len(vm.log())
    vm.console_write("%s; sha256sum %s; %s\n" % (SAY_BEGIN, TRUSTED_KEY, SAY_END))
    evidence["trusted_key"] = vm.between(mark, 60)
    evidence["setup"] = setup_page(vm.port, 900)
    setup = evidence["setup"]
    checks["setup-answers-on-8443"] = (setup["setup_required"] is True and setup["answer"] == "HTTP 200"
                                       and setup["content_type"].split(";")[0].strip().lower() == "text/html"
                                       and setup["bytes"] > 0)
    if checks["setup-answers-on-8443"]:
        person_terminal(vm, password, checks, evidence)
    else:
        checks.update(dict.fromkeys(PERSON_CHECKS, False))
        evidence["person_terminal"] = {"error": "not run: the setup page did not answer"}
    host_checks(vm, password, checks, evidence)
    # The disk the erase check boots again holds the system as a person leaves it: shut down, its file systems clean.
    evidence["installed_powered_off"] = power_off(vm, password)


def power_off(vm, password, seconds=180):
    """Shut the installed system down from the administrator's console (systemctl poweroff) and wait until qemu exits
    with it. True when it did; a VM still running is stopped by the caller as before (qemu killed)."""
    console_run(vm, password, "sudo systemctl poweroff", seconds=60)
    try:
        pid = int((vm.work / "qemu.pid").read_text())
    except (OSError, ValueError):
        return False
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except OSError:
            return True
        time.sleep(2)
    return False


def trusts_channel_key(listing, key):
    """Whether LISTING, what `sha256sum TRUSTED_KEY` printed on the installed system, names the bytes KEY."""
    pattern = r"(?m)^%s  %s\s*$" % (hashlib.sha256(key).hexdigest(), re.escape(TRUSTED_KEY))
    return bool(listing) and re.search(pattern, listing) is not None


def compare_base_packages(inventory, package_lock):
    """Compare the complete installed distro set with the base RPMs carried by this ISO."""
    expected, product = set(), set()
    for row in package_lock["packages"]:
        record = "|".join(str(row[key]) for key in ("name", "epoch", "version", "release", "arch"))
        if row["path"].startswith(("BaseOS/", "AppStream/")):
            expected.add(record)
        else:
            product.add(row["name"])
    actual = set()
    for line in (inventory or "").splitlines():
        fields = line.strip().split("|")
        if len(fields) != 5 or not fields[1].isdigit():
            continue
        if fields[0] != "gpg-pubkey" and fields[0] not in product:
            actual.add("|".join(fields))
    return {"missing": sorted(expected - actual), "unexpected": sorted(actual - expected),
            "expected_count": len(expected), "installed_count": len(actual),
            "equal": bool(expected) and actual == expected}


def locked_base_packages(iso, work, given, evidence):
    """Whether the installed system holds exactly the base RPMs of the package lock ISO carries and boots one of its
    kernels. The lock is read from the ISO itself, so the check never needs the build to hand it one; GIVEN, when the
    caller names a lock, must be that same lock byte for byte. A lock that cannot be read fails, unmeasured."""
    text, why = iso_read(iso, PACKAGE_LOCK, work / "package-lock.json")
    if text is None:
        evidence["base_package_comparison"] = {"error": why}
        return False
    if given is not None and given.read_bytes() != (work / "package-lock.json").read_bytes():
        evidence["base_package_comparison"] = {"error": "--package-lock %s is not the lock the ISO carries (%s)" % (
            given, PACKAGE_LOCK)}
        return False
    if evidence.get("installed_rpms") is None:
        evidence["base_package_comparison"] = {"error": "the installed system's package list did not arrive whole: %s" % (
            "; ".join(evidence.get("installed_rpms_readings") or ["never read"]))}
        return False
    try:
        lock = json.loads(text)
        comparison = compare_base_packages(evidence.get("installed_rpms"), lock)
        kernels = sorted({"%s-%s.%s" % (row["version"], row["release"], row["arch"]) for row in lock["packages"]
                          if row["name"] in KERNEL_PACKAGES and row["path"].startswith(("BaseOS/", "AppStream/"))})
    except (ValueError, KeyError, TypeError) as error:
        evidence["base_package_comparison"] = {"error": "%s is not a package lock (%s)" % (PACKAGE_LOCK, error)}
        return False
    booted = re.findall(r"(?m)^\s*(\d[\w.+~^-]*\.(?:x86_64|aarch64))\s*$", evidence.get("installed_kernel") or "")
    comparison["booted_kernel"] = booted[-1] if booted else None
    comparison["locked_kernels"] = kernels
    evidence["base_package_comparison"] = comparison
    return comparison["equal"] and comparison["booted_kernel"] in kernels


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--iso", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--work", default="boot-check-work")
    parser.add_argument("--port", type=int, default=0, help="the host port forwarded to the guest's 8443 (default: a free one)")
    network = parser.add_mutually_exclusive_group()
    network.add_argument("--online", action="store_true",
                         help="leave the guest's outbound network open (installs-offline then fails); by default QEMU restrict=on blocks it")
    network.add_argument("--offline", action="store_true", help="the default; kept so an earlier call still runs")
    parser.add_argument("--package-lock", type=Path,
                        help="the ISO's package-lock.json as the build handed it: it must be the lock the ISO carries")
    parser.add_argument("--disk", type=Path, help="the Server's seedless disk image (qcow2), booted after the install")
    parser.add_argument("--channel-key", type=Path,
                        help="require the installed system to trust exactly this package-repository key, its channel's")
    options = parser.parse_args(argv)
    options.port = options.port or free_port()
    cockpit, published = free_port(), free_port()
    work = Path(options.work).resolve()
    work.mkdir(parents=True, exist_ok=False)
    iso = iso_file(options.iso, options.sha256, work)
    checks, evidence = {}, {"outbound_network_blocked": not options.online}
    commands, evidence["installer_boot"] = text_boot(iso, work)
    try:
        vm = VM(work, iso, options.port, offline=not options.online, forwards=((cockpit, COCKPIT), (published, PUBLISHED)))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        try:  # a qemu that started before the failure does not outlive it
            os.kill(int((work / "qemu.pid").read_text()), signal.SIGTERM)
        except (OSError, ValueError):
            pass
        print("boot-check: the VM could not start: %s" % error, file=sys.stderr)
        return 2
    vm.port, vm.cockpit, vm.published = options.port, cockpit, published
    # A stopped check stops its VM: qemu runs daemonized and would outlive this process.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    try:
        check(vm, checks, evidence, commands)
        checks["locked-base-packages"] = locked_base_packages(iso, work, options.package_lock, evidence)
        if options.channel_key:
            checks["trusts-channel-key"] = trusts_channel_key(evidence.get("trusted_key"), options.channel_key.read_bytes())
        vm.stop()  # one VM at a time
        check_erase(iso, work, not options.online, commands, checks, evidence)
        boot_disk_image(options.disk, work / "disk-image", not options.online, checks, evidence)
    finally:
        vm.stop()
        blank_setup_tokens(work)
        (work / "boot-check.json").write_bytes(SETUP_TOKEN.sub(BLANK, json.dumps(
            {"iso": str(iso), "sha256": options.sha256, "checks": checks, "evidence": evidence}, indent=1).encode()))
        for name in CHECKS + (("trusts-channel-key",) if options.channel_key else ()):
            print("%-31s %s" % (name, "PASS" if checks.get(name) else "FAIL"))
        print("evidence: %s" % (work / "boot-check.json"))
    return 0 if all(checks.get(name) for name in CHECKS) and all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
