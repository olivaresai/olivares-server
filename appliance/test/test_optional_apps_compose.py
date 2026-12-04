#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""The optional apps left the appliance as Compose files in the docs (#4876, decision (b)). The files keep what the
removed apps helper pinned and bound: the same image digests, Nginx Proxy Manager's admin UI on loopback only and the
tunnel connector outbound only, with its token and origin trust read from read-only files. The public how-to runs the
tunnel from that file in every language and no longer describes the helper's install action or its nftables view.

Run: cd appliance/test && python3 -B -m unittest test_optional_apps_compose
"""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "docs/compose"
HOWTO = ROOT / "docs-site/src/content/docs"
LANGUAGES = ("", "de", "es", "fr", "ja", "ru", "zh")

# The digests appliance/layer/optionalapps/{cloudflared,nginx-proxy-manager}.json pinned before the helper was removed.
CLOUDFLARED = "docker.io/cloudflare/cloudflared@sha256:404528c1cd63c3eb882c257ae524919e4376115e6fe57befca8d603656a91a4c"
NPM = "docker.io/jc21/nginx-proxy-manager@sha256:4393e642e233e5efd5adeb7f10918d4aaea71c9ed875b94190273fc8e87f9594"


def body(path):
    """The file without its leading comment lines: the part a reader copies."""
    lines = path.read_text(encoding="utf-8").splitlines()
    while lines and (lines[0].startswith("#") or not lines[0].strip()):
        lines.pop(0)
    return "\n".join(lines)


class ComposeFiles(unittest.TestCase):
    def test_the_tunnel_is_outbound_only_with_its_secrets_in_read_only_files(self):
        text = body(COMPOSE / "cloudflared/compose.yaml")
        self.assertIn(f"image: {CLOUDFLARED}\n", text)
        self.assertIn("network_mode: host\n", text)
        self.assertNotRegex(text, r"(?m)^\s*ports:", "the connector publishes no port")
        self.assertIn('"--token-file", "/run/secrets/tunnel-token"', text)
        for source, target in (("./tunnel-token", "/run/secrets/tunnel-token"), ("./origin-ca.pem", "/run/certs/origin-ca.pem")):
            self.assertRegex(text, rf"source: {re.escape(source)}\n\s+target: {re.escape(target)}\n\s+read_only: true\n")
        self.assertRegex(text, r"(?m)^    read_only: true$")
        self.assertIn("cap_drop: [ALL]", text)
        self.assertIn('security_opt: ["no-new-privileges:true"]', text)
        self.assertNotIn("TUNNEL_TOKEN", text, "the token never goes into the environment")

    def test_the_proxy_publishes_80_and_443_and_keeps_its_admin_ui_on_loopback(self):
        text = body(COMPOSE / "nginx-proxy-manager/compose.yaml")
        self.assertIn(f"image: {NPM}\n", text)
        published = re.findall(r'- "([0-9.]+):([0-9]+):([0-9]+)/tcp"', text)
        self.assertEqual(published, [("0.0.0.0", "80", "80"), ("0.0.0.0", "443", "443"), ("127.0.0.1", "81", "81")])
        for source, target in (("./data", "/data"), ("./letsencrypt", "/etc/letsencrypt")):
            self.assertIn(f"- {source}:{target}:z\n", text)
        self.assertIn("com.docker.network.bridge.name: olv-npm", text)


class HowTo(unittest.TestCase):
    def test_every_language_runs_the_tunnel_from_the_compose_file(self):
        compose = body(COMPOSE / "cloudflared/compose.yaml")
        for lang in LANGUAGES:
            with self.subTest(lang=lang or "en"):
                text = (HOWTO / lang / "how-to/remote-console.md").read_text(encoding="utf-8")
                self.assertIn("```yaml\n" + compose + "\n```", text)
                self.assertIn("sudo docker compose up -d", text)
                self.assertIn("sudo firewall-cmd --list-all", text)
                self.assertNotIn("nft list ruleset", text, "firewalld is the host firewall")

    def test_the_english_how_to_no_longer_describes_the_removed_helper(self):
        text = (HOWTO / "how-to/remote-console.md").read_text(encoding="utf-8")
        for gone in ("optional app helper", "install or\n   start action", "install or start action",
                     "Managed exposure registrations", "app lifecycle", "managed public tunnel"):
            self.assertNotIn(gone, text)


class DockerReason(unittest.TestCase):
    def test_the_image_lock_gives_compose_run_apps_as_dockers_reason(self):
        lock = json.loads((ROOT / "appliance/images/toolchain/almalinux10/input-lock.json").read_text(encoding="utf-8"))
        basis = lock["container_runtime"]["basis"]
        self.assertNotIn("appliance/layer/optionalapps", basis)
        self.assertIn("docs/compose", basis)


if __name__ == "__main__":
    unittest.main()
