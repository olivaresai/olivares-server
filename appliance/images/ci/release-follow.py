#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Olivares AI
# SPDX-License-Identifier: AGPL-3.0-only
"""Pull-based Server follower for olivaresai/olivares-server (.github/workflows/release-follow.yml).

Reads only public repository state (olivaresai/olivares and olivaresai/olivares-server) with
zero private credentials:

  - `look`: checks the latest published non-draft Community release X.Y.Z, refuses downgrades
    below the highest published Server release, verifies tag X.Y.Z exists on olivares-server
    pointing to a commit whose RELEASE-VERSION equals X.Y.Z and whose Server CI passed, checks
    existing appliance-image.yml runs (idempotent + one automatic attempt per version on schedule),
    and prints action=dispatch|noop.
  - `dispatch`: re-checks that no active/successful/failed appliance-image.yml run already exists
    for X.Y.Z and dispatches appliance-image.yml on refs/tags/X.Y.Z with confirm='publish server X.Y.Z'.

Exit codes:
  0  clean / converged
  1  refused (downgrade, missing tag/CI on manual dispatch, failed prior run)
  2  could not look (API failure, missing token, invalid arguments)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ORG = "olivaresai"
PUBLIC_REPO = f"{ORG}/olivares"
SERVER_REPO = f"{ORG}/olivares-server"
API = "https://api.github.com/"
SEMVER_RE = re.compile(r"^([1-9]|1[0-9]|2[0-4])\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PAGE = 100


class CouldNotLook(Exception):
    pass


class Refused(Exception):
    pass


def parse_semver(version: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.fullmatch(version or "")
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def http_api(method: str, path: str, auth: str | None = None, body: dict | None = None, accept: str = "application/vnd.github+json"):
    headers = {
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "olivares-server-release-follow",
    }
    if auth:
        headers["Authorization"] = auth
    data = None if body is None else json.dumps(body).encode("utf-8")
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(API + path.lstrip("/"), method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            if not raw:
                return resp.status, {}
            if accept == "application/vnd.github.raw":
                return resp.status, raw.decode("utf-8", "replace")
            return resp.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", "replace") if err.fp else ""
        if err.code == 404:
            return 404, {"message": raw[:200]}
        raise CouldNotLook(f"GitHub answered {err.code} to {method} /{path.split('?')[0]}") from None
    except (urllib.error.URLError, TimeoutError, ValueError) as err:
        raise CouldNotLook(f"GitHub request failed for {method} /{path.split('?')[0]}: {err}") from None


def api_json(api, method: str, path: str, auth: str | None = None, body: dict | None = None, allow_404: bool = False):
    status, payload = api(method, path, auth=auth, body=body)
    if status == 404 and allow_404:
        return None
    if status < 200 or status >= 300:
        raise CouldNotLook(f"GitHub answered {status} to {method} /{path.split('?')[0]}")
    return payload


def paginate_list(api, path: str, auth: str | None = None, key: str | None = None, max_pages: int = 10):
    items = []
    sep = "&" if "?" in path else "?"
    for page in range(1, max_pages + 1):
        data = api_json(api, "GET", f"{path}{sep}per_page={PAGE}&page={page}", auth=auth)
        batch = data.get(key) if key else data
        if not isinstance(batch, list):
            raise CouldNotLook(f"unexpected response shape for /{path.split('?')[0]}")
        items.extend(batch)
        if len(batch) < PAGE:
            break
    return items


def highest_published_version(releases: list[dict]) -> tuple[str | None, tuple[int, int, int] | None]:
    best_ver, best_tuple = None, None
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft") or rel.get("prerelease"):
            continue
        tag = str(rel.get("tag_name") or "")
        parsed = parse_semver(tag)
        if parsed and (best_tuple is None or parsed > best_tuple):
            best_tuple, best_ver = parsed, tag
    return best_ver, best_tuple


def resolve_tag_commit(api, repo: str, tag: str, auth: str | None = None) -> str | None:
    ref = api_json(api, "GET", f"repos/{repo}/git/ref/tags/{urllib.parse.quote(tag, safe='')}", auth=auth, allow_404=True)
    if not ref or not isinstance(ref, dict):
        return None
    obj = ref.get("object") or {}
    sha = obj.get("sha") or ""
    obj_type = obj.get("type") or ""
    if obj_type == "tag":
        tag_obj = api_json(api, "GET", f"repos/{repo}/git/tags/{sha}", auth=auth)
        sha = (tag_obj.get("object") or {}).get("sha") or ""
        obj_type = (tag_obj.get("object") or {}).get("type") or ""
    if obj_type != "commit" or not SHA_RE.fullmatch(sha):
        raise CouldNotLook(f"{repo} tag {tag} did not peel to a commit SHA")
    return sha


def read_release_version(api, repo: str, commit: str, auth: str | None = None) -> str | None:
    status, raw = api("GET", f"repos/{repo}/contents/RELEASE-VERSION?ref={commit}", auth=auth, accept="application/vnd.github.raw")
    if status == 404:
        return None
    if status != 200 or not isinstance(raw, str):
        raise CouldNotLook(f"cannot read RELEASE-VERSION at {repo}@{commit[:12]} (HTTP {status})")
    lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    return lines[0] if len(lines) == 1 else None


def server_ci_green(api, commit: str, auth: str | None = None) -> bool:
    data = api_json(api, "GET", f"repos/{SERVER_REPO}/commits/{commit}/check-runs?filter=all&per_page={PAGE}", auth=auth)
    runs = [
        r for r in (data.get("check_runs") or [])
        if isinstance(r, dict) and r.get("name") == "check" and (r.get("app") or {}).get("slug") == "github-actions"
    ]
    if not runs:
        return False
    latest = max(runs, key=lambda r: int(r.get("id") or 0))
    return latest.get("status") == "completed" and latest.get("conclusion") == "success"


def appliance_run_status(api, version: str, sha: str, auth: str | None = None) -> tuple[str, int | None]:
    runs = paginate_list(
        api,
        f"repos/{SERVER_REPO}/actions/workflows/appliance-image.yml/runs?branch={urllib.parse.quote(version, safe='')}",
        auth=auth,
        key="workflow_runs",
        max_pages=5,
    )
    matching = [
        r for r in runs
        if isinstance(r, dict) and r.get("head_branch") == version and r.get("head_sha") == sha
    ]
    if not matching:
        return "none", None
    latest = max(matching, key=lambda r: int(r.get("id") or 0))
    run_id = int(latest.get("id") or 0)
    if latest.get("status") != "completed":
        return "running", run_id
    if latest.get("conclusion") == "success":
        return "success", run_id
    return "failed", run_id


def cmd_look(args, api=http_api) -> dict[str, str]:
    token = os.environ.get("GH_TOKEN", "")
    auth = f"Bearer {token}" if token else None
    event = args.event
    version_in = (args.version or "").strip()

    if event == "workflow_dispatch":
        expect = f"follow server {version_in}" if version_in else "follow server auto"
        if (args.confirm or "") != expect:
            raise Refused(f"confirmation must read exactly «{expect}»")
    elif event != "schedule":
        raise Refused(f"unsupported event {event!r}")

    if version_in:
        if not parse_semver(version_in):
            raise Refused(f"version {version_in!r} is not bare MAJOR.MINOR.PATCH")
        pub = api_json(api, "GET", f"repos/{PUBLIC_REPO}/releases/tags/{urllib.parse.quote(version_in, safe='')}", auth=auth, allow_404=True)
        if not pub or pub.get("draft") or pub.get("prerelease"):
            raise Refused(f"Community release {version_in} is not published on {PUBLIC_REPO}")
    else:
        pub = api_json(api, "GET", f"repos/{PUBLIC_REPO}/releases/latest", auth=auth, allow_404=True)
        if not pub or pub.get("draft") or pub.get("prerelease"):
            return {"action": "noop", "version": "", "reason": "no published Community release found"}

    version = str(pub.get("tag_name") or "")
    ver_tuple = parse_semver(version)
    if not ver_tuple:
        return {"action": "noop", "version": version, "reason": f"Community release {version!r} is not bare MAJOR.MINOR.PATCH"}

    srv_releases = paginate_list(api, f"repos/{SERVER_REPO}/releases", auth=auth, max_pages=10)
    for rel in srv_releases:
        if isinstance(rel, dict) and rel.get("tag_name") == version and not rel.get("draft"):
            return {"action": "noop", "version": version, "reason": f"Server release {version} is already published"}
    best_ver, best_tuple = highest_published_version(srv_releases)
    if best_tuple is not None and ver_tuple <= best_tuple:
        msg = f"Community {version} is not newer than highest published Server release {best_ver}"
        if event == "workflow_dispatch":
            raise Refused(msg)
        return {"action": "noop", "version": version, "reason": msg}

    tag_sha = resolve_tag_commit(api, SERVER_REPO, version, auth=auth)
    if not tag_sha:
        msg = f"waiting for tag {version} on {SERVER_REPO}"
        if event == "workflow_dispatch":
            raise Refused(msg)
        return {"action": "noop", "version": version, "reason": msg}

    stamped = read_release_version(api, SERVER_REPO, tag_sha, auth=auth)
    if stamped != version:
        msg = f"{SERVER_REPO}@{tag_sha[:12]} RELEASE-VERSION is {stamped!r}, expected {version!r}"
        if event == "workflow_dispatch":
            raise Refused(msg)
        return {"action": "noop", "version": version, "reason": msg}

    if not server_ci_green(api, tag_sha, auth=auth):
        msg = f"Server CI check is not completed/success on {SERVER_REPO}@{tag_sha[:12]}"
        if event == "workflow_dispatch":
            raise Refused(msg)
        return {"action": "noop", "version": version, "reason": msg}

    state, run_id = appliance_run_status(api, version, tag_sha, auth=auth)
    if state in ("running", "success"):
        return {"action": "noop", "version": version, "reason": f"appliance-image.yml run {run_id} for {version} is already {state}"}
    if state == "failed":
        msg = f"appliance-image.yml run {run_id} for {version} failed; re-run failed jobs instead of automatic retry"
        if event == "workflow_dispatch":
            raise Refused(msg)
        return {"action": "noop", "version": version, "reason": msg}

    return {"action": "dispatch", "version": version, "reason": f"tag {version} ({tag_sha[:12]}) ready; dispatching appliance-image.yml"}


def cmd_dispatch(args, api=http_api) -> dict[str, str]:
    token = os.environ.get("GH_TOKEN", "")
    if not token:
        raise CouldNotLook("GH_TOKEN is not set")
    auth = f"Bearer {token}"
    version = args.version
    if not parse_semver(version):
        raise Refused(f"invalid version {version!r}")
    tag_sha = resolve_tag_commit(api, SERVER_REPO, version, auth=auth)
    if not tag_sha:
        raise Refused(f"tag {version} does not exist on {SERVER_REPO}")
    state, run_id = appliance_run_status(api, version, tag_sha, auth=auth)
    if state in ("running", "success"):
        return {"version": version, "dispatched": "false", "reason": f"appliance-image.yml run {run_id} already {state}"}
    if state == "failed":
        raise Refused(f"appliance-image.yml run {run_id} failed for {version}; re-run failed jobs")
    api_json(
        api,
        "POST",
        f"repos/{SERVER_REPO}/actions/workflows/appliance-image.yml/dispatches",
        auth=auth,
        body={
            "ref": version,
            "inputs": {
                "confirm": f"publish server {version}",
                "release_tag": version,
                "community_release": version,
            },
        },
    )
    return {"version": version, "dispatched": "true", "reason": f"dispatched appliance-image.yml on tag {version} ({tag_sha[:12]})"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p_look = sub.add_parser("look")
    p_look.add_argument("--event", required=True)
    p_look.add_argument("--version", default="")
    p_look.add_argument("--confirm", default="")
    p_disp = sub.add_parser("dispatch")
    p_disp.add_argument("--version", required=True)

    args = parser.parse_args(argv)
    try:
        out = cmd_look(args) if args.command == "look" else cmd_dispatch(args)
        for k, v in out.items():
            print(f"{k}={v}")
        return 0
    except Refused as exc:
        print(f"server-release-follow: REFUSED — {exc}", file=sys.stderr)
        return 1
    except CouldNotLook as exc:
        print(f"server-release-follow: COULD NOT LOOK — {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
