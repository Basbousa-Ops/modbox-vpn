r"""Manual log inspection CLI for ModBox VPN private crash/error log repo (SPEC.md §4.4).

Usage:
    .\.venv\Scripts\python.exe scripts\inspect_logs.py [--repo Basbousa-Ops/modbox-vpn-logs] [--platform all|android|windows] [--days 7] [--errors-only] [--limit 50]
"""

from __future__ import annotations

import argparse
import base64
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import date, datetime, timedelta, timezone
from typing import Any

LOG_PATH_RE = re.compile(
    r"^logs/(android|windows)/(\d{4}-\d{2}-\d{2})/([^/]+\.json)$"
)


def parse_log_path(path: str) -> tuple[str, date, str] | None:
    """Parse `logs/<platform>/<YYYY-MM-DD>/<filename>.json` into (platform, date, filename)."""
    m = LOG_PATH_RE.match(path or "")
    if not m:
        return None
    plat, date_str, filename = m.group(1), m.group(2), m.group(3)
    try:
        day = date.fromisoformat(date_str)
    except ValueError:
        return None
    return plat, day, filename


def filter_tree_entries(
    tree: list[dict[str, Any]],
    platform: str = "all",
    days: int = 7,
    limit: int = 50,
    today: date | None = None,
) -> list[dict[str, Any]]:
    """Filter Git Trees API entries locally by platform & date, sort newest-first, and cap at limit."""
    ref_today = today or datetime.now(timezone.utc).date()
    cutoff = ref_today - timedelta(days=max(0, int(days)))
    plat_filter = (platform or "all").lower()

    matched: list[tuple[date, str, dict[str, Any]]] = []
    for entry in tree:
        if entry.get("type") not in (None, "blob"):
            continue
        path = str(entry.get("path") or "")
        parsed = parse_log_path(path)
        if parsed is None:
            continue
        plat, day, filename = parsed
        if plat_filter != "all" and plat != plat_filter:
            continue
        if day < cutoff:
            continue
        matched.append((day, filename, entry))

    matched.sort(key=lambda item: (item[0], item[1]), reverse=True)
    if limit and limit > 0:
        matched = matched[:limit]
    return [item[2] for item in matched]


def _gh_is_authenticated() -> bool:
    if not shutil.which("gh"):
        return False
    try:
        res = subprocess.run(
            ["gh", "auth", "status"],
            capture_output=True,
            text=True,
            timeout=8,
        )
        return res.returncode == 0
    except Exception:
        return False


def _github_api_get(endpoint: str, use_gh: bool, token: str | None) -> Any:
    """GET a GitHub REST API endpoint via `gh api` or `urllib.request` with Bearer token."""
    clean_ep = endpoint.lstrip("/")
    if use_gh:
        res = subprocess.run(
            ["gh", "api", clean_ep],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if res.returncode != 0:
            raise RuntimeError(f"gh api {clean_ep} failed: {res.stderr.strip()}")
        return json.loads(res.stdout)

    if not token:
        raise RuntimeError(
            "GitHub authentication required: run `gh auth login` or set GH_TOKEN / GITHUB_TOKEN."
        )
    url = f"https://api.github.com/{clean_ep}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ModBoxVPN-LogInspector",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def decode_blob_json(blob_resp: dict[str, Any]) -> dict[str, Any] | None:
    """Decode a GitHub Git Blobs API response into a parsed JSON dict."""
    content = blob_resp.get("content")
    encoding = (blob_resp.get("encoding") or "").lower()
    if not isinstance(content, str):
        return None
    try:
        if encoding == "base64":
            raw = base64.b64decode(content).decode("utf-8", errors="replace")
        else:
            raw = content
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def normalize_signature(summary: str) -> str:
    """Normalize an error summary for grouping top error signatures."""
    s = " ".join(str(summary or "<no summary>").split())
    return s[:120]


def summarize_reports(reports: list[dict[str, Any]], errors_only: bool = False) -> str:
    """Render summary counts, grouped top error signatures, and recent crash/error details."""
    filtered = [
        r
        for r in reports
        if not errors_only or str(r.get("event_type", "")).lower() in ("crash", "error")
    ]
    lines: list[str] = []
    lines.append(f"=== ModBox VPN Log Summary ({len(filtered)} reports) ===")
    if not filtered:
        lines.append("No matching log reports found.")
        return "\n".join(lines)

    by_platform = collections.Counter(str(r.get("platform", "unknown")) for r in filtered)
    by_version = collections.Counter(str(r.get("app_version", "unknown")) for r in filtered)
    by_type = collections.Counter(str(r.get("event_type", "unknown")) for r in filtered)
    by_sig = collections.Counter(normalize_signature(r.get("summary", "")) for r in filtered)

    lines.append("By platform: " + ", ".join(f"{k}={v}" for k, v in by_platform.most_common()))
    lines.append("By version:  " + ", ".join(f"{k}={v}" for k, v in by_version.most_common()))
    lines.append("By type:     " + ", ".join(f"{k}={v}" for k, v in by_type.most_common()))
    lines.append("")
    lines.append("Top Error Signatures:")
    for sig, count in by_sig.most_common(10):
        lines.append(f"  [{count:>3}] {sig}")

    lines.append("")
    lines.append("Recent Crash/Error Details:")
    for r in filtered[:15]:
        ts = r.get("timestamp_utc") or "?"
        plat = r.get("platform") or "?"
        ver = r.get("app_version") or "?"
        etype = str(r.get("event_type") or "?").upper()
        summary = str(r.get("summary", "")).strip()
        lines.append(f"- [{ts}] [{plat} v{ver}] [{etype}] {summary}")
        st = str(r.get("stacktrace", "")).strip()
        if st:
            st_lines = st.splitlines()[:6]
            for sl in st_lines:
                lines.append(f"    {sl[:160]}")
            if len(st.splitlines()) > 6:
                lines.append("    ... (truncated)")

    return "\n".join(lines)


def fetch_logs(
    repo: str,
    platform: str = "all",
    days: int = 7,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Fetch matching log JSON blobs from GitHub using a single Git Trees API call."""
    use_gh = _gh_is_authenticated()
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    tree_resp = _github_api_get(f"repos/{repo}/git/trees/HEAD?recursive=1", use_gh, token)
    tree = tree_resp.get("tree", []) if isinstance(tree_resp, dict) else []
    entries = filter_tree_entries(tree, platform=platform, days=days, limit=limit)

    reports: list[dict[str, Any]] = []
    for entry in entries:
        sha = entry.get("sha")
        if not sha:
            continue
        blob = _github_api_get(f"repos/{repo}/git/blobs/{sha}", use_gh, token)
        parsed = decode_blob_json(blob)
        if parsed is not None:
            reports.append(parsed)
    return reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect ModBox VPN crash & error logs from GitHub.")
    parser.add_argument("--repo", default="Basbousa-Ops/modbox-vpn-logs", help="GitHub owner/repo")
    parser.add_argument("--platform", choices=["all", "android", "windows"], default="all")
    parser.add_argument("--days", type=int, default=7, help="Lookback window in days")
    parser.add_argument("--errors-only", action="store_true", help="Only show crash/error events")
    parser.add_argument("--limit", type=int, default=50, help="Max number of log blobs to fetch")
    args = parser.parse_args(argv)

    try:
        reports = fetch_logs(
            repo=args.repo,
            platform=args.platform,
            days=args.days,
            limit=args.limit,
        )
    except Exception as exc:
        print(f"Error fetching logs: {exc}", file=sys.stderr)
        return 1

    print(summarize_reports(reports, errors_only=args.errors_only))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
