#!/usr/bin/env python3
"""Deterministic morning/evening briefing runner for Reference Agent.

Invoked by POST /webhook/briefing via:
  BRIEFING_TRIGGER_CMD="python3 reference_agent/run_briefing.py"

Uses Python 3 stdlib only. Every collector is isolated with bounded timeouts
and degrades gracefully when unconfigured so one missing source never blocks
delivery. Secrets and token-bearing URLs are never logged or raised in errors.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


DEFAULT_SLOT = "morning"
VALID_SLOTS = ("morning", "evening", "weekly")
DEFAULT_TZ = "America/New_York"
DEFAULT_GITHUB_USERNAME = "demo-author"
HTTP_TIMEOUT = 15
GIT_TIMEOUT = 20
LLM_TIMEOUT = 20
STALE_PR_DAYS = 14
TELEGRAM_MAX_CHARS = 4096
TRUNCATION_SUFFIX = "\n… (truncated)"

LLM_DEFAULT_MODELS = {
    "openrouter": "openai/gpt-4o-mini",
    "anthropic": "claude-haiku-4-5-20251001",
    "openai": "gpt-4o-mini",
}

_LOG_HEADING_RE = re.compile(
    r"^##\s+\[(\d{4}-\d{2}-\d{2})(?:\s+(\d{2}:\d{2}))?\](?:\s*(.*))?$"
)
_DEPS_TITLE_RE = re.compile(r"^(?:build|chore)\(deps(?:-dev)?\)\s*:", re.IGNORECASE)
_DEPS_BOTS = frozenset({"dependabot[bot]", "renovate[bot]", "dependabot", "renovate"})
_NUMERIC_CHAT_ID_RE = re.compile(r"^-?\d+$")

Transport = Callable[[urllib.request.Request, int], tuple[int, bytes]]


def _default_transport(
    request: urllib.request.Request, timeout: int
) -> tuple[int, bytes]:
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return int(response.status), response.read()


def _safe_http_error(label: str, exc: Exception) -> str:
    """Return a sanitized error string that never includes URLs or tokens."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"{label} HTTP {exc.code}"
    if isinstance(exc, urllib.error.URLError):
        reason = type(exc.reason).__name__ if exc.reason is not None else "URLError"
        return f"{label} network error ({reason})"
    return f"{label} error ({type(exc).__name__})"


def _resolve_tz(raw_tz: str | None) -> tuple[str, ZoneInfo]:
    candidate = (raw_tz or "").strip() or DEFAULT_TZ
    try:
        return candidate, ZoneInfo(candidate)
    except (ZoneInfoNotFoundError, KeyError, ValueError):
        return DEFAULT_TZ, ZoneInfo(DEFAULT_TZ)


def _resolve_chat_id(env: Mapping[str, str]) -> str | None:
    direct = env.get("TELEGRAM_CHAT_ID", "").strip()
    if direct:
        return direct
    allowed = env.get("TELEGRAM_ALLOWED_USERS", "")
    for part in allowed.split(","):
        candidate = part.strip()
        if _NUMERIC_CHAT_ID_RE.fullmatch(candidate):
            return candidate
    return None


def parse_brain_log(
    text: str,
    *,
    now: datetime,
    tz: ZoneInfo,
    hours: int = 24,
    max_entries: int = 10,
) -> tuple[list[dict[str, str]], str]:
    """Parse ``## [YYYY-MM-DD HH:MM]`` entries from Central Brain ``log.md``.

    Returns ``(entries, window_label)`` where ``window_label`` is ``"24h"``
    when entries exist within the last ``hours`` hours, or ``"latest"`` when
    falling back to the most recent entries.
    """
    current_utc = now.astimezone(timezone.utc)
    cutoff_utc = current_utc - timedelta(hours=hours)

    parsed: list[tuple[datetime, dict[str, str]]] = []
    current_dt: datetime | None = None
    current_entry: dict[str, str] | None = None

    for raw_line in text.splitlines():
        match = _LOG_HEADING_RE.match(raw_line.strip())
        if match:
            date_part, time_part, title_part = match.groups()
            time_str = time_part or "00:00"
            try:
                naive = datetime.strptime(f"{date_part} {time_str}", "%Y-%m-%d %H:%M")
            except ValueError:
                current_dt = None
                current_entry = None
                continue
            entry_dt = naive.replace(tzinfo=tz).astimezone(timezone.utc)
            timestamp = f"{date_part} {time_part}" if time_part else date_part
            title = (title_part or "").strip(" -—|")
            current_dt = entry_dt
            current_entry = {
                "timestamp": timestamp,
                "title": title,
                "summary": "",
            }
            parsed.append((entry_dt, current_entry))
            continue

        if current_entry is not None and not current_entry["summary"]:
            stripped = raw_line.strip()
            if stripped and not stripped.startswith("#"):
                cleaned = stripped.lstrip("-*• ").strip()
                if cleaned:
                    current_entry["summary"] = cleaned

    parsed.sort(key=lambda item: item[0], reverse=True)
    recent = [
        entry
        for entry_dt, entry in parsed
        if cutoff_utc <= entry_dt <= current_utc + timedelta(minutes=5)
    ]
    if recent:
        return recent[:max_entries], f"{hours}h"
    return [entry for _, entry in parsed[:max_entries]], "latest"


def _read_decision_titles(
    decisions_dir: Path,
    *,
    now: datetime,
    hours: int = 168,
    max_items: int = 5,
) -> list[str]:
    if not decisions_dir.is_dir():
        return []
    cutoff_ts = (now.astimezone(timezone.utc) - timedelta(hours=hours)).timestamp()
    candidates: list[tuple[float, Path]] = []
    try:
        for path in decisions_dir.glob("*.md"):
            if not path.is_file():
                continue
            try:
                mtime = path.stat().st_mtime
            except OSError:
                continue
            candidates.append((mtime, path))
    except OSError:
        return []

    candidates.sort(key=lambda item: item[0], reverse=True)
    recent = [path for mtime, path in candidates if mtime >= cutoff_ts]
    selected = (recent or [path for _, path in candidates])[:max_items]

    titles: list[str] = []
    for path in selected:
        title = path.stem.replace("-", " ").replace("_", " ").strip()
        try:
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                stripped = line.strip()
                if stripped.startswith("# "):
                    heading = stripped[2:].strip()
                    if heading:
                        title = heading
                    break
        except OSError:
            pass
        if title:
            titles.append(title)
    return titles


def collect_central_brain(
    env: Mapping[str, str],
    *,
    now: datetime,
    tz: ZoneInfo,
    hours: int = 24,
    max_entries: int = 10,
    decision_hours: int = 168,
    max_decisions: int = 5,
) -> dict[str, Any]:
    window_label = f"{hours}h"
    raw_dir = env.get("CENTRAL_BRAIN_DIR", "").strip()
    if not raw_dir:
        return {
            "status": "unconfigured",
            "entries": [],
            "decisions": [],
            "window": window_label,
        }
    brain_dir = Path(raw_dir)
    if not brain_dir.is_dir():
        return {
            "status": "unavailable",
            "error": "CENTRAL_BRAIN_DIR not found",
            "entries": [],
            "decisions": [],
            "window": window_label,
        }

    pull_note: str | None = None
    if env.get("CENTRAL_BRAIN_AUTO_PULL", "").strip() == "1":
        try:
            proc = subprocess.run(
                ["git", "-C", str(brain_dir), "pull", "--ff-only"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=GIT_TIMEOUT,
                check=False,
            )
            if proc.returncode != 0:
                pull_note = f"git pull exited {proc.returncode}"
        except (OSError, subprocess.SubprocessError) as exc:
            pull_note = f"git pull failed ({type(exc).__name__})"

    entries: list[dict[str, str]] = []
    window = window_label
    log_path = brain_dir / "log.md"
    if log_path.is_file():
        try:
            entries, window = parse_brain_log(
                log_path.read_text(encoding="utf-8", errors="replace"),
                now=now,
                tz=tz,
                hours=hours,
                max_entries=max_entries,
            )
        except OSError as exc:
            return {
                "status": "error",
                "error": f"log.md read failed ({type(exc).__name__})",
                "entries": [],
                "decisions": [],
                "window": window_label,
            }

    decisions = _read_decision_titles(
        brain_dir / "wiki" / "decisions",
        now=now,
        hours=decision_hours,
        max_items=max_decisions,
    )
    result: dict[str, Any] = {
        "status": "ok",
        "entries": entries,
        "decisions": decisions,
        "window": window,
    }
    if pull_note:
        result["note"] = pull_note
    return result


def _is_deps_pr(item: Mapping[str, Any]) -> bool:
    title = str(item.get("title") or "").strip()
    if _DEPS_TITLE_RE.match(title):
        return True
    user = item.get("user")
    if isinstance(user, Mapping):
        login = str(user.get("login") or "").strip().lower()
        if login in _DEPS_BOTS:
            return True
    return False


def _repo_from_item(item: Mapping[str, Any]) -> str:
    repo_url = str(item.get("repository_url") or "")
    parts = [p for p in repo_url.split("/") if p]
    if len(parts) >= 2:
        return f"{parts[-2]}/{parts[-1]}"
    return ""


def _github_search(
    query: str,
    token: str,
    *,
    transport: Transport,
    timeout: int = HTTP_TIMEOUT,
) -> list[dict[str, Any]]:
    encoded = urllib.parse.urlencode(
        {"q": query, "sort": "updated", "order": "desc", "per_page": "20"}
    )
    url = f"https://api.github.com/search/issues?{encoded}"
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "demo-agent-briefing",
        },
        method="GET",
    )
    _, raw = transport(request, timeout)
    payload = json.loads(raw.decode("utf-8"))
    items = payload.get("items")
    return items if isinstance(items, list) else []


def collect_github_prs(
    env: Mapping[str, str],
    *,
    now: datetime | None = None,
    stale_days: int = STALE_PR_DAYS,
    transport: Transport = _default_transport,
    timeout: int = HTTP_TIMEOUT,
) -> dict[str, Any]:
    token = env.get("GITHUB_TOKEN", "").strip()
    if not token:
        return {
            "status": "unconfigured",
            "authored": [],
            "review_requested": [],
            "deps": [],
            "stale": [],
        }
    username = env.get("GITHUB_USERNAME", "").strip() or DEFAULT_GITHUB_USERNAME

    try:
        authored_raw = _github_search(
            f"is:pr is:open author:{username}",
            token,
            transport=transport,
            timeout=timeout,
        )
        review_raw = _github_search(
            f"is:pr is:open review-requested:{username}",
            token,
            transport=transport,
            timeout=timeout,
        )
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        return {
            "status": "error",
            "error": _safe_http_error("GitHub API", exc),
            "authored": [],
            "review_requested": [],
            "deps": [],
            "stale": [],
        }

    current_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    stale_cutoff = current_utc - timedelta(days=stale_days)

    authored: list[dict[str, Any]] = []
    review_requested: list[dict[str, Any]] = []
    deps: list[dict[str, Any]] = []
    stale: list[dict[str, Any]] = []
    seen_deps: set[str] = set()
    seen_stale: set[str] = set()

    def _summarize(item: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "repo": _repo_from_item(item),
            "number": item.get("number"),
            "title": str(item.get("title") or "").strip(),
            "updated_at": str(item.get("updated_at") or ""),
        }

    def _maybe_record_stale(summary: Mapping[str, Any], kind: str) -> None:
        updated_dt = _parse_iso_utc(str(summary.get("updated_at") or ""))
        if updated_dt is None or updated_dt >= stale_cutoff:
            return
        key = f"{summary['repo']}#{summary['number']}"
        if key in seen_stale:
            return
        seen_stale.add(key)
        age_days = max(stale_days, int((current_utc - updated_dt).total_seconds() // 86400))
        stale.append({**summary, "age_days": age_days, "kind": kind})

    for item in authored_raw:
        if not isinstance(item, Mapping):
            continue
        summary = _summarize(item)
        if _is_deps_pr(item):
            key = f"{summary['repo']}#{summary['number']}"
            if key not in seen_deps:
                seen_deps.add(key)
                deps.append(summary)
        else:
            authored.append(summary)
            _maybe_record_stale(summary, "open")

    for item in review_raw:
        if not isinstance(item, Mapping):
            continue
        summary = _summarize(item)
        if _is_deps_pr(item):
            key = f"{summary['repo']}#{summary['number']}"
            if key not in seen_deps:
                seen_deps.add(key)
                deps.append(summary)
        else:
            review_requested.append(summary)
            _maybe_record_stale(summary, "review")

    stale.sort(key=lambda pr: pr.get("age_days", 0), reverse=True)

    return {
        "status": "ok",
        "authored": authored,
        "review_requested": review_requested,
        "deps": deps,
        "stale": stale,
    }


_LINEAR_QUERY = """
query AgentBriefingIssues {
  viewer {
    assignedIssues(
      filter: { completedAt: { null: true }, canceledAt: { null: true } }
      first: 25
    ) {
      nodes {
        identifier
        title
        updatedAt
        state {
          name
          type
        }
      }
    }
  }
}
""".strip()


def _parse_iso_utc(raw: str) -> datetime | None:
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def collect_linear_issues(
    env: Mapping[str, str],
    *,
    now: datetime,
    transport: Transport = _default_transport,
    timeout: int = HTTP_TIMEOUT,
) -> dict[str, Any]:
    api_key = env.get("LINEAR_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "unconfigured",
            "active": [],
            "recent_updates": [],
        }

    body = json.dumps({"query": _LINEAR_QUERY}).encode("utf-8")
    request = urllib.request.Request(
        "https://api.linear.app/graphql",
        data=body,
        headers={
            "Authorization": api_key,
            "Content-Type": "application/json",
            "User-Agent": "demo-agent-briefing",
        },
        method="POST",
    )
    try:
        _, raw = transport(request, timeout)
        payload = json.loads(raw.decode("utf-8"))
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        return {
            "status": "error",
            "error": _safe_http_error("Linear API", exc),
            "active": [],
            "recent_updates": [],
        }

    if isinstance(payload, Mapping) and payload.get("errors"):
        return {
            "status": "error",
            "error": "Linear GraphQL returned errors",
            "active": [],
            "recent_updates": [],
        }

    nodes = (
        payload.get("data", {})
        .get("viewer", {})
        .get("assignedIssues", {})
        .get("nodes", [])
        if isinstance(payload, Mapping)
        else []
    )
    if not isinstance(nodes, list):
        nodes = []

    cutoff = now.astimezone(timezone.utc) - timedelta(hours=24)
    active: list[dict[str, str]] = []
    recent_updates: list[dict[str, str]] = []
    for node in nodes:
        if not isinstance(node, Mapping):
            continue
        state_obj = node.get("state")
        state_name = (
            str(state_obj.get("name") or "") if isinstance(state_obj, Mapping) else ""
        )
        item = {
            "identifier": str(node.get("identifier") or "").strip(),
            "title": str(node.get("title") or "").strip(),
            "state": state_name.strip(),
            "updated_at": str(node.get("updatedAt") or ""),
        }
        active.append(item)
        updated_dt = _parse_iso_utc(item["updated_at"])
        if updated_dt is not None and updated_dt >= cutoff:
            recent_updates.append(item)

    return {
        "status": "ok",
        "active": active,
        "recent_updates": recent_updates,
    }


def truncate_for_telegram(text: str, limit: int = TELEGRAM_MAX_CHARS) -> str:
    if len(text) <= limit:
        return text
    budget = max(0, limit - len(TRUNCATION_SUFFIX))
    cut = text[:budget]
    last_newline = cut.rfind("\n")
    if last_newline > budget // 2:
        cut = cut[:last_newline]
    return cut.rstrip() + TRUNCATION_SUFFIX


def _format_pr_lines(github: Mapping[str, Any], limit: int = 8) -> list[str]:
    status = github.get("status")
    if status == "unconfigured":
        return ["- GitHub: not configured"]
    if status != "ok":
        return [f"- GitHub: {github.get('error', 'unavailable')}"]

    lines: list[str] = []
    authored = github.get("authored") or []
    reviews = github.get("review_requested") or []
    deps = github.get("deps") or []

    for pr in reviews[:limit]:
        ref = f"{pr['repo']}#{pr['number']}" if pr.get("repo") else f"#{pr['number']}"
        lines.append(f"- [review] {ref}: {pr['title']}")
    for pr in authored[:limit]:
        ref = f"{pr['repo']}#{pr['number']}" if pr.get("repo") else f"#{pr['number']}"
        lines.append(f"- [open] {ref}: {pr['title']}")
    if deps:
        lines.append(f"- (+{len(deps)} automated dependency PRs)")
    if not lines:
        lines.append("- None")
    return lines


def _format_linear_lines(
    linear: Mapping[str, Any], *, prefer_recent: bool = False, limit: int = 10
) -> list[str]:
    status = linear.get("status")
    if status == "unconfigured":
        return ["- Linear: not configured"]
    if status != "ok":
        return [f"- Linear: {linear.get('error', 'unavailable')}"]

    items = (
        linear.get("recent_updates") or linear.get("active") or []
        if prefer_recent
        else linear.get("active") or []
    )
    if not items:
        return ["- None"]
    lines: list[str] = []
    for issue in items[:limit]:
        state = f" [{issue['state']}]" if issue.get("state") else ""
        lines.append(f"- {issue['identifier']}{state}: {issue['title']}")
    return lines


def _format_brain_lines(brain: Mapping[str, Any], limit: int = 8) -> list[str]:
    status = brain.get("status")
    if status == "unconfigured":
        return ["- Central Brain: not configured"]
    if status != "ok":
        return [f"- Central Brain: {brain.get('error', 'unavailable')}"]

    lines: list[str] = []
    entries = brain.get("entries") or []
    decisions = brain.get("decisions") or []

    for entry in entries[:limit]:
        label = entry.get("title") or entry.get("summary") or "(untitled)"
        if entry.get("title") and entry.get("summary"):
            label = f"{entry['title']} — {entry['summary']}"
        lines.append(f"- [{entry['timestamp']}] {label}")
    if decisions:
        lines.append("- Decisions: " + "; ".join(decisions[:5]))
    if not lines:
        lines.append("- No recent entries")
    return lines


def collect_disk_headroom(path: str = "/") -> dict[str, Any]:
    try:
        usage = shutil.disk_usage(path)
    except OSError as exc:
        return {"status": "error", "error": f"disk usage failed ({type(exc).__name__})"}
    if usage.total <= 0:
        return {"status": "error", "error": "disk usage unavailable"}
    free_gib = usage.free / (1024**3)
    used_pct = int(round((usage.used / usage.total) * 100))
    return {
        "status": "ok",
        "free_gib": round(free_gib, 1),
        "used_pct": used_pct,
        "summary": f"{free_gib:.1f} GiB free / {used_pct}% used",
    }


def _format_stale_pr_lines(github: Mapping[str, Any], limit: int = 5) -> list[str]:
    status = github.get("status")
    if status == "unconfigured":
        return ["- GitHub: not configured"]
    if status != "ok":
        return [f"- GitHub: {github.get('error', 'unavailable')}"]
    stale = github.get("stale") or []
    if not stale:
        return ["- None"]
    lines = [f"- {len(stale)} open PR(s) untouched for >{STALE_PR_DAYS}d:"]
    for pr in stale[:limit]:
        ref = f"{pr['repo']}#{pr['number']}" if pr.get("repo") else f"#{pr['number']}"
        age = pr.get("age_days", STALE_PR_DAYS)
        lines.append(f"- [{age}d] {ref}: {pr['title']}")
    return lines


def _format_disk_lines(disk: Mapping[str, Any] | None) -> list[str]:
    if not disk or disk.get("status") != "ok":
        err = (disk or {}).get("error", "unavailable")
        return [f"- Root disk: {err}"]
    return [f"- Root disk (/): {disk['summary']}"]


def _calendar_window(
    slot: str, now: datetime, tz: ZoneInfo
) -> tuple[datetime, datetime]:
    local_now = now.astimezone(tz)
    start_today = local_now.replace(hour=0, minute=0, second=0, microsecond=0)
    if slot == "evening":
        start = start_today + timedelta(days=1)
        end = start.replace(hour=23, minute=59, second=59)
        return start, end
    if slot == "weekly":
        end = (start_today + timedelta(days=3)).replace(hour=23, minute=59, second=59)
        return start_today, end
    end_today = start_today.replace(hour=23, minute=59, second=59)
    return start_today, end_today


def _format_event_start(
    start_obj: Mapping[str, Any], *, tz: ZoneInfo, include_date: bool
) -> str:
    raw_dt = str(start_obj.get("dateTime") or "").strip()
    if raw_dt:
        parsed = _parse_iso_utc(raw_dt)
        if parsed is not None:
            local_dt = parsed.astimezone(tz)
            return local_dt.strftime("%Y-%m-%d %H:%M" if include_date else "%H:%M")
        return raw_dt
    raw_date = str(start_obj.get("date") or "").strip()
    if raw_date:
        return f"{raw_date} all-day" if include_date else "all-day"
    return "TBD"


def collect_google_calendar(
    env: Mapping[str, str],
    *,
    slot: str,
    now: datetime,
    tz: ZoneInfo,
    transport: Transport = _default_transport,
    timeout: int = HTTP_TIMEOUT,
) -> dict[str, Any]:
    client_id = env.get("GOOGLE_CLIENT_ID", "").strip()
    client_secret = env.get("GOOGLE_CLIENT_SECRET", "").strip()
    refresh_token = env.get("GOOGLE_REFRESH_TOKEN", "").strip()
    if not (client_id and client_secret and refresh_token):
        return {"status": "unconfigured", "events": []}

    token_body = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }
    ).encode("utf-8")
    token_req = urllib.request.Request(
        "https://oauth2.googleapis.com/token",
        data=token_body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "demo-agent-briefing",
        },
        method="POST",
    )
    try:
        token_status, token_raw = transport(token_req, timeout)
        if token_status < 200 or token_status >= 300:
            return {
                "status": "error",
                "error": f"Google OAuth HTTP {token_status}",
                "events": [],
            }
        token_payload = json.loads(token_raw.decode("utf-8"))
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        return {
            "status": "error",
            "error": _safe_http_error("Google OAuth", exc),
            "events": [],
        }

    access_token = (
        str(token_payload.get("access_token") or "").strip()
        if isinstance(token_payload, Mapping)
        else ""
    )
    if not access_token:
        return {
            "status": "error",
            "error": "Google OAuth missing access_token",
            "events": [],
        }

    calendar_id = env.get("GOOGLE_CALENDAR_ID", "").strip() or "primary"
    time_min, time_max = _calendar_window(slot, now, tz)
    params = urllib.parse.urlencode(
        {
            "singleEvents": "true",
            "orderBy": "startTime",
            "timeMin": time_min.isoformat(),
            "timeMax": time_max.isoformat(),
            "maxResults": "15",
        }
    )
    encoded_cal = urllib.parse.quote(calendar_id, safe="")
    events_req = urllib.request.Request(
        f"https://www.googleapis.com/calendar/v3/calendars/{encoded_cal}/events?{params}",
        headers={
            "Authorization": f"Bearer {access_token}",
            "User-Agent": "demo-agent-briefing",
        },
        method="GET",
    )
    try:
        ev_status, ev_raw = transport(events_req, timeout)
        if ev_status < 200 or ev_status >= 300:
            return {
                "status": "error",
                "error": f"Google Calendar API HTTP {ev_status}",
                "events": [],
            }
        ev_payload = json.loads(ev_raw.decode("utf-8"))
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        return {
            "status": "error",
            "error": _safe_http_error("Google Calendar API", exc),
            "events": [],
        }

    items = ev_payload.get("items") if isinstance(ev_payload, Mapping) else []
    if not isinstance(items, list):
        items = []

    include_date = slot == "weekly"
    events: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        if item.get("status") == "cancelled":
            continue
        start_obj = item.get("start")
        start_label = (
            _format_event_start(start_obj, tz=tz, include_date=include_date)
            if isinstance(start_obj, Mapping)
            else "TBD"
        )
        summary = str(item.get("summary") or "(no title)").strip() or "(no title)"
        events.append({"start": start_label, "summary": summary})

    return {"status": "ok", "events": events}


def _format_calendar_lines(
    calendar: Mapping[str, Any] | None, *, limit: int = 8
) -> list[str] | None:
    if not calendar or calendar.get("status") == "unconfigured":
        return None
    if calendar.get("status") != "ok":
        return [f"- Calendar: {calendar.get('error', 'unavailable')}"]
    events = calendar.get("events") or []
    if not events:
        return ["- None"]
    return [f"- {ev['start']} {ev['summary']}" for ev in events[:limit]]


def _collect_weekly_telemetry(env: Mapping[str, str]) -> list[str] | None:
    raw_path = env.get("BRIEFING_TELEMETRY_PATH", "").strip()
    if not raw_path:
        return None
    repo_root = Path(__file__).resolve().parents[2]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))
    try:
        from evals.telemetry import summarize_weekly_telemetry
    except ImportError:
        return None
    return summarize_weekly_telemetry(raw_path)


def format_briefing(
    *,
    slot: str,
    date_str: str,
    tz_name: str,
    brain: Mapping[str, Any],
    github: Mapping[str, Any],
    linear: Mapping[str, Any],
    disk: Mapping[str, Any] | None = None,
    telemetry_lines: Sequence[str] | None = None,
    calendar: Mapping[str, Any] | None = None,
) -> str:
    sections: list[str] = []
    cal_lines = _format_calendar_lines(calendar)
    if slot == "weekly":
        sections.append(f"Weekly Digest ({date_str} {tz_name})")
        if cal_lines is not None:
            sections.append("Calendar (Next 3 Days)\n" + "\n".join(cal_lines))
        sections.append(
            "Central Brain Rollup (7d)\n"
            + "\n".join(_format_brain_lines(brain, limit=12))
        )
        sections.append(
            f"Stale PRs (>{STALE_PR_DAYS}d)\n"
            + "\n".join(_format_stale_pr_lines(github, limit=5))
        )
        sections.append(
            "Open PRs & Active Linear Issues\n"
            + "\n".join(_format_pr_lines(github, limit=6) + _format_linear_lines(linear, limit=6))
        )
        sections.append("Disk Headroom\n" + "\n".join(_format_disk_lines(disk)))
        if telemetry_lines:
            sections.append("Telemetry & Drift\n" + "\n".join(telemetry_lines))
    elif slot == "evening":
        sections.append(f"Daily Terminal & Brain Summary ({date_str} {tz_name})")
        sections.append(
            "What Happened in Central Brain (24h)\n"
            + "\n".join(_format_brain_lines(brain))
        )
        if cal_lines is not None:
            sections.append("Calendar (Tomorrow Morning)\n" + "\n".join(cal_lines))
        carry_over = _format_pr_lines(github) + _format_linear_lines(
            linear, prefer_recent=True
        )
        sections.append(
            "Open PRs & Linear Carry-Over for Tomorrow Morning\n"
            + "\n".join(carry_over)
        )
    else:
        sections.append(f"Morning Action List ({date_str} {tz_name})")
        if cal_lines is not None:
            sections.append("Calendar (Today)\n" + "\n".join(cal_lines))
        sections.append("Open PRs & Reviews\n" + "\n".join(_format_pr_lines(github)))
        sections.append(
            "Active Linear Issues\n" + "\n".join(_format_linear_lines(linear))
        )
        sections.append(
            "Latest Central Brain Decisions & Handoffs\n"
            + "\n".join(_format_brain_lines(brain))
        )

    return truncate_for_telegram("\n\n".join(sections))


def _resolve_llm_provider(env: Mapping[str, str]) -> tuple[str, str, str] | None:
    if env.get("BRIEFING_LLM_ENABLED", "").strip() == "0":
        return None
    override_model = env.get("BRIEFING_LLM_MODEL", "").strip()
    for env_key, provider in (
        ("OPENROUTER_API_KEY", "openrouter"),
        ("ANTHROPIC_API_KEY", "anthropic"),
        ("OPENAI_API_KEY", "openai"),
    ):
        api_key = env.get(env_key, "").strip()
        if api_key:
            model = override_model or LLM_DEFAULT_MODELS[provider]
            return provider, api_key, model
    return None


def _build_llm_request(
    provider: str, api_key: str, model: str, raw_text: str, slot: str
) -> urllib.request.Request:
    system_prompt = (
        "Compress this operational briefing into a crisp, scannable 10-second "
        "mobile Telegram digest. Preserve exact PR numbers, dates, issue IDs, "
        "counts, and facts. Never invent data or drop critical warnings. "
        "Keep plain text / light markdown under 3800 characters."
    )
    user_prompt = f"Slot: {slot}\n\n{raw_text}"
    if provider == "anthropic":
        body = json.dumps(
            {
                "model": model,
                "max_tokens": 1200,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            }
        ).encode("utf-8")
        return urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=body,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
                "User-Agent": "demo-agent-briefing",
            },
            method="POST",
        )

    url = (
        "https://openrouter.ai/api/v1/chat/completions"
        if provider == "openrouter"
        else "https://api.openai.com/api/v1/chat/completions"
    )
    body = json.dumps(
        {
            "model": model,
            "max_tokens": 1200,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
    ).encode("utf-8")
    return urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "demo-agent-briefing",
        },
        method="POST",
    )


def _extract_llm_text(provider: str, payload: Any) -> str:
    if not isinstance(payload, Mapping):
        return ""
    if provider == "anthropic":
        blocks = payload.get("content")
        if not isinstance(blocks, list):
            return ""
        parts = [
            str(block.get("text") or "")
            for block in blocks
            if isinstance(block, Mapping) and block.get("type") == "text"
        ]
        return "".join(parts).strip()
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return ""
    first = choices[0]
    if not isinstance(first, Mapping):
        return ""
    message = first.get("message")
    if not isinstance(message, Mapping):
        return ""
    content = message.get("content")
    return content.strip() if isinstance(content, str) else ""


def synthesize_with_llm(
    raw_text: str,
    slot: str,
    *,
    env: Mapping[str, str] | None = None,
    transport: Transport = _default_transport,
    timeout: int = LLM_TIMEOUT,
) -> tuple[str, bool]:
    """Optionally compress raw_text via 1 bounded LLM call with strict fallback.

    Returns ``(final_text, used_llm)``. On any missing key, HTTP/network error,
    timeout, or empty/malformed payload, returns ``(truncate_for_telegram(raw_text), False)``
    without leaking credentials or URLs.
    """
    fallback = truncate_for_telegram(raw_text)
    source = os.environ if env is None else env
    resolved = _resolve_llm_provider(source)
    if resolved is None:
        return fallback, False
    provider, api_key, model = resolved
    request = _build_llm_request(provider, api_key, model, raw_text, slot)
    try:
        status, raw = transport(request, timeout)
        if status < 200 or status >= 300:
            return fallback, False
        payload = json.loads(raw.decode("utf-8"))
        synthesized = _extract_llm_text(provider, payload)
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
    ) as exc:
        _ = _safe_http_error("LLM API", exc)
        return fallback, False
    if not synthesized:
        return fallback, False
    return truncate_for_telegram(synthesized), True


def send_telegram_message(
    text: str,
    env: Mapping[str, str],
    *,
    transport: Transport = _default_transport,
    timeout: int = HTTP_TIMEOUT,
) -> tuple[bool, str | None]:
    token = env.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        return False, "missing TELEGRAM_BOT_TOKEN"
    chat_id = _resolve_chat_id(env)
    if not chat_id:
        return False, "missing TELEGRAM_CHAT_ID or numeric TELEGRAM_ALLOWED_USERS"

    payload = json.dumps({"chat_id": chat_id, "text": text}).encode("utf-8")
    request = urllib.request.Request(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "demo-agent-briefing"},
        method="POST",
    )
    try:
        status, _ = transport(request, timeout)
    except (
        urllib.error.HTTPError,
        urllib.error.URLError,
        TimeoutError,
        OSError,
    ) as exc:
        return False, _safe_http_error("Telegram API", exc)
    if status < 200 or status >= 300:
        return False, f"Telegram API HTTP {status}"
    return True, None


def _record_briefing_telemetry(
    env: Mapping[str, str],
    *,
    slot: str,
    latency_ms: float,
    ok: bool,
    fallback_used: bool,
    char_count: int,
    error_count: int,
    error: str | None,
) -> None:
    raw_path = env.get("BRIEFING_TELEMETRY_PATH", "").strip()
    if not raw_path:
        return
    try:
        repo_root = Path(__file__).resolve().parents[2]
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        from evals.telemetry import record_event

        record_event(
            Path(raw_path),
            lane="prod",
            slot=slot,
            passed=ok,
            latency_ms=latency_ms,
            fallback=fallback_used,
            error=error,
            char_count=char_count,
            error_count=error_count,
        )
    except Exception:
        # Telemetry must never break briefing delivery or leak secrets.
        return


def run_briefing(
    *,
    slot: str | None = None,
    date_str: str | None = None,
    tz_name: str | None = None,
    dry_run: bool = False,
    env: Mapping[str, str] | None = None,
    now: datetime | None = None,
    transport: Transport = _default_transport,
) -> dict[str, Any]:
    started = time.monotonic()
    source = os.environ if env is None else env
    resolved_slot = (
        (slot or source.get("BRIEFING_SLOT") or DEFAULT_SLOT).strip().lower()
    )
    if resolved_slot not in VALID_SLOTS:
        resolved_slot = DEFAULT_SLOT

    resolved_tz_name, tz_info = _resolve_tz(tz_name or source.get("BRIEFING_TZ"))
    current_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    resolved_date = (
        (date_str or source.get("BRIEFING_DATE") or "").strip()
        or current_now.astimezone(tz_info).strftime("%Y-%m-%d")
    )

    is_weekly = resolved_slot == "weekly"
    brain = collect_central_brain(
        source,
        now=current_now,
        tz=tz_info,
        hours=168 if is_weekly else 24,
        max_entries=20 if is_weekly else 10,
        decision_hours=168,
        max_decisions=10 if is_weekly else 5,
    )
    github = collect_github_prs(source, now=current_now, transport=transport)
    linear = collect_linear_issues(source, now=current_now, transport=transport)
    calendar = collect_google_calendar(
        source, slot=resolved_slot, now=current_now, tz=tz_info, transport=transport
    )
    disk = collect_disk_headroom("/") if is_weekly else None
    telemetry_lines = _collect_weekly_telemetry(source) if is_weekly else None

    raw_message = format_briefing(
        slot=resolved_slot,
        date_str=resolved_date,
        tz_name=resolved_tz_name,
        brain=brain,
        github=github,
        linear=linear,
        disk=disk,
        telemetry_lines=telemetry_lines,
        calendar=calendar,
    )
    llm_requested = _resolve_llm_provider(source) is not None
    message, llm_used = synthesize_with_llm(
        raw_message, resolved_slot, env=source, transport=transport
    )

    if dry_run:
        return {
            "status": "dry_run",
            "slot": resolved_slot,
            "date": resolved_date,
            "tz": resolved_tz_name,
            "llm_synthesized": llm_used,
            "text": message,
        }

    ok, error = send_telegram_message(message, source, transport=transport)
    collector_errors = sum(
        1
        for section in (brain, github, linear, calendar, disk)
        if isinstance(section, Mapping) and section.get("status") == "error"
    )
    total_errors = collector_errors + (0 if ok else 1)
    _record_briefing_telemetry(
        source,
        slot=resolved_slot,
        latency_ms=(time.monotonic() - started) * 1000.0,
        ok=ok,
        fallback_used=llm_requested and not llm_used,
        char_count=len(message),
        error_count=total_errors,
        error=error,
    )
    result: dict[str, Any] = {
        "status": "sent" if ok else "error",
        "slot": resolved_slot,
        "date": resolved_date,
        "tz": resolved_tz_name,
        "llm_synthesized": llm_used,
        "text": message,
    }
    if error:
        result["error"] = error
    return result


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Reference Agent scheduled briefing.")
    parser.add_argument("--slot", choices=VALID_SLOTS, default=None)
    parser.add_argument("--date", dest="date_str", default=None)
    parser.add_argument("--tz", dest="tz_name", default=None)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    result = run_briefing(
        slot=args.slot,
        date_str=args.date_str,
        tz_name=args.tz_name,
        dry_run=args.dry_run,
    )
    if args.dry_run:
        print(result["text"])
        return 0
    if result["status"] != "sent":
        print(
            json.dumps(
                {
                    "status": result["status"],
                    "slot": result["slot"],
                    "date": result["date"],
                    "error": result.get("error", "delivery failed"),
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
