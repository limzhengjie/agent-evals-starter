"""Stdlib-only reference webhook server for scheduled briefing triggers."""

from __future__ import annotations

import hmac
import json
import os
import shlex
import subprocess
import tempfile
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


BRIEFING_SLOTS = ("morning", "evening", "weekly")
DEFAULT_BRIEFING_TZ = "America/New_York"
BRIEFING_STATE_FILENAME = "briefing_state.json"
MAX_BRIEFING_BODY_BYTES = 16384

_BRIEFING_LOCK = threading.Lock()


def _header_value(headers: Mapping[str, str], name: str) -> str:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value.strip()
    return ""


def _extract_briefing_secret(headers: Mapping[str, str]) -> str:
    direct = _header_value(headers, "X-Briefing-Secret")
    if direct:
        return direct
    auth = _header_value(headers, "Authorization")
    if auth:
        parts = auth.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1].strip()
    return ""


def _load_briefing_state(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"last_tz": None, "triggered": {}}
    if not isinstance(raw, dict):
        return {"last_tz": None, "triggered": {}}
    last_tz = raw.get("last_tz")
    if not isinstance(last_tz, str) or not last_tz.strip():
        last_tz = None
    triggered_raw = raw.get("triggered")
    triggered: dict[str, Any] = {}
    if isinstance(triggered_raw, dict):
        triggered = {str(k): v for k, v in triggered_raw.items()}
    elif isinstance(triggered_raw, list):
        triggered = {str(k): True for k in triggered_raw}
    return {"last_tz": last_tz, "triggered": triggered}


def _write_briefing_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _default_briefing_trigger(
    *,
    slot: str,
    date: str,
    tz: str,
    env: Mapping[str, str],
) -> None:
    command = env.get("BRIEFING_TRIGGER_CMD", "").strip()
    if not command:
        return
    argv = shlex.split(command)
    if not argv:
        return
    child_env = dict(env)
    child_env["BRIEFING_SLOT"] = slot
    child_env["BRIEFING_DATE"] = date
    child_env["BRIEFING_TZ"] = tz
    subprocess.Popen(argv, shell=False, env=child_env)


def handle_briefing_webhook(
    headers: Mapping[str, str],
    raw_body: bytes | str,
    *,
    state_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    now: datetime | None = None,
    trigger: Callable[..., Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Validate, deduplicate, and trigger a scheduled briefing webhook."""
    source = os.environ if env is None else env
    expected_secret = source.get("BRIEFING_WEBHOOK_SECRET", "").strip()
    if not expected_secret:
        return 404, {"error": "not_found"}

    provided_secret = _extract_briefing_secret(headers)
    if not provided_secret or not hmac.compare_digest(
        provided_secret.encode("utf-8"), expected_secret.encode("utf-8")
    ):
        return 401, {"error": "unauthorized"}

    try:
        text = raw_body.decode("utf-8") if isinstance(raw_body, bytes) else raw_body
        payload = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return 400, {"error": "invalid_json"}
    if not isinstance(payload, dict):
        return 400, {"error": "invalid_json"}

    slot = payload.get("slot")
    if not isinstance(slot, str) or slot not in BRIEFING_SLOTS:
        return 400, {"error": "invalid_slot"}

    requested_tz: str | None = None
    raw_tz = payload.get("tz")
    if raw_tz is not None:
        if not isinstance(raw_tz, str):
            return 400, {"error": "invalid_tz"}
        stripped_tz = raw_tz.strip()
        if stripped_tz:
            try:
                ZoneInfo(stripped_tz)
            except (ZoneInfoNotFoundError, KeyError, ValueError):
                return 400, {"error": "invalid_tz"}
            requested_tz = stripped_tz

    if state_dir is None:
        state_dir = Path(source.get("AGENT_STATE_DIR", "/tmp/agent-state"))
    state_path = state_dir / BRIEFING_STATE_FILENAME

    current_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    with _BRIEFING_LOCK:
        state = _load_briefing_state(state_path)
        tz_name = requested_tz
        if tz_name is None and state["last_tz"]:
            try:
                ZoneInfo(state["last_tz"])
                tz_name = state["last_tz"]
            except (ZoneInfoNotFoundError, KeyError, ValueError):
                tz_name = None
        if tz_name is None:
            tz_name = DEFAULT_BRIEFING_TZ

        date_str = current_now.astimezone(ZoneInfo(tz_name)).strftime("%Y-%m-%d")
        dedup_key = f"{date_str}:{slot}"

        if dedup_key in state["triggered"]:
            return 200, {
                "status": "duplicate",
                "slot": slot,
                "date": date_str,
                "tz": tz_name,
            }

        state["last_tz"] = tz_name
        state["triggered"][dedup_key] = current_now.isoformat()
        _write_briefing_state(state_path, state)

    if trigger is not None:
        trigger(slot=slot, date=date_str, tz=tz_name)
    else:
        _default_briefing_trigger(slot=slot, date=date_str, tz=tz_name, env=source)

    return 200, {
        "status": "triggered",
        "slot": slot,
        "date": date_str,
        "tz": tz_name,
    }


class _HealthHandler(BaseHTTPRequestHandler):
    profile: Path

    def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self._send_bytes(status, body, "application/json")

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok"})
            return
        self.send_error(404)

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path == "/webhook/briefing":
            if not os.environ.get("BRIEFING_WEBHOOK_SECRET", "").strip():
                self.send_error(404)
                return
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            if content_length < 0 or content_length > MAX_BRIEFING_BODY_BYTES:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            raw_body = self.rfile.read(content_length) if content_length else b""
            status, response = handle_briefing_webhook(
                self.headers,
                raw_body,
                state_dir=self.profile / "state",
                env=os.environ,
            )
            self._send_json(status, response)
            return
        self.send_error(404)

    def log_message(self, format: str, *args: object) -> None:
        return


def serve(profile: Path, port: int) -> None:
    handler = type("AgentWebhookHandler", (_HealthHandler,), {"profile": profile})
    server = ThreadingHTTPServer(("0.0.0.0", port), handler)
    server.serve_forever()
