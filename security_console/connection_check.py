"""Live health of every service, scanner and saved connection.

The page asks for one check at a time, so a slow service never holds back
the others. Answers carry short texts only: no token, no raw error.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from flask import Flask, Response, g, jsonify

from security_console import ci_api_tokens, db, dispatch
from security_console.authz import can_manage_connections, can_setup_sonar
from security_console.runtime import (
    CHECKOV_IMAGE,
    SEMGREP_IMAGE,
    SONAR_IMAGE,
    TRIVY_IMAGE,
)
from security_console.tool_results import normalize_tool_results

Reply = Response | tuple[Response, int]
Check = dict[str, Any]

_TOOL_IMAGES = {
    "semgrep": SEMGREP_IMAGE,
    "checkov": CHECKOV_IMAGE,
    "trivy": TRIVY_IMAGE,
    "sonar": SONAR_IMAGE,
}
_WINDOW_DAYS = 30
_SOON_DAYS = 14
_IMAGES_KEEP = 30.0
_IMAGES_LOCK = threading.Lock()
_images: tuple[set[str], str] | None = None
_images_at = 0.0


def install_connection_check(app: Flask) -> None:
    @app.get("/api/connection-check/<name>")
    def connection_check(name: str) -> Reply:
        user = getattr(g, "user", None)
        if not isinstance(user, dict) or not (
            can_setup_sonar(user) or can_manage_connections(user)
        ):
            return jsonify({"error": "You do not have permission."}), 403
        check = _CHECKS.get(name)
        if check is None:
            return jsonify({"error": "Not found."}), 404
        started = time.monotonic()
        try:
            result = check()
        except psycopg.Error:
            app.logger.error("connection check %s: database unavailable", name)
            result = _state("bad", "The console database does not answer.")
        except Exception:  # noqa: BLE001 - the page must show a state, not a 500
            app.logger.exception("connection check %s failed", name)
            result = _state("bad", "The check could not run. See the console log.")
        result["ms"] = int((time.monotonic() - started) * 1000)
        result["checked_at"] = datetime.now(UTC).isoformat()
        return jsonify(result)


def _state(state: str, detail: str, **facts: Any) -> Check:
    return {"state": state, "detail": detail, **facts}


def _database() -> Check:
    return _state("ok", "The database answers.", version=db.server_version())


def _scanner() -> Check:
    """Reach the scanner, prove its token, and prove that it reaches Docker."""

    if not dispatch.scanner_url():
        return _state("off", "Scans run inside the console. No scanner service is set.")
    try:
        with urllib.request.urlopen(
            dispatch.scanner_url() + "/health", timeout=6
        ) as response:
            response.read(200)
    except (urllib.error.URLError, TimeoutError, OSError):
        return _state("bad", "The scanner service does not answer.")
    images, problem = _scanner_images()
    if problem:
        return _state("bad", problem)
    return _state("ok", "The scanner answers and reaches Docker.", images=len(images))


def _scanner_images() -> tuple[set[str], str]:
    """Share one answer between the cards.

    The list takes the scanner several seconds, and the page asks for five
    checks at once. Five lists at the same time ran into the time limit.
    """

    global _images_at, _images
    with _IMAGES_LOCK:
        if _images is None or time.monotonic() - _images_at > _IMAGES_KEEP:
            _images = _read_scanner_images()
            _images_at = time.monotonic()
            if _images[1]:
                # A failure serves only the checks that already wait for it.
                _images_at -= _IMAGES_KEEP - 3
        return _images


def _read_scanner_images() -> tuple[set[str], str]:
    request = urllib.request.Request(
        dispatch.scanner_url() + "/v1/images",
        headers={
            "Authorization": "Bearer " + dispatch.scanner_token(),
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            return set(), "The scanner refused the shared token."
        return set(), "The scanner answers, but it cannot reach Docker."
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return set(), "The scanner service does not answer."
    rows = payload if isinstance(payload, list) else []
    return {str(row.get("ref") or "") for row in rows if isinstance(row, dict)}, ""


def _tool(tool: str) -> Check:
    """Judge one scanner by its image and by how its latest runs ended."""

    since = datetime.now(UTC) - timedelta(days=_WINDOW_DAYS)
    runs: list[tuple[datetime, dict[str, Any]]] = []
    for scan in db.recent_tool_results():
        at = scan.get("finished_at") or scan["created_at"]
        if at < since:
            continue
        for row in normalize_tool_results(
            [str(name) for name in scan.get("tools") or []],
            scan.get("tool_results"),
            str(scan.get("error") or ""),
            None,
            str(scan.get("status") or ""),
        ):
            if row.get("tool") == tool and row.get("status") in {"ok", "failed"}:
                runs.append((at, row))
    runs.sort(key=lambda item: item[0], reverse=True)
    failed = [item for item in runs if item[1]["status"] == "failed"]
    good = [item for item in runs if item[1]["status"] == "ok"]
    image = _TOOL_IMAGES[tool]
    facts: dict[str, Any] = {
        "image": image,
        "image_ready": None,
        "runs": len(runs),
        "failed": len(failed),
        "days": _WINDOW_DAYS,
        "last_ok_at": good[0][0].isoformat() if good else "",
        "last_failed_at": failed[0][0].isoformat() if failed else "",
        "last_error": str(failed[0][1].get("error") or "")[:300] if failed else "",
    }
    if dispatch.scanner_url():
        images, problem = _scanner_images()
        if problem:
            return _state("bad", problem, **facts)
        # The scanner lists its newest 100 images, so a full list proves nothing.
        if image in images or len(images) < 100:
            facts["image_ready"] = image in images
    if runs and runs[0][1]["status"] == "failed":
        return _state("warn", "The newest run failed.", **facts)
    if facts["image_ready"] is False:
        return _state(
            "warn",
            "The scanner image is not on the server. The next scan downloads it.",
            **facts,
        )
    if not runs:
        return _state("idle", f"No run in the last {_WINDOW_DAYS} days.", **facts)
    return _state("ok", "The newest run finished.", **facts)


def _sonarqube() -> Check:
    """Ask the server for its status, then check the saved scanner token."""

    from security_console import sonar_setup

    client = sonar_setup._Client(sonar_setup._base_url(), sonar_setup._urllib_exchange)
    try:
        status, payload = client.call("GET", "/api/system/status")
    except (sonar_setup.SetupDown, OSError):
        return _state("bad", "SonarQube does not answer.")
    server = str(payload.get("status") or "")
    facts: dict[str, Any] = {"version": str(payload.get("version") or "")}
    if status != 200 or server != "UP":
        return _state("warn", "SonarQube answers but is not ready yet.", **facts)
    token = sonar_setup._read_secret(sonar_setup._token_path())
    if not token:
        return _state("warn", "SonarQube is up, but no token is saved.", **facts)
    try:
        valid = sonar_setup._token_valid(client, token)
    except (sonar_setup.SetupDown, OSError):
        return _state("bad", "SonarQube stopped answering during the check.", **facts)
    if not valid:
        return _state("bad", "SonarQube is up, but it refuses the token.", **facts)
    return _state("ok", "SonarQube is up and accepts the scanner token.", **facts)


def _ci_tokens() -> Check:
    rows = ci_api_tokens.list_tokens()
    active = [row for row in rows if row["status"] == "active"]
    edge = datetime.now(UTC) + timedelta(days=_SOON_DAYS)
    soon = [
        row["name"] for row in active if row["expires_at"] and row["expires_at"] <= edge
    ]
    used = [row["last_used_at"] for row in active if row["last_used_at"]]
    facts = {
        "active": len(active),
        "soon": soon,
        "last_used_at": max(used).isoformat() if used else "",
    }
    if not active:
        return _state("idle", "No active token, so pipelines stay out.", **facts)
    if soon:
        return _state("warn", f"Some tokens expire within {_SOON_DAYS} days.", **facts)
    return _state("ok", "Pipelines can reach the console.", **facts)


_CHECKS: dict[str, Callable[[], Check]] = {
    "database": _database,
    "scanner": _scanner,
    "sonarqube": _sonarqube,
    "semgrep": lambda: _tool("semgrep"),
    "checkov": lambda: _tool("checkov"),
    "trivy": lambda: _tool("trivy"),
    "sonar": lambda: _tool("sonar"),
    "ci-tokens": _ci_tokens,
}
