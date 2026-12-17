#!/usr/bin/env python3
import json
import os
import sys
import threading
import uuid
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_urlsafe
from typing import Any

import psycopg
from flask import Flask, Response, g, jsonify, make_response, render_template, request

from security_console import db
from security_console.access import (
    can_scan_project,
    can_start_scan,
    find_reusable_scan,
    present_scan,
    project_key,
    recent_per_project,
)
from security_console.auth import (
    ConfigError,
    client_ip,
    cookie_flags,
    install_auth,
    prepare_auth,
    validate_runtime_config,
)
from security_console.dispatch import (
    dispatch_images,
    dispatch_scan,
    poll_remote_job,
    probe_remote_job,
    scanner_token,
    scanner_url,
)
from security_console.guest import (
    COOKIE as GUEST_COOKIE,
)
from security_console.guest import (
    COOKIE_DAYS as GUEST_COOKIE_DAYS,
)
from security_console.guest import (
    HOURLY_LIMIT as GUEST_HOURLY_LIMIT,
)
from security_console.guest import (
    expired as guest_expired,
)
from security_console.guest import (
    parse_guest_scan,
    present_guest_scan,
)
from security_console.guest import (
    recent_count as guest_recent_count,
)
from security_console.guest import (
    session_key as guest_session_key,
)
from security_console.images import valid_image_ref
from security_console.integrations import ca_for, credentials_for
from security_console.queue import (
    QUEUE_CAP,
    attach_queue_position,
    bind_store,
    outage_attempts,
    requeue_after_outage,
    should_requeue_outage,
    start_dispatcher,
)
from security_console.repos import normalize_commit_sha, valid_repo
from security_console.schedules import (
    bind_schedule_store,
    start_schedule_ticker,
)
from security_console.sonar_proxy import install_sonar_proxy
from security_console.sonar_setup import read_public_status, run_setup

View = Response | tuple[Response, int]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024
# Pick up docker-cp / bind-mount template edits without a full image rebuild.
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.jinja_env.auto_reload = True
DATA = Path(os.environ.get("DATA_DIR", "/data"))
RESTART_ERROR = "The console restarted during the scan."
WORKER_GONE_ERROR = "The scanner no longer has this scan."
# Bump when the console shell HTML/JS must replace an open tab (SPA).
SHELL_BUILD = "2026-11-25-ci-reports"

lock = threading.Lock()
scans: dict[str, dict[str, Any]] = {}
guest_secrets: dict[str, dict[str, str]] = {}


def utcnow() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def load_state() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    scan_dir = DATA / "scans"
    scan_dir.mkdir(parents=True, exist_ok=True)
    _migrate_scan_files(scan_dir)
    try:
        # Keep running rows; resume_running_scans() reattaches after boot.
        for item in db.list_scan_rows():
            if guest_expired(item):
                db.delete_scan_row(str(item["id"]))
                (scan_dir / f"{item['id']}.json").unlink(missing_ok=True)
                continue
            scans[str(item["id"])] = item
    except psycopg.Error:
        app.logger.exception("scan table unavailable; falling back to files")
        for path in scan_dir.glob("*.json"):
            try:
                item = json.loads(path.read_text())
            except json.JSONDecodeError:
                continue
            if guest_expired(item):
                path.unlink(missing_ok=True)
                continue
            # File-only mode has no worker to reattach; fail in-flight rows.
            if item.get("status") == "running":
                item["status"] = "failed"
                item["error"] = RESTART_ERROR
                item["phase"] = ""
                item["finished_at"] = item.get("finished_at") or utcnow()
                path.write_text(json.dumps(item, ensure_ascii=False))
            scans[item["id"]] = item


def _migrate_scan_files(scan_dir: Path) -> None:
    """Copy JSON scan files into Postgres when the row is missing."""

    for path in scan_dir.glob("*.json"):
        try:
            item = json.loads(path.read_text())
        except json.JSONDecodeError:
            continue
        scan_id = str(item.get("id") or "")
        if not scan_id:
            continue
        if guest_expired(item):
            path.unlink(missing_ok=True)
            continue
        # Leave running rows for resume_running_scans when Postgres is available.
        try:
            if db.get_scan_row(scan_id) is None:
                db.upsert_scan(item)
        except psycopg.Error:
            app.logger.exception("could not migrate scan %s", scan_id)
            return


def _apply_scan_outcome(scan_id: str, outcome: dict[str, Any]) -> None:
    """Write a finished worker outcome onto the in-memory + DB scan row."""

    with lock:
        current = scans.get(scan_id)
        if current is None or current.get("status") != "running":
            return
        current["findings"] = outcome.get("findings") or current.get("findings") or []
        current["tool_results"] = (
            outcome.get("tool_results") or current.get("tool_results") or []
        )
        if outcome.get("sonar") is not None:
            current["sonar"] = outcome.get("sonar")
        current["status"] = outcome.get("status") or "failed"
        current["error"] = outcome.get("error") or ""
        current["commit_sha"] = (
            outcome.get("commit_sha") or current.get("commit_sha") or ""
        )
        current["failure_reason"] = outcome.get("failure_reason") or ""
        current["requested_sha"] = (
            outcome.get("requested_sha") or current.get("requested_sha") or ""
        )
        current["phase"] = ""
        current["finished_at"] = utcnow()
        save_scan(current)


def _requeue_if_outage(scan_id: str, reason: str) -> bool:
    """Put the scan back on the queue when the worker blipped. False if it should fail."""

    with lock:
        current = scans.get(scan_id)
        if current is None or current.get("status") != "running":
            return False
        if not should_requeue_outage(current, reason):
            return False
        requeue_after_outage(current)
        save_scan(current)
        app.logger.warning(
            "scan requeued after scanner outage id=%s attempt=%s reason=%s",
            scan_id,
            outage_attempts(current),
            reason,
        )
        return True


def _fail_running_scan(scan_id: str, message: str) -> None:
    with lock:
        current = scans.get(scan_id)
        if current is None or current.get("status") != "running":
            return
        current["status"] = "failed"
        current["error"] = message[:2000]
        current["phase"] = ""
        current["finished_at"] = utcnow()
        save_scan(current)


def resume_running_scans() -> None:
    """Reattach to scanner jobs still running after a console restart."""

    with lock:
        running_ids = [
            str(item["id"])
            for item in scans.values()
            if item.get("status") == "running"
        ]
    for scan_id in running_ids:
        threading.Thread(
            target=_resume_one_scan,
            args=(scan_id,),
            daemon=True,
            name=f"reattach-{scan_id[:12]}",
        ).start()


def _resume_one_scan(scan_id: str) -> None:
    if not scanner_url():
        _fail_running_scan(scan_id, RESTART_ERROR)
        return

    def on_phase(phase: str) -> None:
        with lock:
            current = scans.get(scan_id)
            if current is None or current.get("status") != "running":
                return
            current["phase"] = phase
            save_scan(current)

    def on_update(progress: dict) -> None:
        with lock:
            current = scans.get(scan_id)
            if current is None or current.get("status") != "running":
                return
            phase = progress.get("phase")
            if isinstance(phase, str) and phase:
                current["phase"] = phase
            findings = progress.get("findings")
            if isinstance(findings, list):
                current["findings"] = findings
            tool_results = progress.get("tool_results")
            if isinstance(tool_results, list):
                current["tool_results"] = tool_results
            error = progress.get("error")
            if isinstance(error, str) and error:
                current["error"] = error
            save_scan(current)

    try:
        payload = probe_remote_job(scan_id)
    except Exception:
        app.logger.exception("reattach probe failed id=%s", scan_id)
        if not _requeue_if_outage(scan_id, "scanner_unavailable"):
            _fail_running_scan(scan_id, "The scanner is unavailable.")
        return
    if payload is None:
        if not _requeue_if_outage(scan_id, "scanner_lost"):
            _fail_running_scan(scan_id, WORKER_GONE_ERROR)
        return
    status = str(payload.get("status") or "")
    if status in {"done", "failed"}:
        _apply_scan_outcome(
            scan_id,
            {
                "findings": payload.get("findings") or [],
                "tool_results": payload.get("tool_results") or [],
                "sonar": payload.get("sonar"),
                "status": status,
                "error": str(payload.get("error") or ""),
                "requested_sha": str(payload.get("requested_sha") or ""),
                "commit_sha": str(payload.get("commit_sha") or ""),
                "failure_reason": str(payload.get("failure_reason") or ""),
            },
        )
        return
    try:
        outcome = poll_remote_job(scan_id, on_phase, on_update)
    except Exception as exc:
        text = str(exc).strip() or type(exc).__name__
        app.logger.error("reattach poll failed id=%s err=%s", scan_id, type(exc).__name__)
        reason = ""
        if text == "The scanner is unavailable.":
            reason = "scanner_unavailable"
        elif text == WORKER_GONE_ERROR:
            reason = "scanner_lost"
        if not reason or not _requeue_if_outage(scan_id, reason):
            _fail_running_scan(scan_id, text[-2000:])
        return
    _apply_scan_outcome(scan_id, outcome)

def prune_guest_scans() -> None:
    """Drop guest scans past their keep time. Call with ``lock`` held."""

    for scan_id, item in list(scans.items()):
        if item.get("status") in {"running", "queued"}:
            continue
        if guest_expired(item):
            scans.pop(scan_id, None)
            (DATA / "scans" / f"{scan_id}.json").unlink(missing_ok=True)
            with suppress(psycopg.Error):
                db.delete_scan_row(scan_id)


def save_scan(item: dict[str, Any]) -> None:
    path = DATA / "scans" / f"{item['id']}.json"
    path.write_text(json.dumps(item, ensure_ascii=False))
    with suppress(psycopg.Error):
        db.upsert_scan(item)


def _with_queue_fields(item: dict[str, Any]) -> dict[str, Any]:
    return attach_queue_position(item, list(scans.values()))


def _db_supersedes(current: dict[str, Any], fresh: dict[str, Any]) -> bool:
    """Return whether Postgres has moved past this process's cached row.

    Another console can claim and finish a scan. This process would otherwise
    keep serving the queued copy it stored when the scan was created.
    """

    current_status = str(current.get("status") or "")
    fresh_status = str(fresh.get("status") or "")
    if fresh_status in {"done", "failed"} and current_status in {"queued", "running"}:
        return True
    if fresh_status == "running" and current_status == "queued":
        return True
    return False


def _refresh_active_scans() -> None:
    """Replace cached queued/running rows when Postgres is ahead."""

    with lock:
        active_ids = [
            scan_id
            for scan_id, item in scans.items()
            if item.get("status") in {"queued", "running"}
        ]
        for scan_id in active_ids:
            try:
                fresh = db.get_scan_row(scan_id)
            except psycopg.Error:
                app.logger.error("scan refresh failed id=%s", scan_id)
                continue
            if not isinstance(fresh, dict):
                continue
            current = scans.get(scan_id)
            if current is None or not _db_supersedes(current, fresh):
                continue
            scans[scan_id] = fresh
            app.logger.info(
                "refreshed scan cache id=%s status=%s",
                scan_id,
                fresh.get("status"),
            )


def execute_scan(scan_id: str) -> None:
    with lock:
        item = scans.get(scan_id)
        if item is None:
            return

    def on_phase(phase: str) -> None:
        with lock:
            current = scans.get(scan_id)
            if current is None:
                return
            current["phase"] = phase
            save_scan(current)

    def on_update(progress: dict) -> None:
        with lock:
            current = scans.get(scan_id)
            if current is None or current.get("status") != "running":
                return
            phase = progress.get("phase")
            if isinstance(phase, str) and phase:
                current["phase"] = phase
            findings = progress.get("findings")
            if isinstance(findings, list):
                current["findings"] = findings
            tool_results = progress.get("tool_results")
            if isinstance(tool_results, list):
                current["tool_results"] = tool_results
            error = progress.get("error")
            if isinstance(error, str) and error:
                current["error"] = error
            save_scan(current)

    try:
        try:
            if item.get("guest"):
                secrets = guest_secrets.pop(scan_id, {})
                trust = ca_for(item)
                if trust.get("ca_cert") and not secrets.get("ca_cert"):
                    secrets["ca_cert"] = trust["ca_cert"]
            else:
                secrets = credentials_for(item)
        except psycopg.Error:
            app.logger.error("integration lookup failed")
            with lock:
                current = scans.get(scan_id)
                if current is None:
                    return
                current["status"] = "failed"
                current["error"] = "Sign-in is unavailable."
                current["phase"] = ""
                current["finished_at"] = utcnow()
                save_scan(current)
            return
        job_body: dict[str, Any] = {
            "id": item["id"],
            "target": item["target"],
            "repo": item["repo"],
            "image": item["image"],
            "tools": item["tools"],
            "requested_sha": item.get("requested_sha") or "",
            **secrets,
        }
        if "sonar" in (item.get("tools") or []) and item.get("repo"):
            try:
                from security_console.sonar_keys import (
                    derive_sonar_project_key,
                    normalize_repo_key,
                )

                repo_key = normalize_repo_key(str(item["repo"]))
                sonar_key = derive_sonar_project_key(str(item["repo"]))
                with suppress(psycopg.Error):
                    sonar_key = db.ensure_sonar_repo_key(repo_key, sonar_key)
                job_body["sonar_project_key"] = sonar_key
            except Exception:
                app.logger.exception("sonar project key failed id=%s", scan_id)
        outcome = dispatch_scan(
            job_body,
            on_phase,
            on_update,
        )
        if _requeue_if_outage(scan_id, str(outcome.get("failure_reason") or "")):
            return "deferred"
        with lock:
            current = scans.get(scan_id)
            if current is None:
                return
            current["findings"] = outcome.get("findings") or []
            current["tool_results"] = outcome.get("tool_results") or []
            current["sonar"] = outcome.get("sonar")
            current["status"] = outcome.get("status") or "failed"
            current["error"] = outcome.get("error") or ""
            current["commit_sha"] = outcome.get("commit_sha") or ""
            current["failure_reason"] = outcome.get("failure_reason") or ""
            current["requested_sha"] = (
                outcome.get("requested_sha") or current.get("requested_sha") or ""
            )
            current["phase"] = ""
            current["finished_at"] = utcnow()
            save_scan(current)
            # #region agent log
            try:
                import json as _json
                import time as _time
                from pathlib import Path as _Path
                from urllib.parse import urlparse as _urlparse

                _repo = str(current.get("repo") or "")
                _path = (_urlparse(_repo).path or "").lower()
                _dbg = {
                    "sessionId": "4a0a8b",
                    "hypothesisId": "H2",
                    "location": "app.py:execute_scan:finish",
                    "message": "guest_or_user scan finished",
                    "data": {
                        "scan_id": str(scan_id),
                        "status": str(current.get("status") or ""),
                        "failure_reason": str(current.get("failure_reason") or ""),
                        "is_guest": bool(current.get("guest")),
                        "looks_releases": "/releases/" in _path,
                        "error_prefix": str(current.get("error") or "")[:160],
                    },
                    "timestamp": int(_time.time() * 1000),
                }
                for _p in (
                    _Path("/host-cursor/debug-4a0a8b.log"),
                    _Path("/home/402iti002/.cursor/debug-4a0a8b.log"),
                ):
                    try:
                        with _p.open("a", encoding="utf-8") as _f:
                            _f.write(_json.dumps(_dbg) + "\n")
                        break
                    except OSError:
                        continue
            except Exception:
                pass
            # #endregion
    except Exception as exc:
        text = str(exc)
        for value in locals().get("secrets", {}).values():
            if value and value in text:
                text = text.replace(value, "***")
        reason = ""
        if text == "The scanner is unavailable.":
            reason = "scanner_unavailable"
        elif text == "The scanner is busy.":
            reason = "scanner_busy"
        elif text == WORKER_GONE_ERROR:
            reason = "scanner_lost"
        if reason and _requeue_if_outage(scan_id, reason):
            return "deferred"
        with lock:
            current = scans.get(scan_id)
            if current is None:
                return
            current["status"] = "failed"
            current["phase"] = ""
            current["error"] = text[-2000:]
            current["commit_sha"] = current.get("commit_sha") or ""
            current["failure_reason"] = current.get("failure_reason") or ""
            current["finished_at"] = utcnow()
            save_scan(current)


@app.get("/health")
def health() -> Response:
    """Liveness for Compose/LB probes. Unauthenticated by design."""

    return jsonify({"ok": True})


@app.after_request
def _shell_build_header(response: Response) -> Response:
    """Let open SPA tabs detect a newer shell and reload once."""

    response.headers["X-Console-Shell-Build"] = SHELL_BUILD
    return response


def _console_shell() -> Response:
    response = make_response(
        render_template(
            "index.html",
            sonar_url="/sonar/",
            shell_build=SHELL_BUILD,
        )
    )
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@app.get("/")
@app.get("/login")
def index() -> Response:
    return _console_shell()


@app.get("/scans/<scan_id>")
def scan_execution(scan_id: str) -> Response:
    """Serve the console shell for Scan Execution Center deep-links.

    Authz for scan data stays on the API. Unknown ids still get the shell so
    the client can show Not found after GET /api/scans/<id>.
    """

    text = str(scan_id or "").strip()
    if not text or len(text) > 64:
        return jsonify({"error": "Not found"}), 404
    if any(ch for ch in text if ch not in "0123456789abcdefABCDEF"):
        return jsonify({"error": "Not found"}), 404
    return _console_shell()


@app.post("/api/scans")
def create_scan() -> View:
    user = getattr(g, "user", None)
    if not isinstance(user, dict):
        return jsonify({"error": "You do not have permission."}), 403
    body = request.get_json(silent=True) or {}
    target = body.get("target") or "repo"
    if target not in {"repo", "image"}:
        return jsonify({"error": "Invalid scan type."}), 400
    tools = [
        tool
        for tool in body.get("tools") or []
        if tool in {"semgrep", "checkov", "sonar", "trivy"}
    ]
    image = ""
    repo = ""
    project_id = None
    project_slug = ""
    project_name = ""
    project_ref = str(body.get("project") or "").strip().lower()
    linked = None
    if project_ref:
        linked = db.get_project_by_slug(project_ref)
        if linked is None:
            return jsonify({"error": "Project not found."}), 404
        kind_targets = [
            item
            for item in linked.get("targets") or []
            if item.get("kind") == target
        ]
        if not kind_targets:
            return jsonify(
                {"error": "This project has no " + target + " target."}
            ), 400
        want = (
            (body.get("image") or "").strip()
            if target == "image"
            else (body.get("repo") or "").strip()
        )
        chosen = None
        if want:
            for item in kind_targets:
                if str(item.get("target") or "") == want:
                    chosen = item
                    break
            if chosen is None:
                return jsonify(
                    {"error": "That target is not part of this project."}
                ), 400
        else:
            chosen = kind_targets[0]
        if target == "image":
            image = str(chosen.get("target") or "")
        else:
            repo = str(chosen.get("target") or "")
        project_id = int(linked["id"])
        project_slug = str(linked["slug"])
        project_name = str(linked.get("name") or project_slug)
    requested_sha = normalize_commit_sha(body.get("requested_sha"))
    if requested_sha is None:
        return jsonify({"error": "Commit SHA is invalid."}), 400
    if target == "image":
        if not project_ref:
            image = (body.get("image") or "").strip()
        if not valid_image_ref(image):
            return jsonify(
                {"error": "Image name is invalid. Use a name like nginx:1.27."}
            ), 400
        if tools != ["trivy"]:
            return jsonify({"error": "Image scans run with Trivy only."}), 400
        if requested_sha:
            return jsonify({"error": "Image scans do not take a commit."}), 400
        if not project_ref:
            from security_console.authz import can_adhoc_scan

            if not can_adhoc_scan(user):
                return jsonify(
                    {"error": "Select a project, or ask an admin to scan ad-hoc."}
                ), 403
    else:
        if not project_ref:
            repo = (body.get("repo") or "").strip()
        if not valid_repo(repo):
            return jsonify(
                {"error": "Repository URL must start with http or https."}
            ), 400
        if not tools:
            return jsonify({"error": "Select at least one tool."}), 400
        if not project_ref:
            from security_console.authz import can_adhoc_scan

            if not can_adhoc_scan(user):
                return jsonify(
                    {"error": "Select a project, or ask an admin to scan ad-hoc."}
                ), 403
    scan_key = (
        project_slug
        if project_slug
        else project_key({"target": target, "repo": repo, "image": image})
    )
    try:
        from security_console.authz import bypasses_project_scope

        group_keys = (
            set()
            if bypasses_project_scope(user)
            else db.group_project_keys(int(user["id"]))
        )
    except psycopg.Error:
        app.logger.error("group lookup failed")
        return jsonify({"error": "Sign-in is unavailable."}), 503
    if not can_scan_project(user, tools, scan_key, group_keys):
        if can_start_scan(user, tools):
            return jsonify(
                {"error": "This project is not in one of your groups."}
            ), 403
        return jsonify({"error": "You do not have permission."}), 403
    force = bool(body.get("force"))
    with lock:
        items = list(scans.values())
        reusable = find_reusable_scan(
            user,
            items,
            target=target,
            repo=repo,
            image=image,
            tools=tools,
            requested_sha=requested_sha,
            group_keys=group_keys,
            force=force,
        )
        if reusable is not None:
            item, reason = reusable
            shown = present_scan(
                user,
                _with_queue_fields(item),
                summary=False,
                group_keys=group_keys,
            )
            if shown is None:
                return jsonify({"error": "You do not have permission."}), 403
            shown["reused"] = True
            shown["reuse_reason"] = reason
            return jsonify(shown), 200
        queued_count = sum(1 for row in items if row.get("status") == "queued")
        if queued_count >= QUEUE_CAP:
            return jsonify(
                {
                    "error": (
                        "Too many scans are waiting. "
                        "Try again when the queue is shorter."
                    )
                }
            ), 429
        scan_id = uuid.uuid4().hex[:12]
        item = {
            "id": scan_id,
            "target": target,
            "repo": repo,
            "image": image,
            "tools": tools,
            "status": "queued",
            "findings": [],
            "sonar": None,
            "phase": "",
            "error": "",
            "created_at": utcnow(),
            "finished_at": "",
            "owner": user.get("username") or "",
            "requested_sha": requested_sha,
            "commit_sha": "",
            "failure_reason": "",
            "priority": 0,
        }
        if project_id is not None:
            item["project_id"] = project_id
            item["project_slug"] = project_slug
            item["project_name"] = project_name
        scans[scan_id] = item
        save_scan(item)
        shown = present_scan(
            user,
            _with_queue_fields(item),
            summary=False,
            group_keys=group_keys,
        )
    return jsonify(shown or _with_queue_fields(item)), 202


@app.get("/api/images")
def get_images() -> View:
    user = getattr(g, "user", None) or {}
    if not can_start_scan(user, ["trivy"]):
        return jsonify({"error": "You do not have permission."}), 403
    try:
        return jsonify(dispatch_images())
    except Exception:
        app.logger.error("image list failed")
        return jsonify({"error": "Could not list local images."}), 503


@app.get("/api/scans")
def list_scans() -> Response:
    user = getattr(g, "user", None) or {}
    summary = request.args.get("summary") == "1"
    try:
        group_keys = _group_keys(user)
    except psycopg.Error:
        app.logger.error("group lookup failed")
        return jsonify({"error": "Sign-in is unavailable."}), 503
    _refresh_active_scans()
    with lock:
        items = [_with_queue_fields(item) for item in scans.values()]
    visible = recent_per_project(
        user,
        items,
        summary=summary,
        group_keys=group_keys,
    )
    return jsonify(visible)


@app.get("/api/scans/<scan_id>")
def get_scan(scan_id: str) -> View:
    user = getattr(g, "user", None) or {}
    _refresh_active_scans()
    with lock:
        item = scans.get(scan_id)
        if not item:
            return jsonify({"error": "Not found"}), 404
        item = _with_queue_fields(item)
    try:
        group_keys = _group_keys(user)
    except psycopg.Error:
        app.logger.error("group lookup failed")
        return jsonify({"error": "Sign-in is unavailable."}), 503
    shown = present_scan(user, item, summary=False, group_keys=group_keys)
    if shown is None:
        return jsonify({"error": "Not found"}), 404
    return jsonify(shown)


def _guest_key() -> str:
    cookie = request.cookies.get(GUEST_COOKIE, "")
    return guest_session_key(cookie) if len(cookie) >= 32 else ""


def _guest_reply(payload: Any, status: int, cookie: str = "") -> Response:
    response = jsonify(payload)
    response.status_code = status
    if cookie:
        response.set_cookie(
            GUEST_COOKIE,
            cookie,
            max_age=GUEST_COOKIE_DAYS * 86400,
            path="/api/guest",
            **cookie_flags(),
        )
    return response


@app.post("/api/guest/scans")
def create_guest_scan() -> Response:
    if not request.is_json:
        return _guest_reply({"error": "Request rejected."}, 403)
    cookie = ""
    guest = _guest_key()
    if not guest:
        cookie = token_urlsafe(32)
        guest = guest_session_key(cookie)
    body = request.get_json(silent=True)
    fields, one_time, error = parse_guest_scan(body)
    # #region agent log
    try:
        import json as _json
        import time as _time
        from pathlib import Path as _Path
        from urllib.parse import urlparse as _urlparse

        _repo = str((fields or {}).get("repo") or (body or {}).get("repo") or "")
        _path = (_urlparse(_repo).path or "").lower()
        _dbg = {
            "sessionId": "4a0a8b",
            "hypothesisId": "H1",
            "location": "app.py:create_guest_scan",
            "message": "guest scan create result",
            "data": {
                "accepted": fields is not None,
                "error": (error or "")[:120],
                "looks_releases": "/releases/" in _path,
                "looks_tag": "/tag/" in _path or "/tags/" in _path,
                "tools": list((fields or {}).get("tools") or []),
            },
            "timestamp": int(_time.time() * 1000),
        }
        for _p in (
            _Path("/host-cursor/debug-4a0a8b.log"),
            _Path("/home/402iti002/.cursor/debug-4a0a8b.log"),
        ):
            try:
                with _p.open("a", encoding="utf-8") as _f:
                    _f.write(_json.dumps(_dbg) + "\n")
                break
            except OSError:
                continue
    except Exception:
        pass
    # #endregion
    if fields is None:
        return _guest_reply({"error": error}, 400, cookie)
    force = isinstance(body, dict) and body.get("force") is True
    ip = client_ip()
    with lock:
        prune_guest_scans()
        items = list(scans.values())
        reusable = find_reusable_scan(
            {"role": "admin"},
            items,
            target=fields["target"],
            repo=fields["repo"],
            image=fields["image"],
            tools=fields["tools"],
            force=force,
            guest=guest,
        )
        if reusable is not None:
            item, reason = reusable
            shown = present_guest_scan(_with_queue_fields(item), summary=False)
            shown["reused"] = True
            shown["reuse_reason"] = reason
            return _guest_reply(shown, 200, cookie)
        recent = guest_recent_count(items, guest, ip)
        if recent >= GUEST_HOURLY_LIMIT:
            return _guest_reply(
                {"error": "Too many scans this hour. Sign in or try again later."},
                429,
                cookie,
            )
        queued_count = sum(1 for row in items if row.get("status") == "queued")
        if queued_count >= QUEUE_CAP:
            return _guest_reply(
                {
                    "error": (
                        "Too many scans are waiting. "
                        "Try again when the queue is shorter."
                    )
                },
                429,
                cookie,
            )
        scan_id = uuid.uuid4().hex[:12]
        item = {
            "id": scan_id,
            **fields,
            "status": "queued",
            "findings": [],
            "sonar": None,
            "phase": "",
            "error": "",
            "created_at": utcnow(),
            "finished_at": "",
            "owner": "Guest",
            "guest": guest,
            "guest_ip": ip,
            "private": bool(one_time),
            "requested_sha": "",
            "commit_sha": "",
            "failure_reason": "",
            "priority": 0,
        }
        scans[scan_id] = item
        guest_secrets[scan_id] = one_time
        save_scan(item)
        shown = present_guest_scan(_with_queue_fields(item), summary=False)
    return _guest_reply(shown, 202, cookie)


@app.get("/api/guest/scans")
def list_guest_scans() -> Response:
    guest = _guest_key()
    _refresh_active_scans()
    with lock:
        mine = [
            _with_queue_fields(item)
            for item in scans.values()
            if guest and item.get("guest") == guest and not guest_expired(item)
        ]
    mine.sort(key=lambda item: str(item.get("created_at") or ""), reverse=True)
    return jsonify([present_guest_scan(item, summary=True) for item in mine[:20]])


@app.get("/api/guest/scans/<scan_id>")
def get_guest_scan(scan_id: str) -> View:
    guest = _guest_key()
    _refresh_active_scans()
    with lock:
        item = scans.get(scan_id)
        if not guest or not item or item.get("guest") != guest:
            return jsonify({"error": "Not found"}), 404
        item = _with_queue_fields(item)
    return jsonify(present_guest_scan(item, summary=False))


@app.get("/api/sonar/setup")
@app.post("/api/sonar/setup")
def sonar_setup_route() -> View:
    from security_console.authz import can_setup_sonar

    user = getattr(g, "user", None)
    if not isinstance(user, dict) or not can_setup_sonar(user):
        return jsonify({"error": "You do not have permission."}), 403
    if request.method == "POST":
        body = request.get_json(silent=True) or {}
        rotate = isinstance(body, dict) and body.get("rotate") is True
        try:
            run_setup(rotate=rotate)
        except Exception:
            app.logger.error("sonar setup failed")
    return jsonify(read_public_status())


@app.errorhandler(413)
def too_large(_exc: Exception) -> View:
    return jsonify({"error": "Request is too large."}), 413


install_auth(app)
install_sonar_proxy(app)


def _group_keys(user: dict[str, Any]) -> set[str] | None:
    """Return group projects for a member. Scope-bypass accounts are unfiltered."""

    from security_console.authz import bypasses_project_scope

    if bypasses_project_scope(user):
        return None
    return db.group_project_keys(int(user["id"]))


def boot() -> None:
    """Prepare storage, load scans, then start the queue dispatcher."""

    try:
        validate_runtime_config()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
    try:
        prepare_auth()
    except Exception as exc:
        print(f"auth startup failed: {type(exc).__name__}", file=sys.stderr)
        raise SystemExit(1) from None
    load_state()
    if scanner_url() and len(scanner_token()) < 16:
        print("scanner token is not configured", file=sys.stderr)
        raise SystemExit(1)
    if os.environ.get("COOKIE_SECURE", "0") != "1":
        print(
            "development mode is using HTTP cookies; "
            "do not expose this port on an untrusted network",
            file=sys.stderr,
        )
    bind_store(lock, scans, save_scan)
    start_dispatcher(execute_scan)
    resume_running_scans()
    bind_schedule_store(lock, scans, save_scan, utcnow)
    start_schedule_ticker()
    from security_console.ci_scans import bind_ci_store

    bind_ci_store(lock, scans, save_scan, utcnow)


if os.environ.get("CONSOLE_SKIP_BOOT") != "1":
    boot()

if __name__ == "__main__":
    # Bind all interfaces inside the container; production compose publishes
    # loopback only (see docker-compose.production.yml).
    app.run(host="0.0.0.0", port=8080, threaded=True)
