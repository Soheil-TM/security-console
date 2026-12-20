"""Machine API: decisions made in the portal and here, kept the same.

The portal keeps its own copy of every decision. It sends each one here, so
Investigate, Report and the push gate show the same state, and reads the ones
people made here. The portal names a finding by scan, tool, check and path,
without the line: its decision covers every line, and a decision made here is
read with the state of all of them.
"""

from __future__ import annotations

import os
from collections import Counter
from collections.abc import Callable
from datetime import UTC
from typing import Any

import psycopg
from flask import Flask, Response, g, jsonify, request

from security_console import db
from security_console.access import scan_project_ref
from security_console.audit import record
from security_console.classify import FINDING_CLASSES, ClassOverridesUnavailable
from security_console.investigate import (
    DISPOSITION_STATUSES,
    GATE_OK_STATUSES,
    allowed_findings,
)
from security_console.risk import finding_key

Reply = Response | tuple[Response, int]

MAX_DECISIONS = 100
READ_LIMIT = 200
_IMAGE_TAR = "/image/image.tar"
_TEXT_LIMITS = {
    "scan_id": 64,
    "tool": 20,
    "check": 1000,
    "path": 4000,
    "author": 254,
    "assignee": 254,
}


def install_ci_decisions(app: Flask) -> None:
    """Attach the decision route (authenticated by the CI guard in auth)."""

    @app.post("/api/ci/decisions")
    def ci_decisions() -> Reply:
        return _call(app, _apply)

    @app.get("/api/ci/decisions")
    def ci_decisions_made_here() -> Reply:
        return _call(app, _read)


def _call(app: Flask, action: Callable[[], Reply]) -> Reply:
    try:
        return action()
    except (psycopg.Error, ClassOverridesUnavailable):
        app.logger.exception("ci decision request failed")
        return jsonify({"error": "Sign-in is unavailable."}), 503


def may_use_decisions() -> bool:
    """Only tokens an operator named may decide; a scan token may not.

    ``CI_DECISION_TOKEN_NAMES`` lists names from Settings -> CI API tokens,
    separated by commas. Empty, the default, turns the route off.
    """

    name = str(getattr(g, "ci_token_name", "") or "").strip()
    allowed = os.environ.get("CI_DECISION_TOKEN_NAMES", "").split(",")
    return bool(name) and name in {item.strip() for item in allowed}


def _refused() -> Reply | None:
    from security_console.ci_scans import ci_rate_limited

    if not may_use_decisions():
        return jsonify({"error": "This token may not use decisions."}), 403
    if ci_rate_limited():
        return jsonify({"error": "Too many CI requests. Try again shortly."}), 429
    return None


def _parse(item: Any) -> tuple[dict[str, Any] | None, str]:
    if not isinstance(item, dict):
        return None, "Invalid decision."
    out: dict[str, Any] = {"only_missing": item.get("only_missing") is True}
    for name, limit in _TEXT_LIMITS.items():
        value = item.get(name, "")
        if not isinstance(value, str) or len(value) > limit:
            return None, f"{name} is invalid."
        out[name] = value if name in {"check", "path"} else value.strip()
    reason = item.get("reason", "")
    if not isinstance(reason, str) or len(reason.strip()) > 2000:
        return None, "Reason is too long."
    out["reason"] = reason.strip()
    for name in ("scan_id", "tool", "check", "author"):
        if not out[name]:
            return None, f"{name} is required."
    out["status"] = str(item.get("status") or "").strip()
    out["finding_class"] = str(item.get("finding_class") or "").strip()
    out["note"] = item.get("note") is True
    chosen = [bool(out["status"]), bool(out["finding_class"]), out["note"]]
    if sum(chosen) != 1:
        return None, "Send one of status, finding_class and note."
    if out["status"] and out["status"] not in DISPOSITION_STATUSES:
        return None, "Disposition status is invalid."
    if out["finding_class"] and out["finding_class"] not in FINDING_CLASSES:
        return None, "Finding class is invalid."
    needs = 12 if out["finding_class"] or out["status"] in GATE_OK_STATUSES else 1
    if len(out["reason"]) < needs:
        return None, f"Write a reason of at least {needs} characters."
    return out, ""


def _matches(row: dict[str, Any], item: dict[str, Any], *, image: bool) -> bool:
    if str(row.get("tool") or "") != item["tool"]:
        return False
    if str(row.get("check") or "") != item["check"]:
        return False
    path = str(row.get("path") or "")
    if image and not item["path"]:
        # The portal does not keep the name of our temporary image file.
        return path == "" or path.startswith(_IMAGE_TAR)
    return path == item["path"]


def _apply() -> Reply:
    from security_console.ci_scans import ci_user

    refused = _refused()
    if refused is not None:
        return refused
    body = request.get_json(silent=True)
    items = body.get("decisions") if isinstance(body, dict) else None
    if not isinstance(items, list) or not 0 < len(items) <= MAX_DECISIONS:
        return jsonify({"error": f"Send 1 to {MAX_DECISIONS} decisions."}), 400
    parsed: list[dict[str, Any]] = []
    for item in items:
        decision, error = _parse(item)
        if decision is None:
            # Nothing is written when one of them is wrong.
            return jsonify({"error": error}), 400
        parsed.append(decision)

    scans: dict[str, tuple[str, bool, list[dict[str, Any]]]] = {}
    results: list[dict[str, Any]] = []
    for item in parsed:
        if item["scan_id"] not in scans:
            scan = db.get_scan_row(item["scan_id"])
            # A decision belongs to a project that CI scans, nothing else.
            if scan is None or scan.get("guest") or scan.get("owner") != "ci":
                scans[item["scan_id"]] = ("", False, [])
            else:
                scans[item["scan_id"]] = (
                    scan_project_ref(scan),
                    str(scan.get("target") or "") == "image",
                    allowed_findings(ci_user(), scan),
                )
        project, image, findings = scans[item["scan_id"]]
        rows = [row for row in findings if _matches(row, item, image=image)]
        changed = _write(project, item, rows) if project and rows else 0
        results.append({"matched": len(rows), "changed": changed})
        if changed:
            record(
                action="ci.decision",
                target_type="project",
                target_id=project,
                detail={
                    "scan_id": item["scan_id"],
                    "tool": item["tool"],
                    "check": item["check"],
                    "path": item["path"],
                    "decision": item["status"] or item["finding_class"] or "note",
                    "author": item["author"],
                    "findings": changed,
                },
            )
    return jsonify({"results": results})


def _write(
    project: str, item: dict[str, Any], rows: list[dict[str, Any]]
) -> int:
    author = db.find_portal_user(item["author"])
    author_id = int(author["id"]) if author else None
    by_key = {finding_key(row): row for row in rows}
    if item["finding_class"]:
        current = db.list_class_overrides(project)
        changed = 0
        for key, row in by_key.items():
            have = current.get(key)
            if have and (
                item["only_missing"]
                or have["finding_class"] == item["finding_class"]
            ):
                continue
            db.upsert_class_override(
                project_key=project,
                finding_key=key,
                finding_class=item["finding_class"],
                reason=item["reason"],
                updated_by=item["author"],
                updated_by_user_id=author_id,
                scan_id=item["scan_id"],
                baseline_class=str(row.get("finding_class") or ""),
                origin="portal",
            )
            changed += 1
        return changed
    assignee = db.find_portal_user(item["assignee"]) if item["assignee"] else None
    return db.save_portal_decision(
        project_key=project,
        finding_keys=list(by_key),
        status=item["status"],
        reason=item["reason"],
        assignee_user_id=int(assignee["id"]) if assignee else None,
        author=item["author"],
        author_user_id=author_id,
        scan_id=item["scan_id"],
        only_missing=item["only_missing"],
    )


def _place(row: dict[str, Any], *, image: bool) -> tuple[str, str, str]:
    path = str(row.get("path") or "")
    if image and path.startswith(_IMAGE_TAR):
        path = ""
    return str(row.get("tool") or ""), str(row.get("check") or ""), path


def _read() -> Reply:
    """Decisions people made here since the two numbers the caller saw last."""

    refused = _refused()
    if refused is not None:
        return refused
    try:
        after = int(request.args.get("after", "0"))
        after_class = int(request.args.get("after_class", "0"))
    except ValueError:
        return jsonify({"error": "after and after_class are numbers."}), 400
    now, rows = db.list_console_decisions(
        after_status=after, after_class=after_class, limit=READ_LIMIT
    )
    scans: dict[str, dict[str, tuple[tuple[str, str, str], list[str]]]] = {}
    states: dict[tuple[str, str], dict[str, str]] = {}
    made: list[dict[str, Any]] = []
    for row in rows:
        kind, project = str(row["kind"]), str(row["project_key"])
        if kind == "status":
            after = int(row["id"])
        else:
            after_class = int(row["id"])
        if row["scan_id"] not in scans:
            scans[row["scan_id"]] = _places(str(row["scan_id"]), project)
        found = scans[row["scan_id"]].get(str(row["finding_key"]))
        if found is None:
            continue  # the scan is gone, and with it what the key named
        (tool, check, path), keys = found
        if (kind, project) not in states:
            states[kind, project] = _states(kind, project)
        made.append(
            {
                "kind": kind,
                "gitlab_base_url": row["gitlab_base_url"],
                "gitlab_project_id": row["gitlab_project_id"],
                "tool": tool,
                "check": check,
                "path": path,
                "value": row["value"],
                "reason": row["reason"],
                "author": row["author"],
                "assignee": row["assignee"],
                "scan_id": row["scan_id"],
                "created_at": row["created_at"].astimezone(UTC).isoformat(),
                # What every line of the finding has now; "" is undecided.
                "lines": Counter(states[kind, project].get(key, "") for key in keys),
            }
        )
    return jsonify(
        {
            "decisions": made,
            "after": after,
            "after_class": after_class,
            "more": READ_LIMIT in Counter(row["kind"] for row in rows).values(),
            "now": now.astimezone(UTC).isoformat(),
        }
    )


def _places(
    scan_id: str, project: str
) -> dict[str, tuple[tuple[str, str, str], list[str]]]:
    """Map each finding key of a scan to its place and all keys of that place."""

    from security_console.ci_scans import ci_user

    scan = db.get_scan_row(scan_id)
    if scan is None or scan.get("guest") or scan_project_ref(scan) != project:
        return {}
    image = str(scan.get("target") or "") == "image"
    keys: dict[tuple[str, str, str], list[str]] = {}
    for row in allowed_findings(ci_user(), scan):
        known = keys.setdefault(_place(row, image=image), [])
        if finding_key(row) not in known:
            known.append(finding_key(row))
    return {key: (place, same) for place, same in keys.items() for key in same}


def _states(kind: str, project: str) -> dict[str, str]:
    if kind == "status":
        return {key: row["status"] for key, row in db.list_dispositions(project).items()}
    return {
        key: row["finding_class"] for key, row in db.list_class_overrides(project).items()
    }
