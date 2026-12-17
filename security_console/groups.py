"""Project groups. A lead shares projects with the team."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import psycopg
from flask import Flask, Response, g, jsonify, request
from psycopg.errors import UniqueViolation

from security_console import db
from security_console.access import access_map, can_scan_project, can_start_scan
from security_console.authz import (
    can_edit_group,
    can_manage_all_groups,
    can_start_scan_by_role,
    can_write_triage_by_role,
)
from security_console.schedules import enqueue_project_targets
from security_console.tool_results import retry_tools

Reply = Response | tuple[Response, int]
_MAX_NAME = 80
_MAX_DESCRIPTION = 500
_MAX_PROJECTS = 30
_MAX_MEMBERS = 50


def install_groups(app: Flask) -> None:
    """Attach group routes. The request guard already requires a session."""

    @app.get("/api/groups")
    def list_project_groups() -> Reply:
        return _call(app, _list_groups)

    @app.get("/api/groups/people")
    def list_group_people() -> Reply:
        return _call(app, _list_people)

    @app.post("/api/groups")
    def create_project_group() -> Reply:
        return _call(app, lambda: _create_group(app))

    @app.patch("/api/groups/<int:group_id>")
    def update_project_group(group_id: int) -> Reply:
        return _call(app, lambda: _update_group(app, group_id))

    @app.delete("/api/groups/<int:group_id>")
    def delete_project_group(group_id: int) -> Reply:
        return _call(app, lambda: _delete_group(app, group_id))

    @app.post("/api/groups/<int:group_id>/scans")
    def scan_project_group(group_id: int) -> Reply:
        return _call(app, lambda: _scan_group(app, group_id))


def _call(app: Flask, action: Callable[[], Reply]) -> Reply:
    try:
        return action()
    except psycopg.Error:
        app.logger.error("group database unavailable")
        return jsonify({"error": "Sign-in is unavailable."}), 503


def parse_group(body: Any) -> tuple[dict[str, Any] | None, str]:
    """Validate a group form. The error string is empty when it is valid."""

    if not isinstance(body, dict):
        return None, "The group details are incomplete."
    name = body.get("name")
    description = body.get("description") or ""
    if not isinstance(name, str) or not isinstance(description, str):
        return None, "The group details are incomplete."
    name = " ".join(name.split())
    description = description.strip()
    if not name or len(name) > _MAX_NAME or _has_control(name):
        return None, "Group name is invalid."
    if len(description) > _MAX_DESCRIPTION or _has_control(description):
        return None, "Description is invalid."
    projects, project_error = _projects(body)
    if project_error:
        return None, project_error
    members, member_error = _member_names(body)
    if member_error:
        return None, member_error
    return {
        "name": name,
        "description": description,
        "project_ids": projects,
        "members": members,
    }, ""


def public_group(
    group: dict[str, Any],
    *,
    can_edit: bool,
) -> dict[str, Any]:
    """Return group fields the browser may see."""

    return {
        "id": int(group["id"]),
        "name": group["name"],
        "description": group.get("description") or "",
        "created_at": _iso(group.get("created_at")),
        "can_edit": can_edit,
        "projects": [
            {
                "id": int(item["id"]),
                "slug": item["slug"],
                "name": item["name"],
            }
            for item in group.get("projects") or []
        ],
        "members": [
            {
                "username": item["username"],
                "role": item["role"],
                "lead": bool(item["lead"]),
            }
            for item in group.get("members") or []
        ],
        "events": [
            {
                "actor": item["actor"],
                "action": item["action"],
                "detail": item.get("detail") or "",
                "created_at": _iso(item.get("created_at")),
            }
            for item in group.get("events") or []
        ],
    }


def _list_people() -> Reply:
    """Names an admin or developer may add to a group. No email."""

    if not can_write_triage_by_role(g.user):
        return jsonify({"error": "You do not have permission."}), 403
    people = [
        {
            "username": row["username"],
            "first_name": row.get("first_name") or "",
            "last_name": row.get("last_name") or "",
            "role": row["role"],
        }
        for row in db.list_users()
        if not row.get("disabled")
    ]
    return jsonify(people)


def _list_groups() -> Response:
    user = g.user
    user_id = None if can_manage_all_groups(user) else int(user["id"])
    groups = [
        public_group(group, can_edit=_can_edit(user, group))
        for group in db.list_groups(user_id)
    ]
    return jsonify(groups)


def _create_group(app: Flask) -> Reply:
    user = g.user
    if not can_write_triage_by_role(user):
        return jsonify({"error": "You do not have permission."}), 403
    parsed, error = parse_group(request.get_json(silent=True))
    if parsed is None:
        return jsonify({"error": error}), 400
    members, member_error = _resolve_members(
        parsed["members"],
        force_lead=user["username"] if user.get("role") == "developer" else "",
    )
    if member_error:
        return jsonify({"error": member_error}), 400
    try:
        group_id = db.insert_group(
            parsed["name"],
            parsed["description"],
            int(user["id"]),
            parsed["project_ids"],
            members,
            str(user.get("username") or ""),
            parsed["name"],
        )
    except UniqueViolation:
        return jsonify({"error": "That group name is already used."}), 409
    created = db.get_group(group_id)
    app.logger.info("group created id=%s", group_id)
    if created is None:
        return jsonify({"error": "Could not create the group."}), 500
    return jsonify(public_group(created, can_edit=True)), 201


def _update_group(app: Flask, group_id: int) -> Reply:
    current = db.get_group(group_id)
    if current is None:
        return jsonify({"error": "Group not found."}), 404
    if not _can_edit(g.user, current):
        return jsonify({"error": "You do not have permission."}), 403
    parsed, error = parse_group(request.get_json(silent=True))
    if parsed is None:
        return jsonify({"error": error}), 400
    members, member_error = _resolve_members(parsed["members"], force_lead="")
    if member_error:
        return jsonify({"error": member_error}), 400
    try:
        db.update_group(
            group_id,
            parsed["name"],
            parsed["description"],
            parsed["project_ids"],
            members,
            str(g.user.get("username") or ""),
            parsed["name"],
        )
    except UniqueViolation:
        return jsonify({"error": "That group name is already used."}), 409
    updated = db.get_group(group_id)
    app.logger.info("group updated id=%s", group_id)
    if updated is None:
        return jsonify({"error": "Group not found."}), 404
    return jsonify(public_group(updated, can_edit=True))


def _delete_group(app: Flask, group_id: int) -> Reply:
    current = db.get_group(group_id)
    if current is None:
        return jsonify({"error": "Group not found."}), 404
    if not _can_edit(g.user, current):
        return jsonify({"error": "You do not have permission."}), 403
    db.delete_group(group_id)
    app.logger.info("group deleted id=%s", group_id)
    return jsonify({"ok": True})


def _visible_group(user: dict[str, Any], group_id: int) -> dict[str, Any] | None:
    """Return the group when this account may see it."""

    group = db.get_group(group_id)
    if group is None:
        return None
    if can_manage_all_groups(user):
        return group
    username = str(user.get("username") or "")
    members = group.get("members") or []
    if any(item.get("username") == username for item in members):
        return group
    return None


def _scan_tools(user: dict[str, Any], body: Any) -> list[str] | None:
    """Tools this account may run. None means the request listed a bad tool."""

    allowed = access_map(user)
    known = ("semgrep", "checkov", "sonar", "trivy")
    permitted = [tool for tool in known if allowed.get(tool)]
    if not isinstance(body, dict) or body.get("tools") is None:
        return permitted
    raw = body.get("tools")
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        return None
    chosen: list[str] = []
    for tool in raw:
        if tool not in known:
            return None
        if tool in permitted and tool not in chosen:
            chosen.append(tool)
    return chosen


def _scan_group(app: Flask, group_id: int) -> Reply:
    """Queue one scan for every target of every project in the group."""

    user = g.user
    if not can_start_scan_by_role(user):
        return jsonify({"error": "You do not have permission."}), 403
    group = _visible_group(user, group_id)
    if group is None:
        return jsonify({"error": "Group not found."}), 404
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "Select at least one tool."}), 400
    scope = str(body.get("scope") or "all")
    if scope not in {"all", "failed"}:
        return jsonify({"error": "Choose a scan scope."}), 400
    tools = _scan_tools(user, body)
    if tools is None:
        return jsonify({"error": "Select at least one tool."}), 400
    if not tools or not can_start_scan(user, tools):
        return jsonify({"error": "You do not have permission."}), 403
    projects = list(group.get("projects") or [])
    if not projects:
        return jsonify({"error": "This group has no projects."}), 400
    try:
        from security_console.authz import bypasses_project_scope

        group_keys = (
            set()
            if bypasses_project_scope(user)
            else db.group_project_keys(int(user["id"]))
        )
    except (TypeError, ValueError):
        return jsonify({"error": "You do not have permission."}), 403
    owner = str(user.get("username") or "")
    totals = {
        "enqueued": 0,
        "skipped": 0,
        "invalid": 0,
        "queue_full": False,
        "denied": 0,
        "unchanged": 0,
        "scans": [],
    }
    prepared: list[tuple[str, dict[str, Any]]] = []
    for item in projects:
        slug = str(item.get("slug") or "")
        project = db.get_project_by_slug(slug) if slug else None
        if project is None or not project.get("targets"):
            totals["invalid"] += 1
            continue
        if not can_scan_project(user, tools, slug, group_keys):
            totals["denied"] += 1
            continue
        prepared.append((slug, project))
    history: dict[tuple[int, str, str, str], dict[str, Any]] = {}
    if scope == "failed" and prepared:
        try:
            rows = db.latest_finished_for_projects(
                [int(project["id"]) for _slug, project in prepared]
            )
        except psycopg.Error:
            app.logger.error("group scan history lookup failed id=%s", group_id)
            return jsonify({"error": "Sign-in is unavailable."}), 503
        for row in rows:
            history[
                (
                    int(row["project_id"]),
                    str(row.get("target") or ""),
                    str(row.get("repo") or ""),
                    str(row.get("image") or ""),
                )
            ] = row
    for slug, project in prepared:
        jobs: list[tuple[dict[str, Any], list[str]]] = []
        if scope == "failed":
            for target in list(project.get("targets") or []):
                kind = str(target.get("kind") or "")
                value = str(target.get("target") or "").strip()
                repo = value if kind == "repo" else ""
                image = value if kind == "image" else ""
                previous = history.get((int(project["id"]), kind, repo, image))
                chosen = retry_tools(previous, tools)
                if chosen is None:
                    totals["unchanged"] += 1
                    continue
                narrow = dict(project)
                narrow["targets"] = [target]
                jobs.append((narrow, chosen))
        else:
            jobs.append((project, tools))
        for narrowed, chosen in jobs:
            try:
                result = enqueue_project_targets(
                    narrowed,
                    chosen,
                    owner=owner,
                    priority=0,
                    strict_tools=True,
                )
            except RuntimeError:
                app.logger.error("group scan store is not ready")
                return jsonify({"error": "The scanner is not ready."}), 503
            totals["enqueued"] += int(result["enqueued"])
            totals["skipped"] += int(result["skipped"])
            totals["invalid"] += int(result["invalid"])
            totals["queue_full"] = totals["queue_full"] or bool(result["queue_full"])
            for scan in result.get("scans") or []:
                totals["scans"].append(
                    {
                        "id": scan.get("id") or "",
                        "project_slug": scan.get("project_slug") or slug,
                        "target": scan.get("target") or "",
                        "repo": scan.get("repo") or "",
                        "image": scan.get("image") or "",
                        "tools": list(scan.get("tools") or []),
                    }
                )
            if result.get("queue_full"):
                break
        if totals["queue_full"]:
            break
    if totals["enqueued"] == 0 and totals["queue_full"] and totals["skipped"] == 0:
        return jsonify(
            {
                "error": (
                    "Too many scans are waiting. "
                    "Try again when the queue is shorter."
                )
            }
        ), 429
    if (
        totals["enqueued"] == 0
        and totals["skipped"] == 0
        and totals["denied"]
        and not totals["invalid"]
        and not totals["unchanged"]
    ):
        return jsonify({"error": "You do not have permission."}), 403
    if (
        totals["enqueued"] == 0
        and totals["skipped"] == 0
        and not totals["unchanged"]
    ):
        return jsonify({"error": "This group has no scan targets."}), 400
    app.logger.info(
        "group scan id=%s scope=%s enqueued=%s skipped=%s unchanged=%s",
        group_id,
        scope,
        totals["enqueued"],
        totals["skipped"],
        totals["unchanged"],
    )
    return jsonify(
        {
            "enqueued": totals["enqueued"],
            "skipped": totals["skipped"],
            "invalid": totals["invalid"],
            "queue_full": totals["queue_full"],
            "unchanged": totals["unchanged"],
            "scope": scope,
            "scans": totals["scans"],
        }
    ), 202


def _can_edit(user: dict[str, Any], group: dict[str, Any]) -> bool:
    is_lead = any(
        item.get("username") == user.get("username") and item.get("lead")
        for item in group.get("members") or []
    )
    lead_group_ids = {int(group["id"])} if is_lead else set()
    return can_edit_group(
        user, group_id=int(group["id"]), lead_group_ids=lead_group_ids
    )


def _resolve_members(
    requested: list[dict[str, Any]],
    *,
    force_lead: str,
) -> tuple[list[tuple[int, bool]], str]:
    names = [item["username"] for item in requested]
    if force_lead and force_lead not in names:
        names.append(force_lead)
        requested = [*requested, {"username": force_lead, "lead": True}]
    found = {
        row["username"]: row
        for row in db.users_by_username(names)
    }
    resolved: list[tuple[int, bool]] = []
    seen: set[str] = set()
    for item in requested:
        username = item["username"]
        if username in seen:
            continue
        seen.add(username)
        account = found.get(username)
        if account is None:
            return [], "Unknown user: " + username
        if account.get("disabled"):
            return [], "That account is disabled: " + username
        lead = bool(item["lead"]) or username == force_lead
        if lead and account.get("role") == "viewer":
            return [], "A viewer cannot lead a group."
        resolved.append((int(account["id"]), lead))
    if not any(lead for _user_id, lead in resolved):
        return [], "A group needs a lead."
    return resolved, ""


def _projects(
    body: dict[str, Any],
) -> tuple[list[int], str]:
    """Resolve attached first-class projects from slugs or ids."""

    slugs = body.get("project_slugs")
    ids = body.get("project_ids")
    resolved: list[int] = []
    seen: set[int] = set()
    if slugs is not None:
        if not isinstance(slugs, list) or not all(
            isinstance(item, str) for item in slugs
        ):
            return [], "A project is invalid."
        cleaned = [" ".join(item.split()).lower() for item in slugs if item.strip()]
        found = {item["slug"]: item for item in db.projects_by_slugs(cleaned)}
        for slug in cleaned:
            project = found.get(slug)
            if project is None:
                return [], "Unknown project: " + slug
            project_id = int(project["id"])
            if project_id in seen:
                return [], "That project is listed twice."
            seen.add(project_id)
            resolved.append(project_id)
    if ids is not None:
        if not isinstance(ids, list):
            return [], "A project is invalid."
        for item in ids:
            try:
                project_id = int(item)
            except (TypeError, ValueError):
                return [], "A project is invalid."
            if project_id in seen:
                continue
            if db.get_project_by_id(project_id) is None:
                return [], "Unknown project."
            seen.add(project_id)
            resolved.append(project_id)
    if len(resolved) > _MAX_PROJECTS:
        return [], "A group can hold 30 projects."
    return resolved, ""


def _member_names(
    body: dict[str, Any],
) -> tuple[list[dict[str, Any]], str]:
    raw = body.get("members")
    if not isinstance(raw, list):
        return [], "Add at least one member."
    members: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            return [], "A member is invalid."
        username = item.get("username")
        if not isinstance(username, str):
            return [], "A member is invalid."
        username = username.strip()
        if not username or len(username) > 64 or username in seen:
            return [], "A member is invalid."
        seen.add(username)
        members.append({"username": username, "lead": bool(item.get("lead"))})
    if not members:
        return [], "Add at least one member."
    if len(members) > _MAX_MEMBERS:
        return [], "A group can hold 50 members."
    return members, ""


def _has_control(value: str) -> bool:
    return any(ord(ch) < 32 for ch in value)


def _iso(value: Any) -> str:
    isoformat = getattr(value, "isoformat", None)
    if callable(isoformat):
        return str(isoformat())
    return ""
