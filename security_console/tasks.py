"""Group-scoped task workflow (isolated from risk / push gate)."""

from __future__ import annotations

from datetime import date
from typing import Any

import psycopg
from flask import Flask, Response, g, jsonify, request

from security_console import db
from security_console.authz import (
    can_manage_all_groups,
    can_write_triage_by_role,
    is_group_lead,
)

Reply = Response | tuple[Response, int]

_TRANSITIONS = {
    ("open", "in_progress"): "start",
    ("in_progress", "submitted"): "submit",
    ("submitted", "approved"): "approve",
    ("submitted", "rejected"): "reject",
    ("open", "cancelled"): "cancel",
    ("in_progress", "cancelled"): "cancel",
    ("rejected", "in_progress"): "rework",
    ("approved", "in_progress"): "reopen",
    ("cancelled", "open"): "reopen",
}
_PRIORITIES = ("low", "normal", "high", "urgent")
_CLOSED = frozenset({"approved", "cancelled"})
_MAX_TITLE = 200
_MAX_BODY = 4000
_MAX_COMMENT = 2000


def install_tasks(app: Flask) -> None:
    @app.get("/api/tasks")
    def list_tasks() -> Reply:
        return _call(app, _list)

    @app.post("/api/tasks")
    def create_task() -> Reply:
        return _call(app, _create)

    @app.get("/api/tasks/board")
    def task_board() -> Reply:
        return _call(app, _board)

    @app.get("/api/tasks/<int:task_id>")
    def show_task(task_id: int) -> Reply:
        return _call(app, lambda: _show(task_id))

    @app.patch("/api/tasks/<int:task_id>")
    def edit_task(task_id: int) -> Reply:
        return _call(app, lambda: _edit(task_id))

    @app.post("/api/tasks/<int:task_id>/comments")
    def comment_task(task_id: int) -> Reply:
        return _call(app, lambda: _comment(task_id))

    @app.post("/api/tasks/<int:task_id>/transition")
    def transition(task_id: int) -> Reply:
        return _call(app, lambda: _transition(task_id))


def _call(app: Flask, action: Any) -> Reply:
    try:
        return action()
    except psycopg.Error:
        app.logger.error("tasks database unavailable")
        return jsonify({"error": "Sign-in is unavailable."}), 503


def _member_group_ids(user_id: int) -> set[int]:
    groups = db.list_groups(user_id)
    return {int(group["id"]) for group in groups}


def _lead_group_ids(user: dict[str, Any]) -> set[int]:
    groups = db.list_groups(int(user["id"]))
    leads: set[int] = set()
    username = user.get("username")
    for group in groups:
        if any(
            item.get("username") == username and item.get("lead")
            for item in group.get("members") or []
        ):
            leads.add(int(group["id"]))
    return leads


def _list() -> Reply:
    user = g.user
    try:
        group_id = int(request.args.get("group_id") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": "group_id is required."}), 400
    if group_id <= 0:
        return jsonify({"error": "group_id is required."}), 400
    if group_id not in _member_group_ids(int(user["id"])) and not can_manage_all_groups(
        user
    ):
        return jsonify({"error": "You do not have permission."}), 403
    return jsonify(db.list_tasks_for_group(group_id))


def _refusal(
    task: dict[str, Any], event: str, *, uid: int, lead: bool, manager: bool
) -> str:
    """Say why this person may not take this step. Empty means they may."""

    denied = "You do not have permission."
    if event in {"start", "submit", "rework"}:
        return "" if task.get("assignee_user_id") == uid else denied
    if event in {"approve", "reject"}:
        if not (lead or manager):
            return denied
        if task.get("creator_user_id") == uid and task.get("assignee_user_id") == uid:
            return "Cannot self-approve."
        return ""
    # cancel and reopen
    if task.get("creator_user_id") == uid or lead or manager:
        return ""
    return denied


def _present(
    task: dict[str, Any], user: dict[str, Any], leads: set[int]
) -> dict[str, Any]:
    """Add what this person may do with the task, so the page never guesses."""

    uid = int(user["id"])
    lead = int(task["group_id"]) in leads
    manager = can_manage_all_groups(user)
    steps = [
        target
        for (source, target), event in _TRANSITIONS.items()
        if source == task["status"]
        and not _refusal(task, event, uid=uid, lead=lead, manager=manager)
    ]
    own = task.get("creator_user_id") == uid and task.get("assignee_user_id") == uid
    return {
        **task,
        "steps": steps,
        "can_edit": task["status"] not in _CLOSED
        and (task.get("creator_user_id") == uid or lead or manager)
        and can_write_triage_by_role(user),
        "needs_other_lead": task["status"] == "submitted" and own,
        "waits_for_me": task["status"] == "submitted" and "approved" in steps,
    }


def _visible_task(
    task_id: int,
) -> tuple[dict[str, Any] | None, Reply | None]:
    task = db.get_task(task_id)
    user = g.user
    if task is None or not (
        can_manage_all_groups(user)
        or task["group_id"] in _member_group_ids(int(user["id"]))
    ):
        return None, (jsonify({"error": "Task not found."}), 404)
    return task, None


def _board() -> Reply:
    """Everything the Tasks page needs in one answer."""

    user = g.user
    uid = int(user["id"])
    mine = db.list_groups(uid)
    groups = db.list_groups(None) if can_manage_all_groups(user) else mine
    scope = (
        None if can_manage_all_groups(user) else [int(item["id"]) for item in groups]
    )
    leads = _lead_group_ids(user)
    members: dict[int, list[dict[str, Any]]] = {}
    for row in db.list_task_members(scope):
        name = " ".join(
            part for part in (row.get("first_name"), row.get("last_name")) if part
        ).strip()
        members.setdefault(int(row["group_id"]), []).append(
            {
                "id": int(row["id"]),
                "username": str(row["username"]),
                "name": name or str(row["username"]),
                "lead": bool(row["lead"]),
            }
        )
    return jsonify(
        {
            "tasks": [_present(task, user, leads) for task in db.list_tasks(scope)],
            "groups": [
                {
                    "id": int(item["id"]),
                    "name": item["name"],
                    "members": members.get(int(item["id"]), []),
                    "projects": [
                        {
                            "id": int(project["id"]),
                            "slug": project["slug"],
                            "name": project["name"],
                        }
                        for project in item.get("projects") or []
                    ],
                }
                for item in groups
            ],
            "findings": db.list_my_assignments(uid),
            "findings_given": db.list_assignments_by(uid),
            "can_create": can_write_triage_by_role(user) and bool(groups),
        }
    )


def _show(task_id: int) -> Reply:
    task, refused = _visible_task(task_id)
    if task is None:
        return refused  # type: ignore[return-value]
    user = g.user
    return jsonify(
        {
            **_present(task, user, _lead_group_ids(user)),
            "events": db.list_task_events(task_id),
        }
    )


def _fields(
    body: dict[str, Any], group_id: int, *, current: dict[str, Any] | None
) -> tuple[dict[str, Any], str]:
    """Validate the fields that were sent. The error is empty when valid."""

    found: dict[str, Any] = {}
    if "title" in body or current is None:
        title = str(body.get("title") or "").strip()
        if not title or len(title) > _MAX_TITLE:
            return {}, "title is invalid."
        found["title"] = title
    if "body" in body:
        text = str(body.get("body") or "").strip()
        if len(text) > _MAX_BODY:
            return {}, "The description is too long."
        found["body"] = text
    if "priority" in body:
        if body["priority"] not in _PRIORITIES:
            return {}, "priority is invalid."
        found["priority"] = body["priority"]
    if "due_date" in body:
        raw = body["due_date"]
        if raw in (None, ""):
            found["due_date"] = None
        else:
            try:
                found["due_date"] = date.fromisoformat(str(raw))
            except ValueError:
                return {}, "due_date is invalid."
    if body.get("project_id") is not None:
        try:
            project_id = int(body["project_id"])
        except (TypeError, ValueError):
            return {}, "project_id is invalid."
        group = db.get_group(group_id) or {}
        linked = {int(item["id"]) for item in group.get("projects") or []}
        kept = current is not None and current.get("project_id") == project_id
        if project_id not in linked and not kept:
            return {}, "project is not in that group."
        found["project_id"] = project_id
    elif "project_id" in body:
        found["project_id"] = None
    if body.get("assignee_user_id") is not None:
        try:
            assignee = int(body["assignee_user_id"])
        except (TypeError, ValueError):
            return {}, "assignee_user_id is invalid."
        members = {int(item["id"]) for item in db.list_task_members([group_id])}
        kept = current is not None and current.get("assignee_user_id") == assignee
        if assignee not in members and assignee != int(g.user["id"]) and not kept:
            return {}, "That person is not in the group."
        found["assignee_user_id"] = assignee
    elif "assignee_user_id" in body and current is not None:
        found["assignee_user_id"] = None
    return found, ""


def _create() -> Reply:
    user = g.user
    if not can_write_triage_by_role(user):
        return jsonify({"error": "You do not have permission."}), 403
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request."}), 400
    try:
        group_id = int(body.get("group_id") or 0)
    except (TypeError, ValueError):
        return jsonify({"error": "group_id is invalid."}), 400
    if group_id not in _member_group_ids(int(user["id"])) and not can_manage_all_groups(
        user
    ):
        return jsonify({"error": "You do not have permission."}), 403
    if db.get_group(group_id) is None:
        return jsonify({"error": "group_id is invalid."}), 400
    fields, error = _fields(body, group_id, current=None)
    if error:
        return jsonify({"error": error}), 400
    row = db.insert_task(
        group_id=group_id,
        project_id=fields.get("project_id"),
        title=fields["title"],
        body=fields.get("body", ""),
        creator_user_id=int(user["id"]),
        assignee_user_id=fields.get("assignee_user_id", int(user["id"])),
        priority=fields.get("priority", "normal"),
        due_date=fields.get("due_date"),
        actor_username=str(user.get("username") or ""),
    )
    return jsonify(_present(row, user, _lead_group_ids(user))), 201


def _edit(task_id: int) -> Reply:
    task, refused = _visible_task(task_id)
    if task is None:
        return refused  # type: ignore[return-value]
    user = g.user
    leads = _lead_group_ids(user)
    if not _present(task, user, leads)["can_edit"]:
        return jsonify({"error": "You do not have permission."}), 403
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request."}), 400
    try:
        version = int(body.get("version"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return jsonify({"error": "version is required."}), 400
    fields, error = _fields(body, int(task["group_id"]), current=task)
    if error:
        return jsonify({"error": error}), 400
    before = {**task, "due_date": task["due_date"] or None}
    changed = {
        name: value
        for name, value in fields.items()
        if (value.isoformat() if isinstance(value, date) else value) != before[name]
    }
    if not changed:
        return jsonify(_present(task, user, leads))
    updated = db.update_task(
        task_id,
        version=version,
        changes=changed,
        actor_user_id=int(user["id"]),
        actor_username=str(user.get("username") or ""),
        detail=_edit_detail(changed),
    )
    if updated is None:
        return jsonify({"error": "Version conflict."}), 409
    return jsonify(_present(updated, user, leads))


def _edit_detail(changed: dict[str, Any]) -> dict[str, Any]:
    """Keep enough for the history line. Long text is only named."""

    detail: dict[str, Any] = {"fields": sorted(changed)}
    if changed.get("assignee_user_id") is not None:
        person = db.find_user_by_id(int(changed["assignee_user_id"]))
        detail["assignee"] = str((person or {}).get("username") or "")
    if "priority" in changed:
        detail["priority"] = changed["priority"]
    if "due_date" in changed:
        due = changed["due_date"]
        detail["due_date"] = due.isoformat() if due else ""
    return detail


def _comment(task_id: int) -> Reply:
    task, refused = _visible_task(task_id)
    if task is None:
        return refused  # type: ignore[return-value]
    user = g.user
    if not (
        can_write_triage_by_role(user) or task["assignee_user_id"] == int(user["id"])
    ):
        return jsonify({"error": "You do not have permission."}), 403
    body = request.get_json(silent=True)
    text = str(body.get("text") or "").strip() if isinstance(body, dict) else ""
    if not text or len(text) > _MAX_COMMENT:
        return jsonify({"error": "The comment is empty or too long."}), 400
    db.add_task_comment(
        task_id,
        actor_user_id=int(user["id"]),
        actor_username=str(user.get("username") or ""),
        text=text,
    )
    return jsonify({"events": db.list_task_events(task_id)}), 201


def _transition(task_id: int) -> Reply:
    user = g.user
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid request."}), 400
    to_status = str(body.get("status") or "").strip()
    try:
        version = int(body.get("version"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return jsonify({"error": "version is required."}), 400
    task, refused = _visible_task(task_id)
    if task is None:
        return refused  # type: ignore[return-value]
    event = _TRANSITIONS.get((task["status"], to_status))
    if event is None:
        return jsonify({"error": "Illegal transition."}), 409
    leads = _lead_group_ids(user)
    uid = int(user["id"])
    reason = _refusal(
        task,
        event,
        uid=uid,
        lead=is_group_lead(lead_group_ids=leads, group_id=int(task["group_id"])),
        manager=can_manage_all_groups(user),
    )
    if reason:
        return jsonify({"error": reason}), 403
    note = str(body.get("note") or "").strip()[:_MAX_COMMENT]
    updated = db.update_task_status(
        task_id,
        status=to_status,
        version=version,
        actor_user_id=uid,
        actor_username=str(user.get("username") or ""),
        event=event,
        note=note,
    )
    if updated is None:
        return jsonify({"error": "Version conflict."}), 409
    return jsonify(_present(updated, user, leads))
