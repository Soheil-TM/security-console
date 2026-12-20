"""Tasks board, token hints, CI token edits and the connection check."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from argon2 import PasswordHasher
from flask import Flask

from security_console import connection_check, db, hints

_HASHER = PasswordHasher()
_PW = "a-long-test-password"


def _db_ready() -> bool:
    return any(
        os.environ.get(name, "").strip()
        for name in ("DATABASE_URL", "CONSOLE_DB_PASSWORD", "CONSOLE_DB_PASSWORD_FILE")
    )


@pytest.fixture()
def world(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    if not _db_ready():
        pytest.skip("database required")
    monkeypatch.setenv("CONSOLE_ENV", "development")
    monkeypatch.setenv("COOKIE_SECURE", "0")
    monkeypatch.setenv("CONSOLE_JWT_KEY", "test-jwt-key-must-be-32-characters")
    monkeypatch.setenv("CI_DECISION_TOKEN_NAMES", "gitlab")
    db.prepare_database()
    from security_console.auth import install_auth, prepare_auth

    prepare_auth()
    db.reset_auth_tables()
    ids = {
        name: db.insert_user(name, _HASHER.hash(_PW), role)
        for name, role in (
            ("boss", "super_admin"),
            ("lead", "developer"),
            ("dev", "developer"),
            ("outsider", "developer"),
        )
    }
    group = db.insert_group(
        "Core",
        "",
        ids["lead"],
        [],
        [(ids["lead"], True), (ids["dev"], False)],
        "lead",
        "",
    )
    app = Flask(__name__)
    install_auth(app)

    def sign_in(name: str) -> Any:
        client = app.test_client()
        reply = client.post(
            "/api/auth/login", json={"username": name, "password": _PW}
        )
        assert reply.status_code == 200, reply.get_json()
        cookie = client.get_cookie("csrf_token")
        assert cookie is not None
        client.environ_base["HTTP_X_CSRF_TOKEN"] = cookie.value
        return client

    return {"ids": ids, "group": group, "as": sign_in}


def _new_task(world: dict[str, Any], client: Any, **extra: Any) -> dict[str, Any]:
    reply = client.post(
        "/api/tasks", json={"group_id": world["group"], "title": "Fix it", **extra}
    )
    assert reply.status_code == 201, reply.get_json()
    return reply.get_json()


def test_task_goes_from_lead_to_dev_and_back(world: dict[str, Any]) -> None:
    lead, dev = world["as"]("lead"), world["as"]("dev")
    task = _new_task(
        world,
        lead,
        assignee_user_id=world["ids"]["dev"],
        priority="urgent",
        due_date="2027-01-15",
    )
    assert task["assignee_username"] == "dev" and task["due_date"] == "2027-01-15"
    board = dev.get("/api/tasks/board").get_json()
    assert board["tasks"][0]["steps"] == ["in_progress"]
    assert board["tasks"][0]["can_edit"] is False
    url = f"/api/tasks/{task['id']}"
    moved = dev.post(url + "/transition", json={"status": "in_progress", "version": 1})
    assert moved.status_code == 200
    moved = dev.post(url + "/transition", json={"status": "submitted", "version": 2})
    assert moved.get_json()["steps"] == []
    seen = lead.get("/api/tasks/board").get_json()["tasks"][0]
    assert seen["waits_for_me"] is True
    assert lead.post(url + "/comments", json={"text": "Good"}).status_code == 201
    done = lead.post(url + "/transition", json={"status": "approved", "version": 3})
    assert done.get_json()["steps"] == ["in_progress"]
    events = [row["event"] for row in dev.get(url).get_json()["events"]]
    assert events == ["created", "start", "submit", "comment", "approve"]


def test_nobody_approves_their_own_task(world: dict[str, Any]) -> None:
    lead = world["as"]("lead")
    task = _new_task(world, lead)
    url = f"/api/tasks/{task['id']}/transition"
    lead.post(url, json={"status": "in_progress", "version": 1})
    sent = lead.post(url, json={"status": "submitted", "version": 2}).get_json()
    assert sent["needs_other_lead"] is True
    assert lead.post(url, json={"status": "approved", "version": 3}).status_code == 403
    boss = world["as"]("boss")
    assert boss.post(url, json={"status": "approved", "version": 3}).status_code == 200


def test_edit_checks_scope_members_and_version(world: dict[str, Any]) -> None:
    lead, outsider = world["as"]("lead"), world["as"]("outsider")
    task = _new_task(world, lead)
    url = f"/api/tasks/{task['id']}"
    assert outsider.get(url).status_code == 404
    assert outsider.post(url + "/comments", json={"text": "x"}).status_code == 404
    assert outsider.get("/api/tasks/board").get_json()["tasks"] == []
    bad = {"version": 1, "assignee_user_id": world["ids"]["outsider"]}
    assert lead.patch(url, json=bad).status_code == 400
    good = {"version": 1, "assignee_user_id": world["ids"]["dev"], "priority": "high"}
    assert lead.patch(url, json=good).get_json()["version"] == 2
    stale = {"version": 1, "title": "Late"}
    assert lead.patch(url, json=stale).status_code == 409
    rename = {"version": 2, "title": "x"}
    assert world["as"]("dev").patch(url, json=rename).status_code == 403


def test_active_ci_token_can_change_name_and_expiry(world: dict[str, Any]) -> None:
    boss = world["as"]("boss")
    form = {"name": "runner", "never": True}
    made = boss.post("/api/ci/tokens", json=form).get_json()
    url = f"/api/ci/tokens/{made['id']}"
    later = (datetime.now(UTC) + timedelta(days=20)).isoformat()
    reply = boss.patch(url, json={"name": "runner two", "expires_at": later})
    assert reply.status_code == 200 and reply.get_json()["prefix"] == made["prefix"]
    from security_console.ci_api_tokens import verify_presented_token

    assert verify_presented_token(made["token"])["name"] == "runner two"
    assert boss.patch(url, json={"name": "runner two"}).status_code == 400
    past = {"name": "runner two", "expires_at": "2020-01-01T00:00:00+00:00"}
    assert boss.patch(url, json=past).status_code == 400
    # The decision right hangs on the name, so a rename may not hand it out.
    assert boss.patch(url, json={"name": "gitlab", "never": True}).status_code == 409
    assert world["as"]("dev").patch(url, json=form).status_code == 403
    boss.post(url + "/revoke")
    assert boss.patch(url, json={"name": "again", "never": True}).status_code == 409


def test_connection_list_shows_only_a_hint(world: dict[str, Any]) -> None:
    with db.connect() as conn:
        conn.execute("DELETE FROM integrations")
        conn.commit()
    secret = "glpat-ABCDEFGHIJ1234567890"
    db.insert_integration("gitlab", "Git", "https://git.example.com", "", secret, "")
    reply = world["as"]("boss").get("/api/integrations")
    assert reply.get_json()[0]["secret_hint"] == {"start": "glpa", "end": "7890"}
    assert secret not in reply.get_data(as_text=True)
    seen = world["as"]("dev").get("/api/integrations").get_json()
    assert seen[0]["secret_hint"] is None


def test_short_secret_shows_less() -> None:
    assert hints.secret_hint("abcdefgh") == {"start": "a", "end": "h"}
    assert hints.secret_hint("") is None
    assert hints.certificate_hint("nonsense") is None


def test_connection_check_needs_permission_and_hides_errors(
    world: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert world["as"]("dev").get("/api/connection-check/database").status_code == 403
    boss = world["as"]("boss")
    assert boss.get("/api/connection-check/nothing").status_code == 404
    assert boss.get("/api/connection-check/database").get_json()["state"] == "ok"

    def boom() -> dict[str, Any]:
        raise RuntimeError("secret detail")

    monkeypatch.setitem(connection_check._CHECKS, "scanner", boom)
    reply = boss.get("/api/connection-check/scanner")
    assert reply.status_code == 200 and reply.get_json()["state"] == "bad"
    assert "secret detail" not in reply.get_data(as_text=True)
