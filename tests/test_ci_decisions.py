"""Machine API: decisions made in the portal reach Investigate and the gate."""

from __future__ import annotations

import os
from typing import Any

import pytest
from argon2 import PasswordHasher
from flask import Flask
from flask.testing import FlaskClient

from security_console import ci_api_tokens, ci_scans, db
from security_console.auth import install_auth
from security_console.investigate import gate_readiness
from security_console.risk import finding_key

_HASHER = PasswordHasher()
SCAN = "abc123def456"
IMAGE_SCAN = "abc123def457"


def _db_ready() -> bool:
    if os.environ.get("DATABASE_URL", "").strip():
        return True
    return bool(
        os.environ.get("CONSOLE_DB_PASSWORD", "").strip()
        or os.environ.get("CONSOLE_DB_PASSWORD_FILE", "").strip()
    )


pytestmark = pytest.mark.skipif(
    not _db_ready(),
    reason="console database settings are required for decision API tests",
)


def _finding(tool: str, check: str, path: str, line: int | None) -> dict[str, Any]:
    return {
        "tool": tool,
        "check": check,
        "path": path,
        "line": line,
        "severity": "HIGH",
        "finding_class": "security",
    }


FINDINGS = [
    _finding("semgrep", "rule.x", "app.py", 10),
    _finding("semgrep", "rule.x", "app.py", 42),
    _finding("semgrep", "rule.x", "other.py", 1),
    _finding("trivy", "CVE-1", "go.mod", None),
]


@pytest.fixture()
def portal(monkeypatch: pytest.MonkeyPatch) -> FlaskClient:
    db.prepare_database()
    monkeypatch.setenv("CONSOLE_ENV", "development")
    monkeypatch.setenv("COOKIE_SECURE", "0")
    monkeypatch.setenv("CONSOLE_JWT_KEY", "test-jwt-key-must-be-32-characters")
    monkeypatch.delenv("CI_SCAN_TOKEN_FILE", raising=False)
    monkeypatch.setenv("CI_SCAN_TOKEN", "file-token-must-be-long-enough-x")
    monkeypatch.setenv("CI_DECISION_TOKEN_NAMES", "portal, other")
    db.reset_auth_tables()
    db.reset_scan_table()
    ci_scans.reset_ci_rate_limit()
    uid = db.insert_user("boss", _HASHER.hash("boss-password"), "admin")
    project = db.insert_project(
        slug="gl-x-42",
        name="Alpha",
        description="",
        created_by=uid,
        targets=[
            {
                "kind": "repo",
                "target": "https://example.com/alpha.git",
                "key": "repo:https://example.com/alpha.git",
            }
        ],
        group_ids=[],
    )
    base = {
        "target": "repo",
        "repo": "https://example.com/alpha.git",
        "image": "",
        "tools": ["semgrep", "trivy"],
        "status": "done",
        "findings": FINDINGS,
        "sonar": None,
        "phase": "",
        "error": "",
        "created_at": "2026-12-19 12:00:00 UTC",
        "started_at": "2026-12-19 12:00:00 UTC",
        "finished_at": "2026-12-19 12:01:00 UTC",
        "owner": "ci",
        "requested_sha": "a" * 40,
        "commit_sha": "a" * 40,
        "project_id": int(project["id"]),
        "project_slug": "gl-x-42",
        "project_name": "Alpha",
    }
    db.upsert_scan({**base, "id": SCAN})
    db.upsert_scan(
        {
            **base,
            "id": IMAGE_SCAN,
            "target": "image",
            "repo": "",
            "image": "reg/app@sha256:" + "b" * 64,
            "tools": ["trivy"],
            "findings": [
                _finding("trivy", "CVE-9", "/image/image.tar (debian 12)", None),
                _finding("trivy", "CVE-9", "/image/image.tar", 3),
                _finding("trivy", "CVE-9", "usr/bin/x", None),
            ],
        }
    )
    db.upsert_scan({**base, "id": "person000001", "owner": "boss"})
    app = Flask(__name__)
    app.config["TESTING"] = True
    install_auth(app)
    client = app.test_client()
    token, _ = ci_api_tokens.create_token(name="portal", created_by=uid, expires_at=None)
    scanner, _ = ci_api_tokens.create_token(name="gitlab", created_by=uid, expires_at=None)
    client.token = token  # type: ignore[attr-defined]
    client.scanner = scanner  # type: ignore[attr-defined]
    yield client
    db.reset_scan_table()
    db.reset_auth_tables()


def _send(client: FlaskClient, *items: dict[str, Any], token: str = "") -> Any:
    ci_scans.reset_ci_rate_limit()
    base = {
        "scan_id": SCAN,
        "tool": "semgrep",
        "check": "rule.x",
        "path": "app.py",
        "reason": "Only reachable from the internal network.",
        "author": "sara@example.com",
    }
    return client.post(
        "/api/ci/decisions",
        json={"decisions": [{**base, **item} for item in items]},
        headers={"Authorization": "Bearer " + (token or client.token)},  # type: ignore[attr-defined]
    )


def _saved() -> dict[str, dict[str, Any]]:
    return db.list_dispositions("gl-x-42")


def test_only_a_named_token_may_decide(
    portal: FlaskClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = {"status": "accepted_risk"}
    assert _send(portal, item, token="file-token-must-be-long-enough-x").status_code == 403
    assert _send(portal, item, token=portal.scanner).status_code == 403  # type: ignore[attr-defined]
    assert _send(portal, item, token="csc_00000000_nope").status_code == 401
    monkeypatch.delenv("CI_DECISION_TOKEN_NAMES")
    assert _send(portal, item).status_code == 403
    assert _saved() == {}


def test_a_decision_covers_every_line_of_its_file(portal: FlaskClient) -> None:
    reply = _send(portal, {"status": "accepted_risk"})
    assert reply.status_code == 200
    assert reply.get_json() == {"results": [{"matched": 2, "changed": 2}]}
    saved = _saved()
    assert set(saved) == {finding_key(row) for row in FINDINGS[:2]}
    for row in saved.values():
        assert row["status"] == "accepted_risk"
        assert row["updated_by"] == "sara@example.com"
        assert len(row["notes"]) == 1
    ready = gate_readiness(FINDINGS[:2], saved)
    assert ready["ready_for_gate"] is True

    # The same decision again changes nothing, so it can be sent twice.
    again = _send(portal, {"status": "accepted_risk"}).get_json()
    assert again == {"results": [{"matched": 2, "changed": 0}]}
    events = [row for row in db.list_audit_events(limit=20) if row["action"] == "ci.decision"]
    assert len(events) == 1


def test_a_scan_fills_only_what_is_missing(portal: FlaskClient) -> None:
    key = finding_key(FINDINGS[0])
    _send(portal, {"status": "false_positive"})
    db.upsert_disposition(
        project_key="gl-x-42",
        finding_key=key,
        status="true_positive",
        reason="Checked here by hand.",
        assignee_user_id=None,
        updated_by="boss",
        updated_by_user_id=None,  # type: ignore[arg-type]
        scan_id=SCAN,
    )
    reply = _send(portal, {"status": "false_positive", "only_missing": True})
    assert reply.get_json()["results"][0]["changed"] == 0
    assert _saved()[key]["status"] == "true_positive"


def test_a_note_keeps_the_decision(portal: FlaskClient) -> None:
    key = finding_key(FINDINGS[0])
    _send(portal, {"status": "accepted_risk"})
    reply = _send(portal, {"note": True, "reason": "ok"})
    assert reply.get_json()["results"][0]["changed"] == 2
    row = _saved()[key]
    assert row["status"] == "accepted_risk"
    assert row["reason"] == "Only reachable from the internal network."
    assert [note["reason"] for note in row["notes"]][0] == "ok"

    _send(portal, {"note": True, "reason": "Who owns this?", "tool": "trivy", "check": "CVE-1", "path": "go.mod"})
    assert _saved()[finding_key(FINDINGS[3])]["status"] == "needs_review"


def test_people_are_matched_by_email(portal: FlaskClient) -> None:
    uid = db.insert_user("402iti009", _HASHER.hash("some-password"), "developer")
    _send(portal, {"status": "needs_review", "assignee": "402iti009@corp.example"})
    row = _saved()[finding_key(FINDINGS[0])]
    assert row["assignee_user_id"] == uid
    _send(portal, {"status": "needs_review", "assignee": "nobody@corp.example"})
    assert _saved()[finding_key(FINDINGS[0])]["assignee_user_id"] is None


def test_class_is_overridden(portal: FlaskClient) -> None:
    reply = _send(portal, {"finding_class": "quality"})
    assert reply.get_json()["results"][0]["changed"] == 2
    overrides = db.list_class_overrides("gl-x-42")
    assert overrides[finding_key(FINDINGS[1])]["finding_class"] == "quality"
    assert _send(portal, {"finding_class": "quality"}).get_json()["results"][0]["changed"] == 0


def test_an_image_finding_without_a_place(portal: FlaskClient) -> None:
    reply = _send(
        portal,
        {"scan_id": IMAGE_SCAN, "tool": "trivy", "check": "CVE-9", "path": "", "status": "true_positive"},
    )
    assert reply.get_json() == {"results": [{"matched": 2, "changed": 2}]}


def test_wrong_requests_write_nothing(portal: FlaskClient) -> None:
    good = {"status": "true_positive"}
    for bad in (
        {"status": "open"},
        {"status": "accepted_risk", "reason": "short"},
        {"status": "true_positive", "finding_class": "quality"},
        {},
        {"note": True, "reason": ""},
        {"status": "true_positive", "author": ""},
        {"status": "true_positive", "path": 7},
    ):
        assert _send(portal, good, bad).status_code == 400, bad
    assert _send(portal).status_code == 400
    assert _send(portal, *[good] * 101).status_code == 400
    # Neither a missing scan nor one a person started is written to.
    reply = _send(portal, {**good, "scan_id": "nope"}, {**good, "scan_id": "person000001"})
    assert reply.get_json()["results"] == [{"matched": 0, "changed": 0}] * 2
    assert _saved() == {}


def _made_here(client: FlaskClient, query: str = "", token: str = "") -> Any:
    ci_scans.reset_ci_rate_limit()
    return client.get(
        "/api/ci/decisions" + query,
        headers={"Authorization": "Bearer " + (token or client.token)},  # type: ignore[attr-defined]
    )


def _decide_here(key: str, status: str, reason: str, scan: str = SCAN) -> None:
    boss = db.find_portal_user("boss")
    assert boss is not None
    db.upsert_disposition(
        project_key="gl-x-42",
        finding_key=key,
        status=status,
        reason=reason,
        assignee_user_id=int(boss["id"]),
        updated_by="boss",
        updated_by_user_id=int(boss["id"]),
        scan_id=scan,
    )


def _age_decisions() -> None:
    """Rows of the last seconds are held back, so make these older."""

    with db.connect() as conn:
        for table in ("finding_disposition_notes", "finding_class_override_events"):
            conn.execute(
                f"UPDATE {table} SET created_at = created_at - interval '1 minute' "  # noqa: S608
                "WHERE created_at > now() - interval '30 seconds'"
            )
        conn.commit()


@pytest.fixture()
def linked(portal: FlaskClient) -> FlaskClient:
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO project_gitlab_links (project_id, gitlab_base_url, gitlab_project_id)"
            " SELECT id, 'https://git.example.com', 42 FROM projects WHERE slug = 'gl-x-42'"
        )
        conn.commit()
    return portal


def test_the_portal_reads_what_people_decide_here(linked: FlaskClient) -> None:
    # What the portal wrote itself does not come back.
    _send(linked, {"status": "needs_review"}, {"finding_class": "quality"})
    _age_decisions()
    nothing = _made_here(linked).get_json()
    assert nothing["decisions"] == []
    assert nothing["more"] is False
    assert nothing["now"].endswith("+00:00")

    _decide_here(finding_key(FINDINGS[0]), "accepted_risk", "Internal network only.")
    assert _made_here(linked).get_json()["decisions"] == [], "still too fresh"
    _age_decisions()
    reply = _made_here(linked).get_json()
    made = reply["decisions"]
    assert len(made) == 1
    assert made[0].pop("created_at").endswith("+00:00")
    assert made[0] == {
        "kind": "status",
        "gitlab_base_url": "https://git.example.com",
        "gitlab_project_id": 42,
        "tool": "semgrep",
        "check": "rule.x",
        "path": "app.py",
        "value": "accepted_risk",
        "reason": "Internal network only.",
        "author": "boss",
        "assignee": "boss",
        "scan_id": SCAN,
        "lines": {"accepted_risk": 1, "needs_review": 1},
    }

    # The next question starts where this answer ended.
    query = f"?after={reply['after']}&after_class={reply['after_class']}"
    assert _made_here(linked, query).get_json()["decisions"] == []
    _decide_here(finding_key(FINDINGS[1]), "accepted_risk", "Internal network only.")
    db.upsert_class_override(
        project_key="gl-x-42",
        finding_key=finding_key(FINDINGS[3]),
        finding_class="operational",
        reason="Only a build tool uses it.",
        updated_by="boss",
        updated_by_user_id=None,
        scan_id=SCAN,
    )
    _age_decisions()
    made = _made_here(linked, query).get_json()["decisions"]
    assert [(row["kind"], row["value"], row["lines"]) for row in made] == [
        ("class", "operational", {"operational": 1}),
        ("status", "accepted_risk", {"accepted_risk": 2}),
    ]


def test_an_image_finding_is_read_without_our_file_name(linked: FlaskClient) -> None:
    key = finding_key(_finding("trivy", "CVE-9", "/image/image.tar (debian 12)", None))
    _decide_here(key, "true_positive", "Seen in the image.", IMAGE_SCAN)
    _age_decisions()
    made = _made_here(linked).get_json()["decisions"]
    assert [(row["path"], row["lines"]) for row in made] == [("", {"true_positive": 1, "": 1})]


def test_a_long_list_comes_in_parts(
    linked: FlaskClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("security_console.ci_decisions.READ_LIMIT", 2)
    for row in FINDINGS[:3]:
        _decide_here(finding_key(row), "true_positive", "Seen in the code.")
    _age_decisions()
    first = _made_here(linked).get_json()
    assert (len(first["decisions"]), first["more"]) == (2, True)
    rest = _made_here(linked, f"?after={first['after']}&after_class=0").get_json()
    assert [row["path"] for row in rest["decisions"]] == ["other.py"]
    assert rest["more"] is False


def test_only_decisions_of_gitlab_projects_are_read(portal: FlaskClient) -> None:
    _decide_here(finding_key(FINDINGS[0]), "accepted_risk", "Internal network only.")
    _age_decisions()
    assert _made_here(portal).get_json()["decisions"] == []
    assert _made_here(portal, token=portal.scanner).status_code == 403  # type: ignore[attr-defined]
    assert _made_here(portal, "?after=x").status_code == 400
