"""CI image scans: GitLab confirms ownership, so digests need no registration."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest
from flask.testing import FlaskClient
from test_gitlab_ci import (
    _BASE,
    _SHA,
    _ci_headers,
    _fake_project_payload,
    ci_client,  # noqa: F401 — shared fixture
    pytestmark_db,
)

from security_console import db
from security_console.gitlab_ci import UNAVAILABLE, _unavailable

_GET = "security_console.gitlab_ci._gitlab_get_json"
_PREFIX = "registry.example.com:5050/team/app"
_DIGEST = "@sha256:" + "b" * 64


def _gitlab(prefix: str | None = _PREFIX) -> Any:
    def fake_get(url: str, *, token: str, ca_pem: str) -> dict[str, Any]:
        if "/repository/commits/" in url:
            return {"id": _SHA}
        payload = _fake_project_payload()
        if prefix is not None:
            payload["container_registry_image_prefix"] = prefix
        return payload

    return fake_get


def _link_project(client: FlaskClient) -> str:
    """Create the GitLab-linked project the way a repository scan does."""

    with patch(_GET, side_effect=_gitlab()):
        created = client.post(
            "/api/ci/scans",
            headers=_ci_headers(),
            json={
                "gitlab_base_url": _BASE,
                "gitlab_project_id": 42,
                "requested_sha": _SHA,
                "force": True,
            },
        )
    assert created.status_code == 202, created.get_data(as_text=True)
    return str(created.get_json()["project_slug"])


def _scan_image(client: FlaskClient, slug: str, image: str) -> Any:
    return client.post(
        "/api/ci/scans",
        headers=_ci_headers(),
        json={"project": slug, "target": "image", "image": image, "force": True},
    )


@pytestmark_db
@pytest.mark.parametrize("suffix", ["", "/api", "/nested/worker"])
def test_owned_digest_is_queued_without_registration(
    ci_client: FlaskClient,  # noqa: F811
    suffix: str,
) -> None:
    slug = _link_project(ci_client)
    image = _PREFIX + suffix + _DIGEST
    with patch(_GET, side_effect=_gitlab()):
        created = _scan_image(ci_client, slug, image)
    assert created.status_code == 202, created.get_data(as_text=True)
    body = created.get_json()
    assert body["target"] == "image"
    assert body["image"] == image
    assert body["tools"] == ["trivy"]
    assert body["project_slug"] == slug
    project = db.get_project_by_slug(slug)
    assert project is not None
    # Schedules scan every stored target, so digests must not pile up there.
    assert [item["kind"] for item in project["targets"]] == ["repo"]


@pytestmark_db
@pytest.mark.parametrize(
    "image",
    [
        "registry.example.com:5050/team/other" + _DIGEST,
        "registry.example.com:5050/team/app-evil" + _DIGEST,
        "registry.example.com:5050/team" + _DIGEST,
        "evil.example.com/team/app" + _DIGEST,
        "team/app" + _DIGEST,
        _PREFIX + ":latest",
        _PREFIX + "/api:1.0" + _DIGEST,
        _PREFIX,
        _PREFIX + "/../other" + _DIGEST,
        "sha256:" + "b" * 64,
    ],
)
def test_foreign_or_movable_image_is_refused(
    ci_client: FlaskClient,  # noqa: F811
    image: str,
) -> None:
    slug = _link_project(ci_client)
    with patch(_GET, side_effect=_gitlab()):
        refused = _scan_image(ci_client, slug, image)
    assert refused.status_code == 400, refused.get_data(as_text=True)
    assert refused.get_json()["error"] == "That target is not part of this project."


@pytestmark_db
@pytest.mark.parametrize("prefix", [None, "", "/"])
def test_missing_registry_prefix_fails_closed(
    ci_client: FlaskClient,  # noqa: F811
    prefix: str | None,
) -> None:
    slug = _link_project(ci_client)
    with patch(_GET, side_effect=_gitlab(prefix)):
        refused = _scan_image(ci_client, slug, _PREFIX + _DIGEST)
    assert refused.status_code == 400


@pytestmark_db
def test_gitlab_failure_fails_closed(
    ci_client: FlaskClient,  # noqa: F811
) -> None:
    slug = _link_project(ci_client)
    with patch(_GET, side_effect=_unavailable("gitlab_unreachable")):
        refused = _scan_image(ci_client, slug, _PREFIX + _DIGEST)
    assert refused.status_code == 403
    assert refused.get_json()["error"] == UNAVAILABLE


@pytestmark_db
def test_unlinked_project_still_needs_a_registered_image(
    ci_client: FlaskClient,  # noqa: F811
) -> None:
    db.insert_project(
        slug="manual",
        name="Manual",
        description="",
        created_by=None,
        targets=[
            {"kind": "image", "target": "nginx:1.27", "key": "image:nginx:1.27"}
        ],
        group_ids=[],
    )
    with patch(_GET, side_effect=AssertionError("GitLab must not be called")):
        listed = _scan_image(ci_client, "manual", "nginx:1.27")
        foreign = _scan_image(ci_client, "manual", _PREFIX + _DIGEST)
    assert listed.status_code == 202, listed.get_data(as_text=True)
    assert foreign.status_code == 400
