"""Connection forms and how a scan finds the saved GitLab, GitHub, or registry."""

from __future__ import annotations

import pytest

from security_console.integrations import (
    _registry_bearer_token,
    ca_for,
    credentials_for,
    join_registry_image,
    matching_github,
    matching_gitlab,
    matching_registry,
    parse_integration,
    registry_prefix,
)
from security_console.jobs import JobError, parse_job


def test_parse_integration_keeps_a_gitlab_address() -> None:
    parsed, error = parse_integration(
        {
            "kind": "gitlab",
            "name": "  Internal  ",
            "base_url": "https://gitlab.example.com/",
            "secret": "glpat-secret-token",
        },
        secret_required=True,
    )

    assert error == ""
    assert parsed is not None
    assert parsed["name"] == "Internal"
    assert parsed["base_url"] == "https://gitlab.example.com"
    assert parsed["username"] == ""


def test_parse_integration_keeps_a_github_address() -> None:
    parsed, error = parse_integration(
        {
            "kind": "github",
            "name": "Public GitHub",
            "base_url": "https://github.com/",
            "secret": "ghp_secret_token_12",
        },
        secret_required=True,
    )

    assert error == ""
    assert parsed is not None
    assert parsed["kind"] == "github"
    assert parsed["base_url"] == "https://github.com"
    assert parsed["username"] == ""


def test_parse_integration_rejects_unknown_kind() -> None:
    parsed, error = parse_integration(
        {
            "kind": "bitbucket",
            "name": "Other",
            "base_url": "https://bitbucket.example.com",
            "secret": "bb-secret-token",
        },
        secret_required=True,
    )

    assert parsed is None
    assert error == "Connection type is invalid."


def test_parse_integration_rejects_a_registry_without_a_user() -> None:
    parsed, error = parse_integration(
        {
            "kind": "registry",
            "name": "Registry",
            "base_url": "192.168.1.20:5000",
            "secret": "registry-secret",
        },
        secret_required=True,
    )

    assert parsed is None
    assert error == "Username is invalid."


def test_a_repository_uses_the_longest_gitlab_match() -> None:
    rows = [
        {"kind": "gitlab", "base_url": "https://gitlab.example.com", "secret": "a"},
        {
            "kind": "gitlab",
            "base_url": "https://gitlab.example.com/team",
            "secret": "b",
        },
    ]

    match = matching_gitlab("https://gitlab.example.com/team/app.git", rows)

    assert match is not None
    assert match["secret"] == "b"
    assert matching_gitlab("https://github.com/org/app.git", rows) is None


def test_a_sibling_path_does_not_take_the_gitlab_token() -> None:
    rows = [
        {
            "kind": "gitlab",
            "base_url": "https://gitlab.example.com/team",
            "secret": "team",
        },
        {"kind": "gitlab", "base_url": "", "secret": "blank"},
    ]

    stolen = matching_gitlab(
        "https://gitlab.example.com/team-other/app.git",
        rows,
    )
    kept = matching_gitlab("https://gitlab.example.com/team/app.git", rows)

    assert stolen is None
    assert kept is not None
    assert kept["secret"] == "team"


def test_a_repository_uses_the_longest_github_match() -> None:
    rows = [
        {"kind": "github", "base_url": "https://github.com", "secret": "gh-a"},
        {
            "kind": "github",
            "base_url": "https://github.com/org",
            "secret": "gh-b",
        },
        {"kind": "gitlab", "base_url": "https://github.com", "secret": "gl"},
    ]

    match = matching_github("https://github.com/org/app.git", rows)

    assert match is not None
    assert match["secret"] == "gh-b"
    assert matching_github("https://gitlab.example.com/team/app.git", rows) is None


def test_credentials_for_github_sets_basic_clone_style(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "security_console.integrations.db.integration_secrets",
        lambda: [
            {
                "kind": "github",
                "base_url": "https://github.com",
                "secret": "ghp_secret_token_12",
                "ca_cert": "",
            }
        ],
    )

    found = credentials_for(
        {"target": "repo", "repo": "https://github.com/org/app.git", "image": ""}
    )

    assert found["clone_token"] == "ghp_secret_token_12"
    assert found["clone_style"] == "basic"


def test_credentials_for_gitlab_sets_basic_clone_style(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "security_console.integrations.db.integration_secrets",
        lambda: [
            {
                "kind": "gitlab",
                "base_url": "https://gitlab.example.com",
                "secret": "glpat-secret-token",
                "ca_cert": "",
            }
        ],
    )

    found = credentials_for(
        {
            "target": "repo",
            "repo": "https://gitlab.example.com/team/app.git",
            "image": "",
        }
    )

    assert found["clone_token"] == "glpat-secret-token"
    assert found["clone_style"] == "basic"


def test_ca_for_trusts_the_saved_gitlab_signer_without_the_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "security_console.integrations.db.integration_secrets",
        lambda: [
            {
                "kind": "gitlab",
                "base_url": "https://192.168.114.73",
                "secret": "glpat-secret-token",
                "ca_cert": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            }
        ],
    )

    found = ca_for(
        {
            "target": "repo",
            "repo": "https://192.168.114.73/taban/bargh-news.git",
            "image": "",
        }
    )

    assert found == {
        "ca_cert": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    }
    assert "clone_token" not in found


def test_ca_for_does_not_trust_a_different_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "security_console.integrations.db.integration_secrets",
        lambda: [
            {
                "kind": "gitlab",
                "base_url": "https://192.168.114.73",
                "secret": "glpat-secret-token",
                "ca_cert": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            }
        ],
    )

    found = ca_for(
        {
            "target": "repo",
            "repo": "https://gitlab.example.com/team/app.git",
            "image": "",
        }
    )

    assert found == {}


def test_an_image_name_is_prefixed_with_the_registry() -> None:
    assert registry_prefix("https://192.168.1.20:5000/") == "192.168.1.20:5000"
    assert join_registry_image("192.168.1.20:5000", "team/app:1") == (
        "192.168.1.20:5000/team/app:1"
    )
    assert (
        join_registry_image("192.168.1.20:5000", "192.168.1.20:5000/team/app:1")
        == "192.168.1.20:5000/team/app:1"
    )
    rows = [
        {
            "kind": "registry",
            "base_url": "192.168.1.20:5000",
            "username": "robot",
            "secret": "registry-secret",
        }
    ]

    match = matching_registry("192.168.1.20:5000/team/app:1", rows)

    assert match is not None
    assert match["username"] == "robot"


def test_parse_job_keeps_a_token_out_of_the_repository_url() -> None:
    job = parse_job(
        {
            "id": "abc123def456",
            "target": "repo",
            "repo": "https://gitlab.example.com/team/app.git",
            "tools": ["semgrep"],
            "clone_token": "glpat-secret-token",
            "privileged": True,
        }
    )

    assert job["repo"] == "https://gitlab.example.com/team/app.git"
    assert job["clone_token"] == "glpat-secret-token"
    assert "privileged" not in job
    with pytest.raises(JobError):
        parse_job(
            {
                "id": "abc123def456",
                "target": "repo",
                "repo": "https://gitlab.example.com/team/app.git",
                "tools": ["semgrep"],
                "clone_token": "has a space",
            }
        )


def test_bearer_realm_cannot_leave_the_registry_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, str] = {}

    monkeypatch.setattr(
        "security_console.integrations.clone_pins",
        lambda _url: ["registry.example:443:203.0.113.10"],
    )

    def fake_http(url: str, **kwargs: object) -> tuple[int, dict[str, str]]:
        headers = kwargs.get("headers")
        auth = ""
        if isinstance(headers, dict):
            auth = str(headers.get("Authorization") or "")
        seen["url"] = url
        seen["auth"] = auth
        return 200, {"token": "issued"}

    monkeypatch.setattr("security_console.integrations._http", fake_http)
    stolen = _registry_bearer_token(
        'Bearer realm="https://evil.example/token",service="registry"',
        "robot",
        "registry-secret",
        "",
        "https://registry.example",
    )
    downgraded = _registry_bearer_token(
        'Bearer realm="http://registry.example/token",service="registry"',
        "robot",
        "registry-secret",
        "",
        "https://registry.example",
    )
    userinfo = _registry_bearer_token(
        'Bearer realm="https://robot:secret@registry.example/token"',
        "robot",
        "registry-secret",
        "",
        "https://registry.example",
    )
    internal = _registry_bearer_token(
        'Bearer realm="http://10.9.9.9/latest",service="registry"',
        "robot",
        "registry-secret",
        "",
        "http://10.1.2.3:5000",
    )

    assert stolen == ""
    assert downgraded == ""
    assert userinfo == ""
    assert internal == ""
    assert seen == {}

    issued = _registry_bearer_token(
        'Bearer realm="https://registry.example/jwt/auth",service="registry"',
        "robot",
        "registry-secret",
        "",
        "https://registry.example",
    )

    assert issued == "issued"
    assert seen["url"].startswith("https://registry.example/jwt/auth?")
    assert "registry-secret" not in seen["url"]
    assert seen["auth"].startswith("Basic ")


def test_bearer_realm_still_obeys_the_address_pin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "security_console.integrations.clone_pins",
        lambda _url: None,
    )
    called = {"http": False}

    def fake_http(url: str, **kwargs: object) -> tuple[int, dict[str, str]]:
        called["http"] = True
        return 200, {"token": "nope"}

    monkeypatch.setattr("security_console.integrations._http", fake_http)
    token = _registry_bearer_token(
        'Bearer realm="https://registry.example/jwt/auth"',
        "robot",
        "registry-secret",
        "",
        "https://registry.example",
    )

    assert token == ""
    assert called["http"] is False
