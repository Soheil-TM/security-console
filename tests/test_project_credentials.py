"""Regression tests for repository-scoped GitLab scan credentials."""
from security_console import gitlab_ci as ci
from security_console import integrations


def test_scoped_gitlab_connection(monkeypatch):
    base = "https://git.example"
    repo = base + "/team/app.git"
    scoped = {"kind": "gitlab", "base_url": repo, "secret": "scoped"}
    default = {"kind": "gitlab", "base_url": base, "secret": "default"}
    saved = [scoped, default]
    monkeypatch.setattr(ci.db, "integration_secrets", lambda: saved)
    project = {"gitlab": {"base_url": base, "project_id": 1, "path": "team/app"}}
    monkeypatch.setattr(ci.db, "get_project_by_slug", lambda slug: project)
    assert ci.find_gitlab_integration(base, 1) == scoped
    assert ci.find_gitlab_integration(base, 2) == default
    assert ci.find_gitlab_integration(base) == default
    assert ci.find_gitlab_integration("https://other.example", 1) is None
    assert integrations.credentials_for({"repo": repo}) == {
        "clone_token": "scoped", "clone_style": "basic"
    }
    for other in [repo + "/nested", base + "/team/app-next.git"]:
        assert integrations.credentials_for({"repo": other}) == {
            "clone_token": "default",
            "clone_style": "basic",
        }
    project.clear()
    assert ci.find_gitlab_integration(base, 1) == default
    saved.remove(default)
    assert ci.find_gitlab_integration(base) is None
    assert ci.find_gitlab_integration(base, 1) is None
