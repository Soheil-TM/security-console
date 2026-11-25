"""The UI cache must follow a scan finished by another console process."""

from __future__ import annotations

import importlib
import sys

import pytest


@pytest.fixture()
def console(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("CONSOLE_SKIP_BOOT", "1")
    monkeypatch.setenv("CONSOLE_ENV", "development")
    monkeypatch.setenv("COOKIE_SECURE", "0")
    monkeypatch.setenv("CONSOLE_JWT_KEY", "test-jwt-key-must-be-32-characters")
    sys.modules.pop("app", None)
    module = importlib.import_module("app")
    module.app.config["TESTING"] = True
    module.scans.clear()
    return module


def test_refresh_replaces_queued_cache_when_db_is_done(console) -> None:
    scan_id = "35b2969b2a3f"
    console.scans[scan_id] = {
        "id": scan_id,
        "status": "queued",
        "phase": "",
        "findings": [],
        "tool_results": [],
        "error": "",
    }
    done = {
        "id": scan_id,
        "status": "done",
        "phase": "",
        "findings": [{"tool": "semgrep", "severity": "HIGH"}],
        "tool_results": [{"tool": "semgrep", "status": "ok"}],
        "error": "",
    }

    def lookup(requested: str) -> dict:
        assert requested == scan_id
        return done

    console.db.get_scan_row = lookup
    console._refresh_active_scans()

    assert console.scans[scan_id]["status"] == "done"
    assert console.scans[scan_id]["findings"] == done["findings"]


def test_refresh_keeps_local_running_row(console) -> None:
    scan_id = "aaaaaaaaaaaa"
    running = {
        "id": scan_id,
        "status": "running",
        "phase": "Semgrep",
        "findings": [],
        "tool_results": [],
        "error": "",
    }
    console.scans[scan_id] = running

    def lookup(_requested: str) -> dict:
        return {"id": scan_id, "status": "queued", "phase": ""}

    console.db.get_scan_row = lookup
    console._refresh_active_scans()

    assert console.scans[scan_id] is running
    assert console.scans[scan_id]["phase"] == "Semgrep"


def test_refresh_adopts_running_row_claimed_elsewhere(console) -> None:
    scan_id = "bbbbbbbbbbbb"
    console.scans[scan_id] = {"id": scan_id, "status": "queued", "phase": ""}
    claimed = {"id": scan_id, "status": "running", "phase": "clone"}

    console.db.get_scan_row = lambda _requested: claimed
    console._refresh_active_scans()

    assert console.scans[scan_id]["status"] == "running"
    assert console.scans[scan_id]["phase"] == "clone"


def test_refresh_leaves_finished_cache_alone(console) -> None:
    scan_id = "cccccccccccc"
    done = {"id": scan_id, "status": "done", "phase": ""}
    console.scans[scan_id] = done

    def lookup(_requested: str) -> dict:
        raise AssertionError("finished scans are not re-read")

    console.db.get_scan_row = lookup
    console._refresh_active_scans()

    assert console.scans[scan_id] is done
