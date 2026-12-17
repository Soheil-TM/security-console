"""Run approved scanners. This module is the only place that talks to Docker."""

from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any, cast

from security_console.images import valid_image_ref
from security_console.repos import (
    clone_pins,
    git_clone_args,
    git_env,
    git_fetch_sha_commands,
    git_rev_parse_args,
)
from security_console.runtime import (
    TRIVY_DB_WAIT_SECONDS,
    TRIVY_IMAGE_TMP_BYTES,
    filesystem_spec,
    sonar_spec,
    trivy_image_spec,
    uses_docker_socket,
)
from security_console.trivy import parse_report as parse_trivy_report
from security_console.trivy_db import refresh_trivy_databases

SCAN_TIMEOUT = 600
CHECKOV_TIMEOUT = 1200
IMAGE_SCAN_TIMEOUT = 900
SONAR_TIMEOUT = 900
_DOCKER_CLIENT_TIMEOUT = 1800
_MAX_IMAGE_BYTES = 2 * 1024 * 1024 * 1024
_MAX_REPO_BYTES = 1024 * 1024 * 1024
Phase = Callable[[str], None]
# findings, notes, failures, tool_results
Progress = Callable[
    [list[dict[str, Any]], list[str], list[str], list[dict[str, Any]]],
    None,
]

_TOOL_KEYS = {
    "Semgrep": "semgrep",
    "Checkov": "checkov",
    "Trivy": "trivy",
    "SonarQube": "sonar",
}


class CloneError(RuntimeError):
    """The repository was not checked out at the requested commit."""

    def __init__(self, message: str, reason: str) -> None:
        super().__init__(message)
        self.reason = reason


def execute_job(
    job: dict[str, Any],
    on_phase: Phase | None = None,
    on_progress: Progress | None = None,
) -> dict[str, Any]:
    """Run one scan and return findings. Docker errors become a failed result."""

    requested = str(job.get("requested_sha") or "")

    def phase(name: str) -> None:
        if on_phase is not None:
            on_phase(name)

    def progress(
        findings: list[dict[str, Any]],
        notes: list[str],
        failures: list[str],
        tool_results: list[dict[str, Any]],
    ) -> None:
        if on_progress is not None:
            on_progress(findings, notes, failures, tool_results)

    try:
        if job["target"] == "image":
            result = _image_scan(job, phase)
        else:
            result = _repo_scan(job, phase, progress)
    except CloneError as exc:
        result = _failed(
            RuntimeError(_redact_job(str(exc), job)),
            reason=exc.reason,
        )
    except Exception as exc:
        result = _failed(RuntimeError(_redact_job(str(exc), job)))
    result["requested_sha"] = requested
    return result


def list_images() -> list[dict[str, Any]]:
    """Return tagged local images. The caller already checked permission."""

    from security_console.images import image_rows

    client = _client()
    raw = []
    for image in client.images.list():
        attrs = image.attrs or {}
        raw.append(
            {
                "tags": list(image.tags or []),
                "id": image.id or "",
                "size": int(attrs.get("Size") or 0),
                "created": attrs.get("Created") or "",
            }
        )
    return image_rows(raw)


def _repo_scan(
    job: dict[str, Any],
    phase: Phase,
    progress: Progress | None = None,
) -> dict[str, Any]:
    local_path = _scan_path(job["id"])
    host_path = _host_path(job["id"])
    auth_dir = local_path.parent / (job["id"] + "-auth")
    auth_config = _git_auth_file(auth_dir, job)
    try:
        phase("clone")
        commit_sha = _clone(
            job["repo"],
            local_path,
            str(job.get("requested_sha") or ""),
            auth_config,
        )
        _reject_huge_tree(local_path)
        client = _client()
        findings: list[dict[str, Any]] = []
        notes: list[str] = []
        failures: list[str] = []
        tool_results: list[dict[str, Any]] = []
        sonar: dict[str, Any] | None = None
        if "semgrep" in job["tools"]:
            phase("Semgrep")
            _run_recorded(
                client,
                filesystem_spec("semgrep", host_path),
                SCAN_TIMEOUT,
                findings,
                notes,
                failures,
                tool_results,
                job,
                "Semgrep",
                _parse_semgrep,
                progress,
            )
        if "checkov" in job["tools"]:
            phase("Checkov")
            _run_recorded(
                client,
                filesystem_spec("checkov", host_path),
                CHECKOV_TIMEOUT,
                findings,
                notes,
                failures,
                tool_results,
                job,
                "Checkov",
                _parse_checkov,
                progress,
            )
        if "trivy" in job["tools"]:
            phase("Trivy database")
            db_error = _refresh_trivy_databases(client)
            if db_error:
                notes.append(db_error)
            phase("Trivy")
            _run_recorded(
                client,
                filesystem_spec("trivy", host_path),
                SCAN_TIMEOUT,
                findings,
                notes,
                failures,
                tool_results,
                job,
                "Trivy",
                _parse_trivy,
                progress,
            )
        if "sonar" in job["tools"]:
            phase("SonarQube")
            sonar = _run_sonar(client, host_path, job["id"], job=job)
            sonar_error = str((sonar or {}).get("error") or "").strip()
            if sonar_error:
                classified = _classify_sonar_error(sonar_error)
                tool_results.append(
                    {
                        "tool": "sonar",
                        "status": "failed",
                        "error": classified[:500],
                    }
                )
                failures.append("SonarQube: " + classified[:500])
            else:
                tool_results.append({"tool": "sonar", "status": "ok", "error": ""})
            if progress is not None:
                progress(
                    list(findings),
                    list(notes),
                    list(failures),
                    list(tool_results),
                )
        result = _finish(job["tools"], findings, notes, sonar)
        result["commit_sha"] = commit_sha
        result["tool_results"] = list(tool_results)
        if failures:
            result["status"] = "failed"
            result["error"] = "\n".join(failures)[:2000]
            result["failure_reason"] = "tool_failed"
        else:
            result["failure_reason"] = ""
        return result
    finally:
        if local_path.exists():
            shutil.rmtree(local_path, ignore_errors=True)
        if auth_dir.exists():
            shutil.rmtree(auth_dir, ignore_errors=True)


def _image_scan(job: dict[str, Any], phase: Phase) -> dict[str, Any]:
    image_ref = job["image"]
    if not valid_image_ref(image_ref):
        raise RuntimeError("Image name is invalid.")
    phase("Trivy")
    local_path = _scan_path(job["id"])
    local_path.mkdir(parents=True, exist_ok=True)
    tmp_dir = local_path / "tmp"
    tmp_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(tmp_dir, 0o700)
    archive: Path | None = None
    try:
        client = _client()
        archive_host: str | None = None
        try:
            image = client.images.get(image_ref)
        except _image_not_found():
            image = None
        password = str(job.get("registry_password") or "")
        if image is None and password:
            phase("Pull")
            _pull_image(
                client,
                image_ref,
                str(job.get("registry_username") or ""),
                password,
                ca_cert=str(job.get("ca_cert") or ""),
            )
            try:
                image = client.images.get(image_ref)
            except _image_not_found():
                image = None
            if image is None:
                raise RuntimeError("The registry did not return the image.")
        if image is not None:
            size = int((image.attrs or {}).get("Size") or 0)
            if size > _image_limit():
                raise RuntimeError("Image is larger than the scan limit.")
            local_path.mkdir(parents=True, exist_ok=True)
            archive = local_path / "image.tar"
            written = 0
            with archive.open("wb") as handle:
                for chunk in image.save(named=True):
                    written += len(chunk)
                    if written > _image_limit():
                        raise RuntimeError("Image is larger than the scan limit.")
                    handle.write(chunk)
            archive_host = _host_file(job["id"], "image.tar")
        findings: list[dict[str, Any]] = []
        notes: list[str] = []
        tool_results: list[dict[str, Any]] = []
        phase("Trivy database")
        db_error = _refresh_trivy_databases(client)
        if db_error:
            notes.append(db_error)
        phase("Trivy")
        spec = trivy_image_spec(
            image_ref,
            archive_host_path=archive_host,
            tmp_host_path=_host_file(job["id"], "tmp"),
        )
        try:
            code, stdout, stderr = _run(
                client,
                spec,
                IMAGE_SCAN_TIMEOUT,
                limit_path=tmp_dir,
                limit_bytes=TRIVY_IMAGE_TMP_BYTES,
            )
            summary = _record(findings, "Trivy", _parse_trivy, code, stdout, stderr)
            tool_results.append({"tool": "trivy", "status": "ok", "error": "", "summary": summary})
        except Exception as exc:
            detail = _redact_job(str(exc), job)
            tool_results.append(
                {"tool": "trivy", "status": "failed", "error": detail[:500]}
            )
            result = _failed(RuntimeError(detail), reason="tool_failed")
            result["findings"] = findings
            result["notes"] = notes
            result["tool_results"] = tool_results
            result["error"] = f"Trivy: {detail}"[:2000]
            return result
        result = _finish(job["tools"], findings, notes, None)
        result["commit_sha"] = ""
        result["failure_reason"] = ""
        result["tool_results"] = tool_results
        return result
    finally:
        if local_path.exists():
            shutil.rmtree(local_path, ignore_errors=True)


def _run_sonar(
    client: Any,
    host_path: str,
    scan_id: str,
    *,
    job: dict[str, Any] | None = None,
) -> dict[str, Any]:
    key = ""
    try:
        from security_console.sonar_keys import sonar_key_for_job

        key = sonar_key_for_job(job or {})
        token = _sonar_token()
        _ensure_sonar_project(key, token)
    except Exception as exc:
        # Semgrep and Checkov already ran. A missing token must not discard them.
        detail = str(exc).strip() or type(exc).__name__
        return _empty_sonar(key, detail)
    try:
        token_file = _prepare_sonar_token(scan_id, token)
        spec = sonar_spec(
            host_path,
            project_key=key,
            host_url=_sonar_url(),
            token_file=token_file,
        )
        try:
            large_project = bool(key) and key == os.getenv("SCANNER_SONAR_LARGE_PROJECT_KEY", "")
            if large_project:
                # Analysis and the quality gate can exceed a proxy idle timeout.
                code, stdout, stderr = _run(client, spec, 1800, poll_status=True)
            else:
                code, stdout, stderr = _run(client, spec, SONAR_TIMEOUT)
        except Exception as exc:
            return _empty_sonar(
                key, _classify_sonar_error(_redact(str(exc), token))
            )
        logs = _redact(stdout + "\n" + stderr, token)
        if large_project:
            task_ids = re.findall(r"^SECURITY_CONSOLE_CE_TASK=([A-Za-z0-9_-]{8,100})$", stdout, flags=re.MULTILINE)
            if code != 0 or len(task_ids) != 1:
                return _empty_sonar(key, _sonar_failure_detail(logs, code) or "Missing SonarQube compute task ID.")
            try:
                return _fetch_sonar_summary(key, token, task_id=task_ids[0])
            except Exception as exc:
                return _empty_sonar(key, _redact(str(exc), token)[:1500])
        uploaded = any(
            marker in logs
            for marker in (
                "ANALYSIS SUCCESSFUL",
                "QUALITY GATE STATUS",
                "EXECUTION SUCCESS",
            )
        )
        if not uploaded:
            return _empty_sonar(
                key, _classify_sonar_error(_sonar_failure_detail(logs, code))
            )
        try:
            return _fetch_sonar_summary(key, token)
        except Exception as exc:
            return _empty_sonar(key, _redact(str(exc), token)[:1500])
    finally:
        _remove_sonar_token(scan_id)


def _classify_sonar_error(detail: str) -> str:
    """Tag timeout / OOM / ES failures so the UI shows a clear cause."""

    text = str(detail or "").strip()
    lowered = text.lower()
    if "timed out" in lowered or "timeout" in lowered:
        prefix = "SonarQube timeout: "
    elif (
        "outofmemory" in lowered
        or "java heap space" in lowered
        or "cannot allocate memory" in lowered
        or "bridge server is unresponsive" in lowered
        or "not enough memory" in lowered
    ):
        prefix = "SonarQube out of memory: "
    elif "elasticsearch" in lowered or "fshealth" in lowered:
        prefix = "SonarQube search engine: "
    else:
        return text[:1500]
    if text.lower().startswith(prefix.lower()):
        return text[:1500]
    return (prefix + text)[:1500]


def _ensure_sonar_project(key: str, token: str) -> None:
    """Create the Sonar project when missing. Already-exists is success."""

    import json
    import urllib.error
    import urllib.parse
    import urllib.request

    base = _sonar_url().rstrip("/")
    search = (
        base
        + "/api/projects/search?"
        + urllib.parse.urlencode({"projects": key})
    )
    req = urllib.request.Request(
        search,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            payload = json.loads(response.read().decode("utf-8") or "{}")
    except Exception as exc:
        raise RuntimeError("Could not reach SonarQube to prepare the project.") from exc
    components = payload.get("components") if isinstance(payload, dict) else None
    if isinstance(components, list) and any(
        isinstance(item, dict) and item.get("key") == key for item in components
    ):
        return
    body = urllib.parse.urlencode({"project": key, "name": key}).encode("utf-8")
    create = urllib.request.Request(
        base + "/api/projects/create",
        data=body,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(create, timeout=30) as response:
            response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        if exc.code == 400 and (
            "already" in detail.lower() or "key already exists" in detail.lower()
        ):
            return
        raise RuntimeError(
            f"Could not create the SonarQube project ({exc.code})."
        ) from exc
    except Exception as exc:
        raise RuntimeError("Could not create the SonarQube project.") from exc


_SONAR_LIST_TEXT = 200
_SONAR_FILE_TEXT = 500
_SONAR_ISSUE_CAP = 500
_SONAR_HOTSPOT_CAP = 200


def _sonar_failure_detail(logs: str, code: int) -> str:
    """Prefer the bridge/OOM root line over a truncated stack tail."""

    lines = [line for line in logs.splitlines() if line.strip()]
    markers = (
        "NodeCommandException",
        "Failed to start the bridge server",
        "OutOfMemoryError",
        "Java heap space",
        "ERROR: Error during SonarScanner",
        "EXECUTION FAILURE",
        "Error during SonarScanner Engine",
    )
    for index, line in enumerate(lines):
        if any(marker in line for marker in markers):
            chunk = "\n".join(lines[index : index + 12])
            return chunk[-1500:]
    error_lines = [line for line in lines if " ERROR " in line or line.startswith("ERROR")]
    if error_lines:
        return "\n".join(error_lines[-20:])[-1500:]
    tail = "\n".join(lines[-25:])[-1500:]
    return tail or f"SonarQube finished with code {code}."


def _sonar_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return value[:_SONAR_LIST_TEXT]


def _sonar_file(value: Any, key: str) -> str:
    if not isinstance(value, str):
        return ""
    return value.removeprefix(key + ":")[:_SONAR_FILE_TEXT]


def _sonar_line(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _sonar_issue_list(payload: Any, key: str) -> list[dict[str, Any]]:
    """Keep the open issues from one SonarQube search page."""

    rows = payload.get("issues") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return []
    items: list[dict[str, Any]] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        items.append(
            {
                "file": _sonar_file(item.get("component"), key),
                "line": _sonar_line(item.get("line")),
                "rule": _sonar_text(item.get("rule")),
                "type": _sonar_text(item.get("type")),
                "severity": _sonar_text(item.get("severity")),
                "message": _sonar_text(item.get("message")),
            }
        )
        if len(items) >= _SONAR_ISSUE_CAP:
            break
    return items


def _sonar_hotspot_list(payload: Any, key: str) -> list[dict[str, Any]]:
    """Keep the hotspots still waiting for review."""

    rows = payload.get("hotspots") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return []
    items: list[dict[str, Any]] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        items.append(
            {
                "file": _sonar_file(item.get("component"), key),
                "line": _sonar_line(item.get("line")),
                "rule": _sonar_text(item.get("ruleKey")),
                "message": _sonar_text(item.get("message")),
                "status": _sonar_text(item.get("status")),
                "vulnerabilityProbability": _sonar_text(
                    item.get("vulnerabilityProbability")
                ),
            }
        )
        if len(items) >= _SONAR_HOTSPOT_CAP:
            break
    return items


def _fetch_sonar_summary(key: str, token: str, *, task_id: str = "") -> dict[str, Any]:
    import urllib.error
    import urllib.parse
    import urllib.request

    def sonar_api(path: str, params: dict[str, str]) -> dict[str, Any]:
        url = _sonar_url().rstrip("/") + path + "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(
            url,
            headers={"Authorization": "Bearer " + token},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                payload = json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise RuntimeError(f"SonarQube returned {exc.code}: {detail}") from exc
        if not isinstance(payload, dict):
            raise RuntimeError("SonarQube returned an unexpected response.")
        return payload

    gate_params = {"projectKey": key}
    if task_id:
        deadline = time.monotonic() + 1200
        while True:
            task = sonar_api("/api/ce/task", {"id": task_id}).get("task") or {}
            if task.get("id") != task_id or task.get("componentKey") != key:
                raise RuntimeError("SonarQube returned a different compute task or project.")
            if task.get("status") == "SUCCESS" and task.get("analysisId"):
                gate_params = {"analysisId": task["analysisId"]}
                break
            if task.get("status") not in ("PENDING", "IN_PROGRESS"):
                raise RuntimeError(f"SonarQube compute task {task_id}: {task.get('status')} {task.get('errorMessage', '')}")
            if time.monotonic() >= deadline:
                raise TimeoutError(f"SonarQube compute task {task_id} timed out.")
            time.sleep(8)
    gate = sonar_api("/api/qualitygates/project_status", gate_params)
    if task_id and not (gate.get("projectStatus") or {}).get("status"):
        raise RuntimeError("The completed SonarQube analysis has no quality gate result.")
    measures = sonar_api(
        "/api/measures/component",
        {
            "component": key,
            "metricKeys": "bugs,vulnerabilities,code_smells,security_hotspots",
        },
    )
    values = {
        item.get("metric"): item.get("value")
        for item in measures.get("component", {}).get("measures", [])
        if isinstance(item, dict)
    }

    def number(metric: str) -> int:
        try:
            return int(values.get(metric) or 0)
        except (TypeError, ValueError):
            return 0

    # A failed list lookup must leave the quality gate and the four counts.
    issues: list[dict[str, Any]] = []
    try:
        issues_data = sonar_api(
            "/api/issues/search",
            {
                "componentKeys": key,
                "resolved": "false",
                "ps": "500",
                "p": "1",
            },
        )
        issues = _sonar_issue_list(issues_data, key)
    except Exception:
        issues = []

    hotspots: list[dict[str, Any]] = []
    try:
        hotspots_data = sonar_api(
            "/api/hotspots/search",
            {
                "projectKey": key,
                "status": "TO_REVIEW",
                "ps": "200",
                "p": "1",
            },
        )
        hotspots = _sonar_hotspot_list(hotspots_data, key)
    except Exception:
        hotspots = []

    if task_id:
        latest = sonar_api("/api/project_analyses/search", {"project": key, "ps": "1"}).get("analyses") or []
        if not latest or latest[0].get("key") != gate_params["analysisId"]:
            raise RuntimeError("Project measures do not belong to this SonarQube analysis.")
    return {
        "project_key": key,
        "quality_gate": (gate.get("projectStatus") or {}).get("status") or "",
        "bugs": number("bugs"),
        "vulnerabilities": number("vulnerabilities"),
        "code_smells": number("code_smells"),
        "security_hotspots": number("security_hotspots"),
        "issues": issues,
        "hotspot_list": hotspots,
        "url": _sonar_url().rstrip("/")
        + "/dashboard?id="
        + urllib.parse.quote(key),
        "error": "",
    }


def _empty_sonar(key: str, error: str) -> dict[str, Any]:
    import urllib.parse

    return {
        "project_key": key,
        "quality_gate": "",
        "bugs": 0,
        "vulnerabilities": 0,
        "code_smells": 0,
        "security_hotspots": 0,
        "issues": [],
        "hotspot_list": [],
        "url": _sonar_url().rstrip("/") + "/dashboard?id=" + urllib.parse.quote(key),
        "error": error[:1500],
    }


def _clone(
    repo: str,
    dest: Path,
    requested_sha: str,
    auth_config: str | None = None,
) -> str:
    pins = clone_pins(repo)
    if not pins:
        raise CloneError("Repository URL is not allowed.", "clone_failed")
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    if requested_sha:
        commands = git_fetch_sha_commands(
            repo,
            str(dest),
            requested_sha,
            pins,
            auth_config,
        )
    else:
        commands = [git_clone_args(repo, str(dest), pins, auth_config)]
    if len(commands) == 1 and "clone" in commands[0]:
        completed = _clone_with_retries(commands[0], dest)
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "git failed").strip()
            raise CloneError(detail[-1500:] or "git clone failed", "clone_failed")
    else:
        for command in commands:
            timeout = 600 if "fetch" in command or "clone" in command else 30
            try:
                completed = _run_git(command, timeout)
            except subprocess.TimeoutExpired:
                raise CloneError("git timed out.", "clone_failed") from None
            if completed.returncode != 0:
                detail = (completed.stderr or completed.stdout or "git failed").strip()
                raise CloneError(detail[-1500:] or "git clone failed", "clone_failed")
    return _require_head(dest, requested_sha)


def _clone_with_retries(
    command: list[str],
    dest: Path,
    *,
    attempts: int = 3,
    timeout: int = 600,
) -> subprocess.CompletedProcess[str]:
    """Retry a shallow clone when the network drops mid-transfer."""

    last_timeout: subprocess.TimeoutExpired | None = None
    last = subprocess.CompletedProcess(command, 1, "", "git failed")
    for attempt in range(1, attempts + 1):
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        try:
            last = _run_git(command, timeout)
        except subprocess.TimeoutExpired as exc:
            last_timeout = exc
            continue
        if last.returncode == 0:
            return last
        detail = (last.stderr or last.stdout or "").lower()
        transient = any(
            token in detail
            for token in (
                "timed out",
                "timeout",
                "could not resolve",
                "unable to access",
                "connection reset",
                "unexpected disconnect",
                "recv failure",
                "network is unreachable",
            )
        )
        if not transient or attempt == attempts:
            return last
    if last_timeout is not None:
        raise CloneError("git timed out.", "clone_failed") from last_timeout
    return last


def _run_git(command: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=git_env(os.environ.get("PATH", "")),
        check=False,
    )


def _require_head(dest: Path, requested_sha: str) -> str:
    completed = _run_git(git_rev_parse_args(str(dest)), 30)
    head = completed.stdout.strip().lower() if completed.returncode == 0 else ""
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise CloneError("The cloned revision could not be read.", "clone_failed")
    if requested_sha and head != requested_sha:
        raise CloneError(
            f"SHA mismatch: requested={requested_sha} got={head}",
            "sha_mismatch",
        )
    return head


def _refresh_trivy_databases(client: Any) -> str:
    """Fill the shared cache. A failed mirror does not remove what is there."""

    def run(spec: dict[str, Any]) -> tuple[int, str, str]:
        internal = spec.get("labels", {}).get("security-console.db-source") == "configured-mirror"
        return _run(client, spec, 330 if internal else TRIVY_DB_WAIT_SECONDS)

    return refresh_trivy_databases(run)


def _directory_bytes(path: Path) -> int:
    """Byte size of one directory. Links are not followed."""

    total = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                continue
    return total


def _enforce_directory_limit(
    container: Any,
    path: Path,
    limit: int,
    stop: threading.Event,
    exceeded: threading.Event,
    interval: float = 2,
) -> None:
    """Stop the container when its temporary directory grows past the cap."""

    while not stop.wait(interval):
        if _directory_bytes(path) <= limit:
            continue
        exceeded.set()
        with suppress(Exception):
            container.kill()
        return


def _run_recorded(
    client: Any,
    spec: dict[str, Any],
    timeout: int,
    findings: list[dict[str, Any]],
    notes: list[str],
    failures: list[str],
    tool_results: list[dict[str, Any]],
    job: dict[str, Any],
    name: str,
    parser: Callable[[str], list[dict[str, Any]]],
    progress: Progress | None = None,
) -> None:
    """Run one tool. A timeout or Docker error keeps earlier findings."""

    key = _TOOL_KEYS.get(name, name.lower())
    try:
        code, stdout, stderr = _run(client, spec, timeout)
        if key != "checkov":
            summary = _record(findings, name, parser, code, stdout, stderr)
    except Exception as exc:
        detail = _redact_job(str(exc), job)
        failures.append(f"{name}: {detail}")
        tool_results.append(
            {"tool": key, "status": "failed", "error": detail[:500]}
        )
        if progress is not None:
            progress(
                list(findings),
                list(notes),
                list(failures),
                list(tool_results),
            )
        return
    if key == "checkov":
        _record_checkov(
            findings,
            notes,
            failures,
            tool_results,
            code,
            stdout,
            stderr,
        )
    else:
        tool_results.append({"tool": key, "status": "ok", "error": "", "summary": summary})
    if progress is not None:
        progress(
            list(findings),
            list(notes),
            list(failures),
            list(tool_results),
        )


def _record_checkov(
    findings: list[dict[str, Any]],
    notes: list[str],
    failures: list[str],
    tool_results: list[dict[str, Any]],
    code: int,
    stdout: str,
    stderr: str,
) -> None:
    """Record Checkov findings plus coverage metadata; fail on unusable output."""

    try:
        items, summary, coverage = analyze_checkov(stdout)
    except json.JSONDecodeError:
        detail = "Checkov output was not usable JSON"
        notes.append(detail + ":\n" + (stdout or stderr)[-1500:])
        failures.append("Checkov: " + detail)
        tool_results.append(
            {"tool": "checkov", "status": "failed", "error": detail[:500]}
        )
        return
    findings.extend(items)
    if code not in (0, 1):
        detail = (stderr or "Checkov exited with an error").strip()[-500:]
        notes.append(stderr[-1500:] if stderr else detail)
        failures.append("Checkov: " + detail)
        tool_results.append(
            {"tool": "checkov", "status": "failed", "error": detail[:500]}
        )
        return
    parsing_errors = int(summary.get("parsing_errors") or 0)
    if (
        parsing_errors > 0
        and not items
        and coverage == "no_targets"
    ):
        detail = "Checkov reported parsing errors without evaluated checks"
        notes.append(detail)
        failures.append("Checkov: " + detail)
        tool_results.append(
            {"tool": "checkov", "status": "failed", "error": detail[:500]}
        )
        return
    tool_results.append(
        {
            "tool": "checkov",
            "status": "ok",
            "error": "",
            "coverage": coverage,
            "summary": summary,
        }
    )


def _tool_label(spec: dict[str, Any]) -> str:
    labels = spec.get("labels") or {}
    tool = str(labels.get("security-console.tool") or "").strip().lower()
    names = {
        "semgrep": "Semgrep",
        "checkov": "Checkov",
        "trivy": "Trivy",
        "sonar": "SonarQube",
    }
    return names.get(tool, tool or "Scanner")


def _is_timeout(exc: BaseException) -> bool:
    text = str(exc).lower()
    if "timed out" in text or "timeout" in text or "read timed out" in text:
        return True
    name = type(exc).__name__.lower()
    return "timeout" in name


def _poll_container_exit(container: Any, timeout: int) -> dict[str, int]:
    """Avoid holding an idle Docker HTTP connection while analysis runs."""
    deadline = time.monotonic() + timeout
    while True:
        container.reload()
        state = container.attrs["State"]
        if state["Status"] == "exited":
            return {"StatusCode": int(state["ExitCode"])}
        if state["Status"] == "dead":
            raise RuntimeError("Scanner container entered the dead state.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Scanner container timed out.")
        time.sleep(min(5, remaining))


def _run(
    client: Any,
    spec: dict[str, Any],
    timeout: int,
    *,
    limit_path: Path | None = None,
    limit_bytes: int = 0,
    poll_status: bool = False,
) -> tuple[int, str, str]:
    unsafe = (
        uses_docker_socket(spec)
        or spec.get("privileged")
        or spec.get("network_mode") == "host"
    )
    if unsafe:
        raise RuntimeError("scanner container was rejected")
    _ensure_image(client, spec["image"])
    kwargs = dict(spec)
    image = kwargs.pop("image")
    container = client.containers.run(image, **kwargs)
    stop = threading.Event()
    exceeded = threading.Event()
    watcher = None
    if limit_path is not None and limit_bytes > 0:
        watcher = threading.Thread(
            target=_enforce_directory_limit,
            args=(container, limit_path, limit_bytes, stop, exceeded),
            daemon=True,
        )
        watcher.start()
    try:
        try:
            if poll_status:
                result = _poll_container_exit(container, timeout)
            else:
                result = container.wait(timeout=timeout)
        except Exception as exc:
            with suppress(Exception):
                container.kill()
            if _is_timeout(exc):
                label = _tool_label(spec)
                raise RuntimeError(
                    f"{label} timed out after {timeout} seconds."
                ) from None
            raise
        if exceeded.is_set():
            raise RuntimeError(
                "Image scan temporary files exceeded the size limit."
            )
        stdout = container.logs(stdout=True, stderr=False)
        stderr = container.logs(stdout=False, stderr=True)
        code = result.get("StatusCode", 1) if isinstance(result, dict) else 1
        return (
            int(code),
            stdout.decode("utf-8", "replace"),
            stderr.decode("utf-8", "replace"),
        )
    finally:
        stop.set()
        if watcher is not None:
            watcher.join(timeout=3)
        with suppress(Exception):
            container.remove(force=True)


def _record(
    findings: list[dict[str, Any]],
    name: str,
    parser: Callable[[str], list[dict[str, Any]]],
    code: int,
    stdout: str,
    stderr: str,
) -> dict[str, Any]:
    """A successful process and a valid scanner report are both required."""
    if code != 0:
        if name == "Trivy" and ("first run cannot skip" in stderr.lower() or "db error" in stderr.lower()):
            raise RuntimeError("Trivy vulnerability database is unavailable.")
        raise RuntimeError(f"{name} exited with status {code}.")
    try:
        report = json.loads(stdout)
    except ValueError:
        raise RuntimeError(f"{name} did not return a JSON report.") from None
    if not isinstance(report, dict):
        raise RuntimeError(f"{name} report is invalid.")
    if name == "Trivy":
        results = report.get("Results", [])
        if (report.get("SchemaVersion") != 2 or not report.get("ArtifactName")
                or not report.get("ArtifactType") or not isinstance(results, list)):
            raise RuntimeError("Trivy report is missing artifact metadata.")
        findings.extend(parse_trivy_report(report))
        return {"schema_version": 2, "artifact_type": report["ArtifactType"], "result_count": len(results)}
    if name == "Semgrep" and not isinstance(report.get("results"), list):
        raise RuntimeError("Semgrep report has no results array.")
    findings.extend(parser(stdout))
    return {}


def _finish(
    tools: list[str],
    findings: list[dict[str, Any]],
    notes: list[str],
    sonar: dict[str, Any] | None,
) -> dict[str, Any]:
    sonar_error = (sonar or {}).get("error") or ""
    if tools == ["sonar"] and sonar_error:
        return {
            "findings": findings,
            "notes": notes,
            "sonar": sonar,
            "status": "failed",
            "error": sonar_error,
            "phase": "",
        }
    return {
        "findings": findings,
        "notes": notes,
        "sonar": sonar,
        "status": "done",
        "error": _public_error(notes),
        "phase": "",
    }


def _public_error(notes: list[str]) -> str:
    """Notes the scan page can show. A stale database is not a failed scan."""

    kept = [
        note
        for note in notes
        if note and "Could not refresh the Trivy" not in note
    ]
    return "\n".join(kept)[:2000]


def _git_auth_file(directory: Path, job: dict[str, Any]) -> str | None:
    """Write a git config the clone includes. The token stays out of argv."""

    token = str(job.get("clone_token") or "")
    ca_cert = str(job.get("ca_cert") or "")
    if not token and not ca_cert:
        return None
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    lines = ["[http]"]
    if token and job.get("clone_style") == "basic":
        pair = base64.b64encode(("x-access-token:" + token).encode()).decode()
        lines.append("\textraHeader = Authorization: Basic " + pair)
    elif token:
        lines.append("\textraHeader = PRIVATE-TOKEN: " + token)
    if ca_cert:
        ca_path = directory / "ca.pem"
        ca_path.write_text(ca_cert, encoding="utf-8")
        os.chmod(ca_path, 0o600)
        lines.append("\tsslCAInfo = " + str(ca_path))
    path = directory / "auth.config"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(path, 0o600)
    return str(path)


def _pull_image(client: Any, ref: str, username: str, password: str, ca_cert: str = "") -> None:
    """Pull a private image. Trivy never receives the registry credentials."""

    def pull(auth: dict[str, str]) -> None:
        for item in client.api.pull(ref, stream=True, decode=True, auth_config=auth):
            if isinstance(item, dict) and item.get("error"):
                raise RuntimeError(str(item["error"]))

    try:
        pull({"username": username, "password": password})
        return
    except Exception as exc:
        detail = _hide_secret(str(exc), password)
        if not ca_cert or "certificate signed by unknown authority" not in detail.lower():
            raise RuntimeError(detail) from None

    # Some Docker engines apply the registry CA to manifests but not to OAuth.
    # Use the saved CA for this one repository's pull-token exchange.
    from security_console.registry_pull import repository_pull_token

    bearer = repository_pull_token(ref, username, password, ca_cert)
    try:
        pull({"registrytoken": bearer, "serveraddress": ref.split("/", 1)[0]})
    except Exception as exc:
        raise RuntimeError(_hide_secret(_hide_secret(str(exc), bearer), password)) from None


def _redact_job(text: str, job: dict[str, Any]) -> str:
    hidden = text
    for key in ("clone_token", "registry_password"):
        hidden = _hide_secret(hidden, str(job.get(key) or ""))
    return hidden


def _hide_secret(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "***")
    return text


def _failed(exc: Exception, *, reason: str = "") -> dict[str, Any]:
    text = str(exc).strip() or type(exc).__name__
    return {
        "findings": [],
        "notes": [],
        "sonar": None,
        "tool_results": [],
        "status": "failed",
        "error": text[-2000:],
        "phase": "",
        "requested_sha": "",
        "commit_sha": "",
        "failure_reason": reason,
    }


def _client() -> Any:
    import docker

    return docker.from_env(timeout=_DOCKER_CLIENT_TIMEOUT)


def _ensure_image(client: Any, ref: str) -> None:
    """Pull a pinned scanner image. A local copy is used when the registry fails."""

    try:
        client.images.pull(ref)
    except Exception as pull_error:
        try:
            client.images.get(ref)
        except _image_not_found():
            raise pull_error from None


def _image_not_found() -> type[BaseException]:
    from docker.errors import ImageNotFound

    return cast("type[BaseException]", ImageNotFound)


def _scan_path(scan_id: str) -> Path:
    import re

    if not re.fullmatch(r"[a-f0-9]{12}", scan_id):
        raise RuntimeError("Invalid scan.")
    return Path(os.environ.get("SCAN_DIR", "/scans")) / scan_id


def _host_path(scan_id: str) -> str:
    _scan_path(scan_id)
    root = os.environ.get("HOST_SCAN_DIR", "/var/lib/security-scans")
    return os.path.join(root, scan_id)


def _host_file(scan_id: str, name: str) -> str:
    return os.path.join(_host_path(scan_id), name)


def _sonar_token_dir(scan_id: str) -> Path:
    _scan_path(scan_id)
    return Path(os.environ.get("SCAN_DIR", "/scans")) / f".{scan_id}-sonar"


def _prepare_sonar_token(scan_id: str, token: str) -> str:
    """Write the token where only root on the host can traverse to it.

    The file itself is mode 0444 so the scanner image user can read the bind
    mount. The parent directory is mode 0700. Docker records the path, not
    the file contents, in the container inspect payload.
    """

    directory = _sonar_token_dir(scan_id)
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    path = directory / "token"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400)
    try:
        os.write(descriptor, token.encode())
    finally:
        os.close(descriptor)
    os.chmod(path, 0o444)
    root = os.environ.get("HOST_SCAN_DIR", "/var/lib/security-scans")
    return os.path.join(root, f".{scan_id}-sonar", "token")


def _remove_sonar_token(scan_id: str) -> None:
    shutil.rmtree(_sonar_token_dir(scan_id), ignore_errors=True)


def _reject_huge_tree(path: Path) -> None:
    total = 0
    limit = _repo_limit()
    for dirpath, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += (Path(dirpath) / name).stat().st_size
            except OSError:
                continue
            if total > limit:
                raise RuntimeError("Repository is larger than the scan limit.")


def _repo_limit() -> int:
    override = os.environ.get("SCANNER_MAX_REPO_MB", "").strip()
    if override.isdigit() and 32 <= int(override) <= 8192:
        return int(override) * 1024 * 1024
    return _MAX_REPO_BYTES


def _image_limit() -> int:
    override = os.environ.get("SCANNER_MAX_IMAGE_MB", "").strip()
    if override.isdigit() and 32 <= int(override) <= 8192:
        return int(override) * 1024 * 1024
    return _MAX_IMAGE_BYTES


def _sonar_url() -> str:
    return os.environ.get("SONAR_URL", "http://sonarqube:9000/sonar").strip()


def _sonar_token() -> str:
    from security_console.secrets import read_secret

    token = read_secret("SONAR_TOKEN", "SONAR_TOKEN_FILE")
    if not token:
        raise RuntimeError("The SonarQube token is not configured.")
    return token


def _redact(text: str, token: str) -> str:
    if token and token in text:
        return text.replace(token, "***")
    return text


def _parse_json_blob(raw: str) -> Any:
    text = raw.strip()
    starts = [pos for pos in (text.find("{"), text.find("[")) if pos >= 0]
    if not starts:
        raise json.JSONDecodeError("no json", text, 0)
    return json.loads(text[min(starts) :])


def _parse_semgrep(raw: str) -> list[dict[str, Any]]:
    data = _parse_json_blob(raw)
    if not isinstance(data, dict):
        return []
    findings = []
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        if not isinstance(extra, dict):
            extra = {}
        start = item.get("start") or {}
        findings.append(
            {
                "tool": "semgrep",
                "severity": extra.get("severity") or "INFO",
                "check": item.get("check_id") or "",
                "path": item.get("path") or "",
                "line": start.get("line") if isinstance(start, dict) else None,
                "message": extra.get("message") or "",
            }
        )
    return findings


def _parse_checkov(raw: str) -> list[dict[str, Any]]:
    """Return Checkov findings only (tests and legacy callers)."""

    findings, _summary, _coverage = analyze_checkov(raw)
    return findings


def analyze_checkov(
    raw: str,
) -> tuple[list[dict[str, Any]], dict[str, Any], str]:
    """Parse Checkov JSON into findings, summary counters, and coverage.

    Coverage values: ``with_findings``, ``no_findings``, ``no_targets``.

    ``no_findings`` requires evidence that checks were evaluated (passed /
    failed / skipped counters or non-empty check lists). ``resource_count``
    alone is not enough. Raises ``json.JSONDecodeError`` when stdout has no
    usable Checkov JSON structure.
    """

    data = _parse_json_blob(raw)
    _checkov_require_shape(data)
    reports = _checkov_reports(data)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    passed = 0
    failed = 0
    skipped = 0
    parsing_errors = 0
    resource_count = 0
    frameworks: list[str] = []
    version = ""

    for report in reports:
        check_type = str(report.get("check_type") or "").strip()
        if check_type and check_type not in frameworks:
            frameworks.append(check_type)
        if not version:
            version = str(report.get("checkov_version") or "").strip()

        summary = report.get("summary")
        if isinstance(summary, dict):
            p, f, s, pe, rc, used = _checkov_counter_fields(summary)
        else:
            p, f, s, pe, rc, used = _checkov_counter_fields(report)
        if used:
            passed += p
            failed += f
            skipped += s
            parsing_errors += pe
            resource_count += rc

        results = report.get("results")
        failed_checks: list[Any] = []
        if isinstance(results, dict):
            failed_checks = list(results.get("failed_checks") or [])
            if not used:
                # Count from check lists when summary counters are absent.
                passed += len(results.get("passed_checks") or [])
                failed += len(failed_checks)
                skipped += len(results.get("skipped_checks") or [])

        for item in failed_checks:
            if not isinstance(item, dict):
                continue
            line_range = item.get("file_line_range") or [None]
            line = (
                line_range[0]
                if isinstance(line_range, list) and line_range
                else None
            )
            check_id = str(item.get("check_id") or "")
            path = str(item.get("file_path") or "")
            item_type = str(
                item.get("check_type") or check_type or ""
            ).strip()
            dedup = (check_id, path, line, item_type)
            if dedup in seen:
                continue
            seen.add(dedup)
            finding: dict[str, Any] = {
                "tool": "checkov",
                "severity": item.get("severity") or "UNKNOWN",
                "check": check_id,
                "path": path,
                "line": line,
                "message": item.get("check_name") or "",
            }
            if item_type:
                finding["check_type"] = item_type
                finding["framework"] = item_type
            findings.append(finding)

    # Flat zero-resource payload is a single dict without reports/results.
    if not reports and isinstance(data, dict):
        if not version:
            version = str(data.get("checkov_version") or "").strip()
        p, f, s, pe, rc, used = _checkov_counter_fields(data)
        if used:
            passed, failed, skipped, parsing_errors, resource_count = (
                p,
                f,
                s,
                pe,
                rc,
            )

    summary_out: dict[str, Any] = {
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "parsing_errors": parsing_errors,
        "resource_count": resource_count,
        "frameworks": list(frameworks),
    }
    if version:
        summary_out["checkov_version"] = version

    if findings:
        coverage = "with_findings"
    elif _checkov_had_evaluation(
        passed=passed,
        failed=failed,
        skipped=skipped,
        reports=reports,
    ):
        coverage = "no_findings"
    else:
        coverage = "no_targets"

    return findings, summary_out, coverage


def _checkov_require_shape(data: Any) -> None:
    """Reject JSON that is syntactically valid but not a Checkov report."""

    if isinstance(data, dict):
        return
    if isinstance(data, list):
        if all(isinstance(item, dict) for item in data):
            return
        raise json.JSONDecodeError("checkov list must contain objects", "", 0)
    raise json.JSONDecodeError("checkov root must be object or array", "", 0)


def _checkov_reports(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if not isinstance(data, dict):
        return []
    # Framework report: has results or check_type.
    if isinstance(data.get("results"), dict) or data.get("check_type"):
        return [data]
    return []


def _checkov_counter_fields(
    data: dict[str, Any],
) -> tuple[int, int, int, int, int, bool]:
    """Return passed, failed, skipped, parsing_errors, resource_count, used."""

    keys = ("passed", "failed", "skipped", "parsing_errors", "resource_count")
    if not any(key in data for key in keys):
        return 0, 0, 0, 0, 0, False

    def _num(name: str) -> int:
        value = data.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return 0
        return int(value)

    return (
        _num("passed"),
        _num("failed"),
        _num("skipped"),
        _num("parsing_errors"),
        _num("resource_count"),
        True,
    )


def _checkov_had_evaluation(
    *,
    passed: int,
    failed: int,
    skipped: int,
    reports: list[dict[str, Any]],
) -> bool:
    """True when Checkov actually ran policy checks (not resource discovery alone)."""

    if passed > 0 or failed > 0 or skipped > 0:
        return True
    for report in reports:
        results = report.get("results")
        if not isinstance(results, dict):
            continue
        if (
            results.get("passed_checks")
            or results.get("failed_checks")
            or results.get("skipped_checks")
        ):
            return True
    return False


def _parse_trivy(raw: str) -> list[dict[str, Any]]:
    data = _parse_json_blob(raw)
    if not isinstance(data, dict):
        return []
    return parse_trivy_report(data)
