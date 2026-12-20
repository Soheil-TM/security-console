"""Send a scan to the isolated worker, or run it in this process.

``SCANNER_URL`` selects the worker. The web process does not open the Docker
socket on that path. Leaving the variable empty keeps the previous
single-process mode for a host that has not deployed the worker yet.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from security_console.jobs import JobError, parse_job
from security_console.secrets import read_secret, same_secret

log = logging.getLogger("security_console")
_warned = False
Phase = Callable[[str], None]
Update = Callable[[dict[str, Any]], None]


def scanner_url() -> str:
    """Return the worker base URL, or an empty string for in-process scans."""

    return os.environ.get("SCANNER_URL", "").strip().rstrip("/")


def scanner_token() -> str:
    """Return the shared token used to call the worker."""

    return read_secret("SCANNER_TOKEN", "SCANNER_TOKEN_FILE")


def dispatch_scan(
    job: dict[str, Any],
    on_phase: Phase | None = None,
    on_update: Update | None = None,
) -> dict[str, Any]:
    """Run a scan and always return a status dict."""

    try:
        approved = parse_job(job)
        if scanner_url():
            return _remote_scan(
                approved,
                on_phase or (lambda _phase: None),
                on_update,
            )
        _warn_local()
        from security_console.runner import execute_job

        return execute_job(approved, on_phase)
    except JobError as exc:
        return _failed(str(exc))
    except ScannerDeferred as exc:
        log.error("scan deferred: %s", exc.reason)
        failed = _failed(
            _OUTAGE_MESSAGE.get(exc.reason, "The scanner is unavailable.")
        )
        failed["failure_reason"] = exc.reason
        return failed
    except Exception as exc:
        log.error("scan failed: %s", type(exc).__name__)
        return _failed(str(exc) or type(exc).__name__)


def dispatch_images() -> list[dict[str, Any]]:
    """List local images through the worker when one is configured."""

    if scanner_url():
        payload = _request("GET", "/v1/images", None, timeout=30)
        if not isinstance(payload, list):
            raise RuntimeError("The scanner returned an unexpected image list.")
        return payload
    _warn_local()
    from security_console.runner import list_images

    return list_images()


def _remote_scan(
    job: dict[str, Any],
    on_phase: Phase,
    on_update: Update | None = None,
) -> dict[str, Any]:
    _request("POST", "/v1/jobs", job, timeout=30)
    return poll_remote_job(str(job["id"]), on_phase, on_update)


def probe_remote_job(scan_id: str) -> dict[str, Any] | None:
    """Return the worker job payload, or None when the worker no longer has it."""

    if not scanner_url():
        return None
    try:
        payload = _request("GET", "/v1/jobs/" + scan_id, None, timeout=30)
    except JobGone:
        return None
    if not isinstance(payload, dict):
        return None
    return payload


def poll_remote_job(
    scan_id: str,
    on_phase: Phase,
    on_update: Update | None = None,
) -> dict[str, Any]:
    """Poll an existing worker job until it finishes. Does not POST a new job."""

    limit = _deadline()
    started = time.monotonic()
    deadline = started + limit
    last_phase = ""
    outage_tries = 0
    while True:
        if time.monotonic() > deadline:
            partial = _partial_on_timeout(scan_id, last_phase)
            if partial is not None:
                return partial
            raise RuntimeError("The scan timed out.")
        try:
            payload = _request("GET", "/v1/jobs/" + scan_id, None, timeout=30)
        except ScannerDeferred as exc:
            if exc.reason != "scanner_unavailable" or outage_tries >= POLL_OUTAGE_TRIES:
                raise
            outage_tries += 1
            _pause_for_outage()
            continue
        except JobGone as exc:
            raise ScannerDeferred("scanner_lost") from exc
        outage_tries = 0
        if not isinstance(payload, dict):
            raise RuntimeError("The scanner returned an unexpected result.")
        phase = payload.get("phase") or ""
        if isinstance(phase, str) and phase:
            last_phase = phase
            on_phase(phase)
        if on_update is not None and payload.get("status") == "running":
            on_update(
                {
                    "phase": phase if isinstance(phase, str) else "",
                    "findings": payload.get("findings") or [],
                    "tool_results": payload.get("tool_results") or [],
                    "error": str(payload.get("error") or ""),
                }
            )
        if payload.get("status") in {"done", "failed"}:
            return {
                "findings": payload.get("findings") or [],
                "notes": payload.get("notes") or [],
                "tool_results": payload.get("tool_results") or [],
                "sonar": payload.get("sonar"),
                "status": payload.get("status"),
                "error": _redact(str(payload.get("error") or "")),
                "phase": "",
                "requested_sha": str(payload.get("requested_sha") or ""),
                "commit_sha": str(payload.get("commit_sha") or ""),
                "failure_reason": str(payload.get("failure_reason") or ""),
            }
        time.sleep(2)


class JobGone(RuntimeError):
    """The scanner worker has no record of this scan id."""


class ScannerDeferred(RuntimeError):
    """The worker did not run this job. Put the scan back on the queue."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


_OUTAGE_MESSAGE = {
    "scanner_unavailable": "The scanner is unavailable.",
    "scanner_busy": "The scanner is busy.",
    "scanner_lost": "The scanner no longer has this scan.",
}
POLL_OUTAGE_TRIES = 12


def _pause_for_outage() -> None:
    """Wait between polls while the worker is briefly unreachable."""

    time.sleep(2)


def _request(method: str, path: str, body: dict[str, Any] | None, timeout: int) -> Any:
    token = scanner_token()
    if len(token) < 16:
        raise RuntimeError("The scanner token is not configured.")
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        scanner_url() + path,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:300]
        if exc.code == 404:
            raise JobGone(
                f"The scanner rejected the scan ({exc.code}). {detail}"
            ) from exc
        if exc.code == 409:
            raise ScannerDeferred("scanner_busy") from exc
        if exc.code in {502, 503, 504}:
            raise ScannerDeferred("scanner_unavailable") from exc
        raise RuntimeError(
            f"The scanner rejected the scan ({exc.code}). {detail}"
        ) from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        # A slow answer is raised as a bare TimeoutError, not as a URLError.
        # The job goes on in the worker, so it is an outage and not a failure.
        raise ScannerDeferred("scanner_unavailable") from exc
    if not raw:
        return {}
    return json.loads(raw)


def _deadline() -> int:
    """Overall poll budget. Must cover Semgrep + Checkov + Trivy + clone."""

    override = os.environ.get("SCANNER_DEADLINE", "").strip()
    if override.isdigit() and 60 <= int(override) <= 7200:
        return int(override)
    # Default was 1200s; Checkov alone may use that, so juice-shop timed out
    # at the console while the worker was still on Checkov.
    return 3600


def _partial_on_timeout(scan_id: str, last_phase: str) -> dict[str, Any] | None:
    """Keep whatever the worker already recorded when the console deadline hits."""

    try:
        payload = _request("GET", "/v1/jobs/" + scan_id, None, timeout=30)
    except (JobGone, Exception):
        return None
    if not isinstance(payload, dict):
        return None
    findings = payload.get("findings") or []
    status = payload.get("status") or "running"
    tool_results = payload.get("tool_results") or []
    if status == "running":
        # Worker still going; surface timeout but keep any findings already stored.
        return {
            "findings": findings if isinstance(findings, list) else [],
            "notes": payload.get("notes") or [],
            "tool_results": tool_results if isinstance(tool_results, list) else [],
            "sonar": payload.get("sonar"),
            "status": "failed",
            "error": _redact(
                f"The scan timed out while running {last_phase or 'a tool'}."
            ),
            "phase": "",
            "requested_sha": str(payload.get("requested_sha") or ""),
            "commit_sha": str(payload.get("commit_sha") or ""),
            "failure_reason": "deadline",
        }
    return {
        "findings": findings if isinstance(findings, list) else [],
        "notes": payload.get("notes") or [],
        "tool_results": tool_results if isinstance(tool_results, list) else [],
        "sonar": payload.get("sonar"),
        "status": status,
        "error": _redact(str(payload.get("error") or "")),
        "phase": "",
        "requested_sha": str(payload.get("requested_sha") or ""),
        "commit_sha": str(payload.get("commit_sha") or ""),
        "failure_reason": str(payload.get("failure_reason") or ""),
    }


def _warn_local() -> None:
    global _warned
    if _warned:
        return
    _warned = True
    log.warning(
        "SCANNER_URL is unset; this process talks to the Docker socket directly"
    )


def _failed(message: str) -> dict[str, Any]:
    return {
        "findings": [],
        "notes": [],
        "tool_results": [],
        "sonar": None,
        "status": "failed",
        "error": _redact(message)[-2000:],
        "phase": "",
        "requested_sha": "",
        "commit_sha": "",
        "failure_reason": "",
    }


def _redact(text: str) -> str:
    token = scanner_token()
    if token and token in text:
        return text.replace(token, "***")
    return text


def token_matches(presented: str) -> bool:
    """Return whether this bearer token is the configured scanner token."""

    return same_secret(presented, scanner_token())
