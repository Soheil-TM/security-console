"""Claim queued scans and run them one at a time through the existing scanner."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from security_console import db

log = logging.getLogger("security_console")

# One scan runs at a time. The cap is how many may wait, so a group or a
# burst of requests is queued instead of rejected.
QUEUE_CAP = 100
_POLL_SECONDS = 1.5
OUTAGE_BACKOFF_SECONDS = 20
MAX_OUTAGE_REQUEUE = 8
OUTAGE_REASONS = frozenset(
    {"scanner_unavailable", "scanner_busy", "scanner_lost"}
)
_stop = threading.Event()
_thread: threading.Thread | None = None

# Bound by the console process so the worker never imports ``app`` as a
# second module (``python /app/app.py`` runs as ``__main__``).
_lock: threading.Lock | None = None
_scans: dict[str, dict[str, Any]] | None = None
_save: Callable[[dict[str, Any]], None] | None = None


def bind_store(
    lock: threading.Lock,
    scans: dict[str, dict[str, Any]],
    save: Callable[[dict[str, Any]], None],
) -> None:
    """Attach the console's in-memory scan map used after a DB claim."""

    global _lock, _scans, _save
    _lock = lock
    _scans = scans
    _save = save


def start_dispatcher(run_scan: Callable[[str], None]) -> None:
    """Start the background loop that claims queued scans. Idempotent."""

    global _thread
    if _thread is not None and _thread.is_alive():
        return
    if _lock is None or _scans is None or _save is None:
        raise RuntimeError("scan queue store is not bound")
    _stop.clear()

    def loop() -> None:
        while not _stop.is_set():
            try:
                claimed = _claim_into_memory()
                if claimed is None:
                    _stop.wait(_POLL_SECONDS)
                    continue
                deferred = run_scan(str(claimed["id"])) == "deferred"
                if deferred:
                    log.warning("scanner outage; waiting before the next claim")
                    _stop.wait(OUTAGE_BACKOFF_SECONDS)
            except Exception:
                log.exception("scan queue dispatcher failed")
                _stop.wait(_POLL_SECONDS)

    _thread = threading.Thread(target=loop, name="scan-queue", daemon=True)
    _thread.start()


def stop_dispatcher() -> None:
    """Stop the background loop. Used by tests."""

    _stop.set()
    global _thread
    if _thread is not None:
        _thread.join(timeout=5)
        _thread = None


def _claim_into_memory() -> dict[str, Any] | None:
    """Claim the next queued row and sync the bound in-memory map."""

    if _lock is None or _scans is None or _save is None:
        raise RuntimeError("scan queue store is not bound")
    claimed = db.claim_next_queued()
    if claimed is None:
        return None
    with _lock:
        current = _scans.get(claimed["id"]) or {}
        merged = {**current, **claimed}
        _scans[claimed["id"]] = merged
        _save(merged)
    return merged


def attach_queue_position(
    item: dict[str, Any], items: list[dict[str, Any]]
) -> dict[str, Any]:
    """Copy ``queue_position`` onto a scan dict when it is queued."""

    from security_console.access import queue_position

    position = queue_position(item, items)
    if position is None:
        return item
    shown = dict(item)
    shown["queue_position"] = position
    return shown


def outage_attempts(item: dict[str, Any]) -> int:
    """How many times this scan was put back because the scanner was down."""

    meta = item.get("ci_meta")
    if not isinstance(meta, dict):
        return 0
    try:
        return max(0, int(meta.get("queue_attempts") or 0))
    except (TypeError, ValueError):
        return 0


def should_requeue_outage(item: dict[str, Any], reason: str) -> bool:
    """Return whether a scanner blip should wait instead of failing the scan."""

    if reason not in OUTAGE_REASONS:
        return False
    return outage_attempts(item) < MAX_OUTAGE_REQUEUE


def requeue_after_outage(item: dict[str, Any]) -> None:
    """Put a claimed scan back to queued and count the outage."""

    meta = item.get("ci_meta")
    copied = dict(meta) if isinstance(meta, dict) else {}
    copied["queue_attempts"] = outage_attempts(item) + 1
    item["ci_meta"] = copied
    item["status"] = "queued"
    item["phase"] = ""
    item["error"] = ""
    item["failure_reason"] = ""
    item["finished_at"] = ""
    item["started_at"] = ""
