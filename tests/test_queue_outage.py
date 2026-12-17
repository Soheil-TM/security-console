"""A scanner blip puts the scan back on the queue instead of failing the burst."""

from __future__ import annotations

from security_console.queue import (
    MAX_OUTAGE_REQUEUE,
    requeue_after_outage,
    should_requeue_outage,
)


def test_outage_requeues_until_the_cap() -> None:
    item = {"status": "running", "phase": "clone", "ci_meta": {}, "error": "x"}
    assert should_requeue_outage(item, "scanner_unavailable")
    assert not should_requeue_outage(item, "tool_failed")
    for _index in range(MAX_OUTAGE_REQUEUE):
        assert should_requeue_outage(item, "scanner_busy")
        requeue_after_outage(item)
    assert item["status"] == "queued"
    assert item["phase"] == ""
    assert item["error"] == ""
    assert item["ci_meta"]["queue_attempts"] == MAX_OUTAGE_REQUEUE
    assert not should_requeue_outage(item, "scanner_lost")
