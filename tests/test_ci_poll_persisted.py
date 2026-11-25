from unittest.mock import patch
from threading import Lock
from flask import Flask
from security_console import ci_scans


def test_poll_reads_another_dispatchers_result():
    app = Flask(__name__)
    scan_id = "a123456789ab"
    old = {scan_id: {"id": scan_id, "status": "queued"}}
    done = {"id": scan_id, "status": "done", "findings": [{"tool": "trivy"}]}
    with app.test_request_context(), patch.object(ci_scans, "_lock", Lock()), patch.object(ci_scans, "_scans", old), patch.object(ci_scans.db, "get_scan_row", return_value=done), patch.object(ci_scans, "_public_scan", side_effect=lambda user, row: row):
        assert ci_scans._get(scan_id).get_json() == done
