import json
from unittest import TestCase

from security_console.runner import _parse_trivy, _record


class TrivyReportTest(TestCase):
    def test_failed_first_run_cannot_pass_empty(self):
        with self.assertRaisesRegex(RuntimeError, "database"):
            _record([], "Trivy", _parse_trivy, 1, "", "The first run cannot skip downloading DB")

    def test_invalid_zero_exit_is_incomplete(self):
        for stdout in ["", "{}", "[]", "not JSON"]:
            with self.subTest(stdout=stdout), self.assertRaises(RuntimeError):
                _record([], "Trivy", _parse_trivy, 0, stdout, "")

    def test_valid_clean_image_has_scan_evidence(self):
        report = {"SchemaVersion": 2, "ArtifactName": "test", "ArtifactType": "container_image", "Results": []}
        summary = _record([], "Trivy", _parse_trivy, 0, json.dumps(report), "")
        self.assertEqual(summary["artifact_type"], "container_image")
        self.assertEqual(summary["result_count"], 0)

    def test_database_mirror_uses_disk_and_scoped_ca(self):
        import os
        from unittest.mock import patch
        from security_console import runtime
        mirror = "registry.example/mirror"
        db = mirror + "/trivy-db:2"
        with patch.object(runtime, "_DB_MIRROR", mirror), patch.object(runtime, "TRIVY_VULN_REPOSITORIES", (db, "other/repo:2")), patch.dict(os.environ, {"SCANNER_TRIVY_DB_CA_HOST_FILE": "/srv/certs/test.pem"}):
            opts = runtime.trivy_db_update_spec("vuln", db)
            self.assertEqual(opts["environment"]["TMPDIR"], "/cache")
            self.assertIn("/srv/certs/test.pem", opts["volumes"])
            self.assertIn("5m", opts["command"])
            public = runtime.trivy_db_update_spec("vuln", "other/repo:2")
            self.assertNotIn("/srv/certs/test.pem", public["volumes"])
