from io import BytesIO
import tempfile
import unittest

from app import create_app
from storage import connect_db, get_scan, init_db


class AppTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = f"{self.temp_dir.name}/test.db"
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret",
                "DATABASE": self.db_path,
            }
        )
        self.client = self.app.test_client()
        with self.app.app_context():
            connection = connect_db(self.db_path)
            try:
                init_db(connection)
            finally:
                connection.close()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _csrf_token(self, path="/"):
        self.client.get(path)
        with self.client.session_transaction() as session:
            return session["_csrf_token"]

    def _create_case(self, content="From: support@paypaI.com\nhttp://1.2.3.4", filename="email.txt"):
        token = self._csrf_token("/")
        response = self.client.post(
            "/scan",
            data={
                "csrf_token": token,
                "file": (BytesIO(content.encode("utf-8")), filename),
            },
            content_type="multipart/form-data",
            follow_redirects=False,
        )
        location = response.headers["Location"]
        return int(location.rsplit("/", 1)[-1])

    def _get_case(self, case_id):
        connection = connect_db(self.db_path)
        try:
            return get_scan(connection, case_id)
        finally:
            connection.close()

    def test_scan_creates_case_and_redirects(self):
        case_id = self._create_case()
        self.assertGreater(case_id, 0)

    def test_theme_toggle_present_on_main_page(self):
        response = self.client.get("/")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="themeToggle"', html)
        self.assertIn("Scan Inbox", html)

    def test_case_export_contains_timeline_and_tags(self):
        case_id = self._create_case()
        before = len(self._get_case(case_id)["timeline"])
        response = self.client.get(f"/cases/{case_id}/export.json")

        payload = response.get_json()
        self.assertIn("scan", payload)
        self.assertIn("timeline", payload)
        self.assertIn("tags", payload["scan"])
        after = len(self._get_case(case_id)["timeline"])
        self.assertEqual(before, after)

    def test_triage_update_persists_and_creates_timeline(self):
        case_id = self._create_case()
        token = self._csrf_token(f"/cases/{case_id}")
        response = self.client.post(
            f"/cases/{case_id}/triage",
            data={
                "csrf_token": token,
                "triage_status": "Confirmed Phishing",
                "triage_note": "Escalated to SOC",
            },
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        case = self._get_case(case_id)
        self.assertEqual(case["triage_status"], "Confirmed Phishing")
        self.assertTrue(any(event["event_type"] == "triage_updated" for event in case["timeline"]))

    def test_tag_add_and_remove_flow(self):
        case_id = self._create_case()
        token = self._csrf_token(f"/cases/{case_id}")
        response = self.client.post(
            f"/cases/{case_id}/tags",
            data={"csrf_token": token, "tag_name": "VIP Targeting"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)

        case = self._get_case(case_id)
        tag_id = case["tags"][0]["id"]
        token = self._csrf_token(f"/cases/{case_id}")
        response = self.client.post(
            f"/cases/{case_id}/tags/{tag_id}/delete",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)

    def test_duplicate_tag_add_does_not_create_new_timeline_event(self):
        case_id = self._create_case()
        token = self._csrf_token(f"/cases/{case_id}")
        self.client.post(
            f"/cases/{case_id}/tags",
            data={"csrf_token": token, "tag_name": "VIP Targeting"},
            follow_redirects=True,
        )
        before = len(self._get_case(case_id)["timeline"])
        token = self._csrf_token(f"/cases/{case_id}")
        response = self.client.post(
            f"/cases/{case_id}/tags",
            data={"csrf_token": token, "tag_name": "VIP Targeting"},
            follow_redirects=True,
        )
        self.assertIn("already attached", response.get_data(as_text=True))
        after = len(self._get_case(case_id)["timeline"])
        self.assertEqual(before, after)

    def test_missing_tag_remove_does_not_create_timeline_event(self):
        case_id = self._create_case()
        before = len(self._get_case(case_id)["timeline"])
        token = self._csrf_token(f"/cases/{case_id}")
        response = self.client.post(
            f"/cases/{case_id}/tags/999/delete",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertIn("not attached", response.get_data(as_text=True))
        after = len(self._get_case(case_id)["timeline"])
        self.assertEqual(before, after)

    def test_heuristics_page_updates_weights(self):
        token = self._csrf_token("/heuristics")
        response = self.client.post(
            "/heuristics",
            data={"csrf_token": token, "IP_IN_URL": "10"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Heuristic weights updated.", response.get_data(as_text=True))

    def test_heuristics_invalid_urgent_combination_is_rejected(self):
        token = self._csrf_token("/heuristics")
        response = self.client.post(
            "/heuristics",
            data={
                "csrf_token": token,
                "URGENT_LANGUAGE_PER_HIT": "15",
                "URGENT_LANGUAGE_CAP": "10",
            },
            follow_redirects=True,
        )
        self.assertIn("Urgent language cap must be greater than or equal to the per-hit weight.", response.get_data(as_text=True))

    def test_heuristics_reset_to_defaults(self):
        token = self._csrf_token("/heuristics")
        response = self.client.post(
            "/heuristics",
            data={"csrf_token": token, "action": "reset"},
            follow_redirects=True,
        )
        self.assertIn("reset to defaults", response.get_data(as_text=True))

    def test_compare_page_renders(self):
        left = self._create_case()
        right = self._create_case("From: noreply@amazon.com\nhttps://www.amazon.com/orders", "clean.txt")
        before_left = len(self._get_case(left)["timeline"])
        before_right = len(self._get_case(right)["timeline"])
        response = self.client.get(f"/compare?left={left}&right={right}")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Shared signals", html)
        after_left = len(self._get_case(left)["timeline"])
        after_right = len(self._get_case(right)["timeline"])
        self.assertEqual(before_left, after_left)
        self.assertEqual(before_right, after_right)

    def test_ioc_pivot_page_returns_case(self):
        case_id = self._create_case()
        response = self.client.get("/iocs?type=ip&value=1.2.3.4")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(f"#{case_id}", html)

    def test_false_positive_queue_page_renders(self):
        case_id = self._create_case()
        token = self._csrf_token(f"/cases/{case_id}")
        self.client.post(
            f"/cases/{case_id}/triage",
            data={"csrf_token": token, "triage_status": "False Positive", "triage_note": "Benign sender"},
            follow_redirects=True,
        )
        response = self.client.get("/cases/false-positives")
        self.assertIn("False positive review", response.get_data(as_text=True))

    def test_sample_pack_loading_creates_cases(self):
        token = self._csrf_token("/samples")
        response = self.client.post(
            "/samples",
            data={"csrf_token": token, "sample_slug": "benign-order-update"},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("Loaded 1 sample case", response.get_data(as_text=True))

    def test_sample_pack_skips_duplicates_by_default(self):
        token = self._csrf_token("/samples")
        self.client.post(
            "/samples",
            data={"csrf_token": token, "sample_slug": "benign-order-update"},
            follow_redirects=True,
        )
        token = self._csrf_token("/samples")
        response = self.client.post(
            "/samples",
            data={"csrf_token": token, "sample_slug": "benign-order-update"},
            follow_redirects=True,
        )
        self.assertIn("Skipped 1 duplicate sample", response.get_data(as_text=True))

    def test_csv_export_returns_attachment(self):
        self._create_case()
        response = self.client.get("/exports/cases.csv")
        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment; filename=cases_export.csv", response.headers["Content-Disposition"])
        self.assertIn("case_id", response.get_data(as_text=True))

    def test_suppression_report_renders(self):
        token = self._csrf_token("/policy")
        self.client.post(
            "/policy",
            data={
                "csrf_token": token,
                "kind": "allow",
                "match_type": "exact",
                "value": "portal.partner.click",
                "note": "Trusted test portal",
            },
            follow_redirects=True,
        )
        self._create_case("From: alerts@example.com\nhttps://portal.partner.click/login", "allowed.txt")
        response = self.client.get("/reports/suppressions")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Suppression Audit", response.get_data(as_text=True))

    def test_security_headers_are_present(self):
        case_id = self._create_case()
        response = self.client.get(f"/cases/{case_id}")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_report_view_does_not_mutate_timeline(self):
        case_id = self._create_case()
        before = len(self._get_case(case_id)["timeline"])
        response = self.client.get(f"/cases/{case_id}/report")
        self.assertEqual(response.status_code, 200)
        after = len(self._get_case(case_id)["timeline"])
        self.assertEqual(before, after)

    def test_upload_validation_rejects_wrong_extension(self):
        token = self._csrf_token("/")
        response = self.client.post(
            "/scan",
            data={
                "csrf_token": token,
                "file": (BytesIO(b"hello"), "email.eml"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertIn("Only .txt files are accepted.", response.get_data(as_text=True))

    def test_gitignore_includes_runtime_artifacts(self):
        with open(".gitignore", "r", encoding="utf-8") as handle:
            gitignore = handle.read()
        self.assertIn("instance/*", gitignore)
        self.assertIn("Pics/", gitignore)
        self.assertIn("__pycache__/", gitignore)


if __name__ == "__main__":
    unittest.main()
