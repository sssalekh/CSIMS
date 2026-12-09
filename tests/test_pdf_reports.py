"""Tests for the PDF summary report and the single incident report."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import app
from reports import build_summary_report, pdf_text
import storage.db as database


class TestPdfReports(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        database_path_patch = patch.object(
            database,
            "DATABASE_PATH",
            Path(self.temp_dir.name) / "test_reports.db"
        )
        database_path_patch.start()
        self.addCleanup(database_path_patch.stop)

        version_patch = patch(
            "flask.testing._get_werkzeug_version",
            return_value="3.1.9"
        )
        version_patch.start()
        self.addCleanup(version_patch.stop)

        database.initialize_database()
        self.admin_id = database.create_initial_administrator(
            username="admin", password="TestPassword123!"
        )

        connection = database.get_connection()
        try:
            connection.executemany(
                """
                INSERT INTO incidents (
                    source_record_id, category, severity, status,
                    description, created_at, proto, sbytes
                )
                VALUES (?, ?, ?, ?, 'Test incident', ?, 'tcp', 1000)
                """,
                [
                    (1, "Exploitation", "Critical", "New",
                    "2026-12-08 20:00:00"),
                    (2, "Exploitation", "Critical", "Closed",
                    "2026-12-08 20:10:00"),
                    (3, "Reconnaissance", "Low", "New",
                    "2026-12-08 21:00:00"),
                ]
            )
            connection.commit()
        finally:
            connection.close()

        database.add_incident_comment(1, self.admin_id, "Checked the host.")

        app.config["TESTING"] = True
        self.client = app.test_client()

        with self.client.session_transaction() as session:
            session["user_id"] = self.admin_id
            session["user"] = "admin"
            session["role"] = "Administrator"

    def test_report_data_uses_filters(self):
        data = database.get_incident_report_data(category="Exploitation")

        self.assertEqual(data["total"], 2)
        self.assertEqual(data["by_severity"], {"Critical": 2})
        self.assertEqual(data["by_status"], {"New": 1, "Closed": 1})
        self.assertEqual(data["first_detected"], "2026-12-08 20:00:00")
        self.assertEqual([row["id"] for row in data["incidents"]], [2, 1])

    def test_report_data_time_filter_and_limit(self):
        data = database.get_incident_report_data(
            date_from="2026-12-08T20:05", limit=1
        )

        self.assertEqual(data["total"], 2)
        self.assertEqual(len(data["incidents"]), 1)

    def test_summary_report_is_downloaded_as_pdf(self):
        response = self.client.get(
            "/reports/summary.pdf?severity=Critical"
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertTrue(response.data.startswith(b"%PDF"))
        self.assertIn(
            "attachment", response.headers["Content-Disposition"]
        )

    def test_incident_report_is_downloaded_as_pdf(self):
        response = self.client.get("/incident/1/report.pdf")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(b"%PDF"))
        self.assertIn(
            "csims_incident_1.pdf", response.headers["Content-Disposition"]
        )

    def test_report_of_unknown_incident_returns_404(self):
        response = self.client.get("/incident/999/report.pdf")
        self.assertEqual(response.status_code, 404)

    def test_reports_require_login(self):
        with self.client.session_transaction() as session:
            session.clear()

        for path in ("/reports/summary.pdf", "/incident/1/report.pdf"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 302)

    def test_summary_report_with_no_incidents(self):
        data = database.get_incident_report_data(severity="Medium")
        content = build_summary_report(data, "Severity: Medium", "admin")

        self.assertEqual(data["total"], 0)
        self.assertTrue(content.startswith(b"%PDF"))

    def test_text_outside_latin1_does_not_break_pdf(self):
        self.assertEqual(pdf_text("a — b"), "a - b")
        self.assertEqual(pdf_text(None), "-")
        self.assertEqual(pdf_text("中"), "?")


if __name__ == "__main__":
    unittest.main()
