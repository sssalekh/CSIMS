"""Tests for the incident history (audit trail)."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import app, build_incident_timeline
import storage.db as database


class TestIncidentHistory(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        database_path_patch = patch.object(
            database,
            "DATABASE_PATH",
            Path(self.temp_dir.name) / "test_history.db"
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
            connection.execute(
                """
                INSERT INTO incidents (
                    source_record_id, category, severity, created_at
                )
                VALUES (1, 'Exploitation', 'Critical', '2026-12-08 20:00:00')
                """
            )
            connection.commit()
        finally:
            connection.close()

        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        self.addCleanup(app.config.__setitem__, "WTF_CSRF_ENABLED", True)
        self.client = app.test_client()

        with self.client.session_transaction() as session:
            session["user_id"] = self.admin_id
            session["user"] = "admin"
            session["role"] = "Administrator"

    def history(self):
        return database.get_incident_history(1)

    def test_status_change_is_recorded_with_user(self):
        database.update_incident_status(1, "In Progress", user_id=self.admin_id)

        entries = self.history()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["action"], "Status changed")
        self.assertEqual(entries[0]["old_value"], "New")
        self.assertEqual(entries[0]["new_value"], "In Progress")
        self.assertEqual(entries[0]["username"], "admin")

    def test_severity_change_is_recorded(self):
        database.update_incident_severity(1, "High", user_id=self.admin_id)

        entry = self.history()[0]
        self.assertEqual(entry["action"], "Severity changed")
        self.assertEqual((entry["old_value"], entry["new_value"]),
                         ("Critical", "High"))

    def test_same_severity_is_not_recorded(self):
        database.update_incident_severity(1, "Critical", user_id=self.admin_id)
        self.assertEqual(self.history(), [])

    def test_comment_is_recorded(self):
        database.add_incident_comment(1, self.admin_id, "Checked logs.")
        self.assertEqual(self.history()[0]["action"], "Comment added")

    def test_refused_change_is_not_recorded(self):
        with self.assertRaises(ValueError):
            database.update_incident_status(1, "Closed", user_id=self.admin_id)

        self.assertEqual(self.history(), [])

    def test_web_actions_record_the_signed_in_user(self):
        self.client.post("/update_status/1/In Progress")
        self.client.post("/update_severity/1", data={"severity": "Medium"})
        self.client.post("/add_comment/1", data={"comment": "Note"})

        actions = [entry["action"] for entry in self.history()]
        self.assertEqual(
            actions, ["Status changed", "Severity changed", "Comment added"]
        )

    def test_timeline_and_response_times(self):
        connection = database.get_connection()
        try:
            connection.executemany(
                """
                INSERT INTO incident_history (
                    incident_id, user_id, action, old_value, new_value,
                    created_at
                )
                VALUES (1, ?, 'Status changed', ?, ?, ?)
                """,
                [
                    (self.admin_id, "New", "In Progress",
                     "2026-12-08 20:18:00"),
                    (self.admin_id, "In Progress", "Resolved",
                     "2026-12-08 21:05:30"),
                ]
            )
            connection.commit()
        finally:
            connection.close()

        incident = database.get_incident_detail(1)["incident"]
        rules = [{"code": "EXP-001", "name": "Exploit rule"}]
        timeline, times = build_incident_timeline(
            incident, rules, self.history()
        )

        self.assertEqual(timeline[0]["user"], "System")
        self.assertIn("EXP-001", timeline[0]["text"])
        self.assertEqual(len(timeline), 3)
        self.assertEqual(times, [
            {"label": "Time to start", "value": "18 min"},
            {"label": "Time to resolve", "value": "1 h 5 min 30 s"},
        ])

    def test_detail_page_and_pdf_show_history(self):
        database.update_incident_status(1, "In Progress", user_id=self.admin_id)

        html = self.client.get("/incident/1").get_data(as_text=True)
        self.assertIn("Incident History", html)
        self.assertIn("Status changed: New → In Progress", html)

        response = self.client.get("/incident/1/report.pdf")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data.startswith(b"%PDF"))

    def test_user_with_history_is_anonymized_not_deleted(self):
        analyst_id = database.create_user(
            "analyst", "AnalystPass123!", "Security Analyst"
        )
        database.update_incident_status(1, "In Progress", user_id=analyst_id)

        self.assertEqual(database.delete_user(analyst_id), "anonymized")
        self.assertEqual(
            self.history()[0]["username"], f"deleted_user_{analyst_id}"
        )


if __name__ == "__main__":
    unittest.main()
