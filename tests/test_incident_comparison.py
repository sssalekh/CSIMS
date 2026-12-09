"""Tests for comparing selected incidents."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from app import app, build_comparison, format_duration
import storage.db as database


class TestIncidentComparison(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        database_path_patch = patch.object(
            database,
            "DATABASE_PATH",
            Path(self.temp_dir.name) / "test_compare.db"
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
        connection.executemany(
            """
            INSERT INTO incidents (
                source_record_id, category, severity, status,
                description, created_at, proto, service, sbytes
            )
            VALUES (?, ?, ?, 'New', 'test', ?, ?, ?, ?)
            """,
            [
                (1, "Exploitation", "Critical", "2026-12-08 20:00:00",
                 "tcp", "http", 1000),
                (2, "Exploitation", "Critical", "2026-12-08 20:15:30",
                 "tcp", "ftp", 3000),
                (3, "Reconnaissance", "Low", "2026-12-08 21:00:00",
                 "udp", None, 200),
            ]
        )
        connection.commit()
        connection.close()

        app.config["TESTING"] = True
        self.client = app.test_client()

        with self.client.session_transaction() as session:
            session["user_id"] = self.admin_id
            session["user"] = "admin"
            session["role"] = "Administrator"

    def test_selected_incidents_are_returned_in_time_order(self):
        incidents = database.get_incidents_for_comparison([3, 1])

        self.assertEqual([incident["id"] for incident in incidents], [1, 3])
        self.assertEqual(incidents[0]["proto"], "tcp")
        self.assertEqual(incidents[0]["comment_count"], 0)

    def test_comparison_marks_different_rows_and_time_difference(self):
        incidents = database.get_incidents_for_comparison([1, 2])
        rows, statistics = build_comparison(incidents)
        rows = {row["label"]: row for row in rows}

        self.assertFalse(rows["Category"]["different"])
        self.assertTrue(rows["Service"]["different"])
        self.assertTrue(rows["Source bytes"]["different"])
        self.assertEqual(rows["Source bytes"]["cells"], ["1,000", "3,000"])
        self.assertEqual(
            rows["Time after first incident"]["cells"],
            ["0 s", "15 min 30 s"]
        )
        self.assertEqual(statistics["time_span"], "15 min 30 s")
        self.assertEqual(statistics["average_sbytes"], "2,000")

    def test_format_duration(self):
        self.assertEqual(format_duration(0), "0 s")
        self.assertEqual(format_duration(3725), "1 h 2 min 5 s")

    def test_compare_page_shows_selected_incidents(self):
        response = self.client.get("/incidents/compare?ids=1&ids=3")
        html = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn("Incident #1", html)
        self.assertIn("Incident #3", html)
        self.assertIn("compare-different", html)

    def test_compare_needs_two_to_five_incidents(self):
        response = self.client.get("/incidents/compare?ids=1")
        self.assertEqual(response.status_code, 302)

        response = self.client.get(
            "/incidents/compare?ids=1&ids=2&ids=3&ids=4&ids=5&ids=6"
        )
        self.assertEqual(response.status_code, 302)

    def test_compare_ignores_unknown_and_invalid_ids(self):
        response = self.client.get("/incidents/compare?ids=1&ids=99")
        self.assertEqual(response.status_code, 302)

        response = self.client.get("/incidents/compare?ids=1&ids=abc")
        self.assertEqual(response.status_code, 302)

    def test_compare_requires_login(self):
        with self.client.session_transaction() as session:
            session.clear()

        response = self.client.get("/incidents/compare?ids=1&ids=2")
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("/incidents/compare", response.headers["Location"])

    def test_features_are_taken_from_dataset_record(self):
        records = pd.DataFrame(
            {
                "proto": ["TCP"],
                "service": ["-"],
                "state": ["FIN"],
                "sbytes": [1500],
                "dbytes": [float("nan")],
                "Sload": [12345.5],
                "tcprtt": [0.02],
            },
            index=[7]
        )

        features = database.extract_incident_features(records, 7)

        self.assertEqual(features["proto"], "tcp")
        self.assertIsNone(features["service"])
        self.assertEqual(features["sbytes"], 1500)
        self.assertIsNone(features["dbytes"])
        self.assertEqual(features["sload"], 12345.5)

    def test_old_database_gets_feature_columns(self):
        connection = database.get_connection()
        try:
            columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(incidents)"
                ).fetchall()
            }
        finally:
            connection.close()

        for column in ("proto", "service", "state", "sbytes",
                    "dbytes", "sload", "tcprtt"):
            self.assertIn(column, columns)


if __name__ == "__main__":
    unittest.main()
