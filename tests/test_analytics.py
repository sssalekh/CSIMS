"""Tests for the Analytics page and its calculations."""

import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

# The expected times below are written in UTC.
os.environ["CSIMS_TIMEZONE"] = "UTC"

from analytics import build_analytics, percent_change
from app import app
import storage.db as database


END_TIME = datetime(2026, 12, 8, 20, 30, 0)


def incident(detected_at, category="Exploitation", severity="Critical"):
    return {
        "detected_at": detected_at,
        "category": category,
        "severity": severity,
        "status": "New",
    }


class TestAnalyticsCalculation(unittest.TestCase):

    def test_current_and_previous_periods_are_counted(self):
        incidents = [
            incident("2026-12-08 19:59:59"),             # too old
            incident("2026-12-08 20:05:00"),             # previous
            incident("2026-12-08 20:20:00"),             # current
            incident("2026-12-08 20:29:59", "Reconnaissance", "Low"),
        ]

        result = build_analytics(incidents, "15", END_TIME)

        self.assertEqual(result["previous_total"], 1)
        self.assertEqual(result["current_total"], 2)
        self.assertEqual(result["change"], 1)
        self.assertEqual(result["change_percent"], 100.0)
        self.assertEqual(result["current_start"], "2026-12-08 20:15:00")
        self.assertEqual(result["previous_start"], "2026-12-08 20:00:00")

    def test_timeline_has_one_value_per_minute_for_15_minutes(self):
        result = build_analytics(
            [incident("2026-12-08 20:15:30"), incident("2026-12-08 20:30:00")],
            "15",
            END_TIME
        )

        timeline = result["timeline"]
        self.assertEqual(len(timeline["labels"]), 15)
        self.assertEqual(timeline["labels"][0], "20:15")
        self.assertEqual(timeline["current"][0], 1)
        # An incident exactly at the end goes to the last step.
        self.assertEqual(timeline["current"][-1], 1)

    def test_category_and_severity_rows(self):
        incidents = [
            incident("2026-12-08 20:05:00", "Dos / DDoS", "High"),
            incident("2026-12-08 20:20:00", "Exploitation", "Critical"),
            incident("2026-12-08 20:21:00", "Exploitation", "Critical"),
        ]

        result = build_analytics(incidents, "15", END_TIME)
        categories = {row["name"]: row for row in result["categories"]}
        severities = {row["name"]: row for row in result["severities"]}

        self.assertEqual(categories["Dos / DDoS"]["change"], -1)
        self.assertEqual(categories["Exploitation"]["current"], 2)
        self.assertEqual(severities["Critical"]["change"], 2)
        self.assertEqual(result["top_category"], "Exploitation")

    def test_percent_change_without_previous_incidents(self):
        self.assertIsNone(percent_change(0, 5))
        self.assertEqual(percent_change(4, 2), -50.0)


class TestAnalyticsPage(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        database_path_patch = patch.object(
            database,
            "DATABASE_PATH",
            Path(self.temp_dir.name) / "test_analytics.db"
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
                    source_record_id, category, severity, created_at
                )
                VALUES (?, 'Exploitation', 'Critical', ?)
                """,
                [(1, "2026-12-08 20:10:00"), (2, "2026-12-08 20:25:00")]
            )
            connection.commit()
        finally:
            connection.close()

        app.config["TESTING"] = True
        self.client = app.test_client()

        with self.client.session_transaction() as session:
            session["user_id"] = self.admin_id
            session["user"] = "admin"
            session["role"] = "Administrator"

    def test_database_returns_incidents_between_times(self):
        rows = database.get_incidents_between(
            "2026-12-08 20:20:00", "2026-12-08 20:30:00"
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            database.get_latest_incident_time(), "2026-12-08 20:25:00"
        )

    def test_page_can_end_at_latest_incident(self):
        response = self.client.get("/analytics?period=15&end=latest")
        html = response.get_data(as_text=True)

        self.assertEqual(response.status_code, 200)
        self.assertIn("Current: 2026-12-08 20:10:00 – 2026-12-08 20:25:00", html)
        self.assertIn("chart.umd.min.js", html)

    def test_wrong_parameters_use_defaults(self):
        response = self.client.get("/analytics?period=abc&end=xyz")
        self.assertEqual(response.status_code, 200)

    def test_page_requires_login(self):
        with self.client.session_transaction() as session:
            session.clear()

        response = self.client.get("/analytics")
        self.assertEqual(response.status_code, 302)


if __name__ == "__main__":
    unittest.main()
