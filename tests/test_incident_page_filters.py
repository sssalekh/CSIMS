"""Tests that the incident list page applies the time filters."""

import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import app
import storage.db as database


class TestIncidentPageFilters(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        database_path_patch = patch.object(
            database,
            "DATABASE_PATH",
            Path(self.temp_dir.name) / "test_page_filters.db"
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
                [(1, "2026-12-01 10:00:00"), (2, "2026-12-08 20:00:00")]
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

    def shown_rows(self, query=""):
        html = self.client.get("/incidents" + query).get_data(as_text=True)
        return len(re.findall(r"<tr data-incident-id=", html))

    def test_page_without_filters_shows_all_incidents(self):
        self.assertEqual(self.shown_rows(), 2)

    def test_page_applies_date_from(self):
        self.assertEqual(self.shown_rows("?date_from=2026-12-05T00:00"), 1)

    def test_page_applies_date_to(self):
        self.assertEqual(self.shown_rows("?date_to=2026-12-05T00:00"), 1)


if __name__ == "__main__":
    unittest.main()
