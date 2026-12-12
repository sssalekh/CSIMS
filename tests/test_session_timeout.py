"""Tests for the time limits of a session."""

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import app as app_module
from app import app
import storage.db as database


PASSWORD = "TestPassword123!"


class TestSessionTimeout(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        database_path_patch = patch.object(
            database,
            "DATABASE_PATH",
            Path(self.temp_dir.name) / "test_csims.db"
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
            username="admin",
            password=PASSWORD
        )

        app.config["TESTING"] = True
        self.client = app.test_client()

    def sign_in(self, idle_seconds=0, signed_in_seconds_ago=0):
        now = time.time()

        with self.client.session_transaction() as session:
            session["user_id"] = self.admin_id
            session["user"] = "admin"
            session["role"] = "Administrator"
            session["login_time"] = now - signed_in_seconds_ago
            session["last_activity"] = now - idle_seconds

    def signed_in(self):
        with self.client.session_transaction() as session:
            return "user_id" in session

    def test_active_session_continues_and_activity_is_recorded(self):
        self.sign_in(idle_seconds=10 * 60, signed_in_seconds_ago=60 * 60)

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as session:
            self.assertLess(time.time() - session["last_activity"], 5)

    def test_session_ends_after_30_minutes_without_activity(self):
        self.sign_in(
            idle_seconds=app_module.SESSION_IDLE_TIMEOUT_SECONDS + 1
        )

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/"))
        self.assertFalse(self.signed_in())

        login_page = self.client.get("/").get_data(as_text=True)
        self.assertIn("Your session has expired", login_page)

    def test_session_ends_8_hours_after_login_even_when_active(self):
        self.sign_in(
            idle_seconds=60,
            signed_in_seconds_ago=app_module.SESSION_MAX_AGE_SECONDS + 1
        )

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assertFalse(self.signed_in())

    def test_automatic_updates_do_not_extend_the_session(self):
        self.sign_in(idle_seconds=20 * 60)
        with self.client.session_transaction() as session:
            last_activity = session["last_activity"]

        response = self.client.get("/api/dashboard-updates?after_id=0")

        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as session:
            self.assertEqual(session["last_activity"], last_activity)

    def test_automatic_update_after_expiry_returns_401(self):
        self.sign_in(
            idle_seconds=app_module.SESSION_IDLE_TIMEOUT_SECONDS + 1
        )

        response = self.client.get("/api/dashboard-updates?after_id=0")

        self.assertEqual(response.status_code, 401)
        self.assertFalse(self.signed_in())


if __name__ == "__main__":
    unittest.main()