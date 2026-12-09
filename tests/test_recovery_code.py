"""Tests for resetting an Administrator password with a recovery code."""

import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app as app_module
from app import app
import storage.db as database


PASSWORD = "TestPassword123!"
NEW_PASSWORD = "NewPassword456!"


class TestRecoveryCode(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        database_path_patch = patch.object(
            database,
            "DATABASE_PATH",
            Path(self.temp_dir.name) / "test_recovery.db"
        )
        database_path_patch.start()
        self.addCleanup(database_path_patch.stop)

        version_patch = patch(
            "flask.testing._get_werkzeug_version",
            return_value="3.1.9"
        )
        version_patch.start()
        self.addCleanup(version_patch.stop)

        app_module.failed_logins.clear()
        self.addCleanup(app_module.failed_logins.clear)

        database.initialize_database()
        self.admin_id = database.create_initial_administrator(
            username="admin", password=PASSWORD
        )
        self.code = database.create_recovery_code(self.admin_id)

        app.config["TESTING"] = True
        self.client = app.test_client()

    # ---------- helpers ----------

    def csrf_token(self, path):
        html = self.client.get(path).get_data(as_text=True)
        return re.search(
            r'name="csrf_token"\s+value="([^"]+)"', html
        ).group(1)

    def recover(self, code, username="admin", password=NEW_PASSWORD,
                confirm=None):
        return self.client.post("/forgot_password", data={
            "csrf_token": self.csrf_token("/forgot_password"),
            "username": username,
            "recovery_code": code,
            "new_password": password,
            "confirm_password": password if confirm is None else confirm,
        })

    def stored_hash(self):
        connection = database.get_connection()
        try:
            return connection.execute(
                "SELECT recovery_code_hash FROM users WHERE user_id = ?",
                (self.admin_id,)
            ).fetchone()[0]
        finally:
            connection.close()

    # ---------- database ----------

    def test_code_format_and_only_hash_is_stored(self):
        self.assertRegex(self.code, r"^([A-Z2-9]{4}-){3}[A-Z2-9]{4}$")
        self.assertNotIn(self.code, self.stored_hash())
        self.assertNotIn(
            database.normalise_recovery_code(self.code), self.stored_hash()
        )
        self.assertTrue(database.has_recovery_code(self.admin_id))

    def test_code_is_accepted_without_dashes_and_in_lower_case(self):
        code = self.code.replace("-", "").lower()

        self.assertTrue(
            database.reset_password_with_recovery_code("admin", code,
                                                       NEW_PASSWORD)
        )
        self.assertIsNotNone(database.authenticate_user("admin", NEW_PASSWORD))

    def test_code_works_only_once(self):
        self.assertTrue(database.reset_password_with_recovery_code(
            "admin", self.code, NEW_PASSWORD))
        self.assertFalse(database.reset_password_with_recovery_code(
            "admin", self.code, "AnotherPassword789!"))
        self.assertFalse(database.has_recovery_code(self.admin_id))

    def test_new_code_replaces_old_code(self):
        new_code = database.create_recovery_code(self.admin_id)

        self.assertNotEqual(new_code, self.code)
        self.assertFalse(database.reset_password_with_recovery_code(
            "admin", self.code, NEW_PASSWORD))
        self.assertTrue(database.reset_password_with_recovery_code(
            "admin", new_code, NEW_PASSWORD))

    def test_security_analyst_cannot_have_or_use_a_code(self):
        analyst_id = database.create_user(
            "analyst", "AnalystPass123!", "Security Analyst"
        )

        with self.assertRaises(ValueError):
            database.create_recovery_code(analyst_id)

        self.assertFalse(database.reset_password_with_recovery_code(
            "analyst", self.code, NEW_PASSWORD))

    def test_short_new_password_is_refused(self):
        with self.assertRaises(ValueError):
            database.reset_password_with_recovery_code(
                "admin", self.code, "short")

        self.assertTrue(database.has_recovery_code(self.admin_id))

    # ---------- web pages ----------

    def test_login_page_links_to_forgot_password(self):
        html = self.client.get("/").get_data(as_text=True)
        self.assertIn("/forgot_password", html)

    def test_forgot_password_page_shows_hint_for_analysts(self):
        html = self.client.get("/forgot_password").get_data(as_text=True)
        self.assertIn("Contact your Administrator", html)

    def test_reset_with_correct_code(self):
        response = self.recover(self.code)

        self.assertEqual(response.status_code, 302)
        self.assertIsNotNone(database.authenticate_user("admin", NEW_PASSWORD))
        self.assertIsNone(database.authenticate_user("admin", PASSWORD))

    def test_wrong_code_gives_general_error(self):
        response = self.recover("AAAA-BBBB-CCCC-DDDD")

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "Invalid username or recovery code",
            response.get_data(as_text=True)
        )
        self.assertIsNotNone(database.authenticate_user("admin", PASSWORD))

    def test_passwords_must_match(self):
        response = self.recover(self.code, confirm="Different123!")

        self.assertIn("Passwords do not match", response.get_data(as_text=True))
        self.assertTrue(database.has_recovery_code(self.admin_id))

    def test_guessing_codes_locks_the_account(self):
        for _ in range(4):
            self.recover("AAAA-BBBB-CCCC-DDDD")

        response = self.recover("AAAA-BBBB-CCCC-DDDD")
        self.assertEqual(response.status_code, 429)

        # Even the correct code is refused while the account is locked.
        response = self.recover(self.code)
        self.assertEqual(response.status_code, 429)
        self.assertIsNotNone(database.authenticate_user("admin", PASSWORD))

    def test_setup_shows_recovery_code_once(self):
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)

        with patch.object(database, "DATABASE_PATH",
                          Path(temp_dir.name) / "setup.db"), \
                patch.object(app_module, "should_process_dataset",
                             return_value=False):
            database.initialize_database()

            response = self.client.post("/setup", data={
                "csrf_token": self.csrf_token("/setup"),
                "username": "boss",
                "password": PASSWORD,
                "confirm_password": PASSWORD,
            })
            html = response.get_data(as_text=True)

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            code = re.search(r'id="recovery-code">([A-Z2-9-]+)<', html).group(1)

            self.assertTrue(database.reset_password_with_recovery_code(
                "boss", code, NEW_PASSWORD))

    def test_administrator_can_create_new_code_with_password(self):
        with self.client.session_transaction() as session:
            session["user_id"] = self.admin_id
            session["user"] = "admin"
            session["role"] = "Administrator"

        token = self.csrf_token("/change_password")

        response = self.client.post("/recovery_code", data={
            "csrf_token": token, "current_password": "WrongPassword!"
        })
        self.assertEqual(response.status_code, 302)

        response = self.client.post("/recovery_code", data={
            "csrf_token": token, "current_password": PASSWORD
        })
        html = response.get_data(as_text=True)
        new_code = re.search(r'id="recovery-code">([A-Z2-9-]+)<', html).group(1)

        self.assertNotEqual(new_code, self.code)
        self.assertFalse(database.reset_password_with_recovery_code(
            "admin", self.code, NEW_PASSWORD))

    def test_analyst_cannot_create_a_code(self):
        analyst_id = database.create_user(
            "analyst", "AnalystPass123!", "Security Analyst"
        )
        connection = database.get_connection()
        try:
            connection.execute(
                "UPDATE users SET must_change_password = 0 WHERE user_id = ?",
                (analyst_id,)
            )
            connection.commit()
        finally:
            connection.close()

        with self.client.session_transaction() as session:
            session["user_id"] = analyst_id
            session["user"] = "analyst"
            session["role"] = "Security Analyst"

        token = self.csrf_token("/change_password")
        response = self.client.post("/recovery_code", data={
            "csrf_token": token, "current_password": "AnalystPass123!"
        })

        self.assertEqual(response.status_code, 403)


if __name__ == "__main__":
    unittest.main()
