"""Tests for two-factor authentication with one-time codes."""

import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pyotp

import app as app_module
from app import app
import storage.db as database
from mfa import matching_time_step
from tests.two_factor_helper import complete_two_factor, current_code


PASSWORD = "TestPassword123!"


class TestTwoFactorAuthentication(unittest.TestCase):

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

        app_module.failed_logins.clear()
        self.addCleanup(app_module.failed_logins.clear)

        database.initialize_database()
        self.admin_id = database.create_initial_administrator(
            username="admin",
            password=PASSWORD
        )

        app.config["TESTING"] = True
        self.client = app.test_client()

    # ---------- helpers ----------

    def token(self, path):
        html = self.client.get(path).get_data(as_text=True)
        return re.search(
            r'name="csrf_token"\s+value="([^"]+)"', html
        ).group(1)

    def enter_password(self, username="admin", password=PASSWORD):
        return self.client.post("/", data={
            "csrf_token": self.token("/"),
            "username": username,
            "password": password,
        })

    def enter_code(self, path, code):
        return self.client.post(path, data={
            "csrf_token": self.token(path),
            "code": code,
        })

    def set_up_two_factor(self):
        """Sign in once and connect the authenticator app."""

        self.enter_password()
        complete_two_factor(self.client)

        with self.client.session_transaction() as session:
            session.clear()

        return database.get_two_factor_secret(self.admin_id)

    def signed_in(self):
        with self.client.session_transaction() as session:
            return "user_id" in session

    # ---------- codes ----------

    def test_code_check_allows_small_clock_difference(self):
        secret = pyotp.random_base32()
        totp = pyotp.TOTP(secret)
        now = 1_000_000_000

        previous_code = totp.at(now - 30)
        old_code = totp.at(now - 90)

        self.assertIsNotNone(matching_time_step(secret, previous_code, now))
        self.assertIsNone(matching_time_step(secret, old_code, now))
        self.assertIsNone(matching_time_step(secret, "12ab56", now))
        self.assertIsNone(matching_time_step(secret, "", now))

    # ---------- setup ----------

    def test_password_alone_does_not_sign_in(self):
        response = self.enter_password()

        self.assertEqual(response.status_code, 302)
        self.assertFalse(self.signed_in())
        self.assertTrue(
            self.client.get("/dashboard").headers["Location"].endswith("/")
        )

    def test_first_login_shows_qr_code_for_setup(self):
        response = self.enter_password()
        self.assertTrue(
            response.headers["Location"].endswith("/two_factor_setup")
        )

        page = self.client.get("/two_factor_setup")
        html = page.get_data(as_text=True)

        self.assertIn("data:image/svg+xml", html)
        self.assertEqual(page.headers["Cache-Control"], "no-store")
        self.assertIsNone(database.get_two_factor_secret(self.admin_id))

    def test_correct_first_code_finishes_setup(self):
        self.enter_password()
        self.client.get("/two_factor_setup")
        with self.client.session_transaction() as session:
            secret = session["two_factor_new_secret"]

        response = self.enter_code(
            "/two_factor_setup", pyotp.TOTP(secret).now()
        )

        self.assertEqual(response.status_code, 302)
        self.assertTrue(self.signed_in())
        self.assertEqual(
            database.get_two_factor_secret(self.admin_id), secret
        )

    def test_same_qr_code_after_signing_in_again(self):
        self.enter_password()
        self.client.get("/two_factor_setup")
        with self.client.session_transaction() as session:
            first_secret = session["two_factor_new_secret"]

        # The user scanned the code, went back and entered the password again.
        self.enter_password()
        self.client.get("/two_factor_setup")
        with self.client.session_transaction() as session:
            self.assertEqual(session["two_factor_new_secret"], first_secret)

        self.enter_code("/two_factor_setup", pyotp.TOTP(first_secret).now())

        self.assertTrue(self.signed_in())

    def test_wrong_first_code_does_not_finish_setup(self):
        self.enter_password()

        response = self.enter_code("/two_factor_setup", "000000")

        self.assertIn(
            "Invalid verification code", response.get_data(as_text=True)
        )
        self.assertFalse(self.signed_in())
        self.assertIsNone(database.get_two_factor_secret(self.admin_id))

    # ---------- login with a code ----------

    def test_login_with_correct_code(self):
        secret = self.set_up_two_factor()

        response = self.enter_password()
        self.assertTrue(response.headers["Location"].endswith("/verify_code"))

        self.enter_code("/verify_code", current_code(secret, self.admin_id))

        self.assertTrue(self.signed_in())
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

    def test_wrong_code_is_refused(self):
        self.set_up_two_factor()
        self.enter_password()

        response = self.enter_code("/verify_code", "000000")

        self.assertIn(
            "Invalid verification code", response.get_data(as_text=True)
        )
        self.assertFalse(self.signed_in())

    def test_code_cannot_be_used_twice(self):
        secret = self.set_up_two_factor()
        code = current_code(secret, self.admin_id)

        self.enter_password()
        self.enter_code("/verify_code", code)
        self.assertTrue(self.signed_in())

        with self.client.session_transaction() as session:
            session.clear()

        self.enter_password()
        self.enter_code("/verify_code", code)

        self.assertFalse(self.signed_in())

    def test_wrong_codes_lock_the_account(self):
        self.set_up_two_factor()
        self.enter_password()

        for _ in range(app_module.MAX_FAILED_LOGIN_ATTEMPTS - 1):
            self.enter_code("/verify_code", "000000")

        response = self.enter_code("/verify_code", "000000")
        self.assertEqual(response.status_code, 429)

        # While locked, even the correct password is refused.
        response = self.enter_password()
        self.assertEqual(response.status_code, 429)
        self.assertFalse(self.signed_in())

    def test_code_page_needs_the_password_first(self):
        response = self.client.get("/verify_code")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/"))

    def test_code_must_be_entered_within_time_limit(self):
        self.set_up_two_factor()
        self.enter_password()

        with self.client.session_transaction() as session:
            session["two_factor_started"] -= (
                app_module.TWO_FACTOR_TIMEOUT_SECONDS + 1
            )

        response = self.client.get("/verify_code")

        self.assertTrue(response.headers["Location"].endswith("/"))
        with self.client.session_transaction() as session:
            self.assertNotIn("two_factor_user_id", session)

    # ---------- lost phone ----------

    def test_password_reset_by_administrator_resets_two_factor(self):
        analyst_id = database.create_user(
            "analyst", PASSWORD, "Security Analyst"
        )
        connection = database.get_connection()
        try:
            connection.execute(
                "UPDATE users SET totp_secret = ? WHERE user_id = ?",
                (pyotp.random_base32(), analyst_id)
            )
            connection.commit()
        finally:
            connection.close()

        database.reset_user_password(analyst_id, "Temporary789!")

        self.assertIsNone(database.get_two_factor_secret(analyst_id))

    def test_recovery_code_resets_two_factor(self):
        self.set_up_two_factor()
        code = database.create_recovery_code(self.admin_id)

        self.assertTrue(database.reset_password_with_recovery_code(
            "admin", code, "NewPassword456!"
        ))

        self.assertIsNone(database.get_two_factor_secret(self.admin_id))


if __name__ == "__main__":
    unittest.main()
