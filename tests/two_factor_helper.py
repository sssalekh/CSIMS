"""Helper for tests that sign in through the login page."""

import re
import time

import pyotp

import storage.db as database


def current_code(secret, user_id=None):
    """Return a code that has not been used yet."""

    totp = pyotp.TOTP(secret)
    step = int(time.time() // totp.interval)

    if user_id is not None:
        connection = database.get_connection()
        try:
            row = connection.execute(
                "SELECT totp_last_step FROM users WHERE user_id = ?",
                (user_id,)
            ).fetchone()
        finally:
            connection.close()

        # The code of the current step was already used: take the next one,
        # which is also accepted.
        if row and row[0] is not None and row[0] >= step:
            step = row[0] + 1

    return totp.generate_otp(step)


def complete_two_factor(client):
    """Finish the second login step after a correct password."""

    with client.session_transaction() as session:
        user_id = session.get("two_factor_user_id")

    secret = database.get_two_factor_secret(user_id)
    path = "/verify_code" if secret else "/two_factor_setup"

    html = client.get(path).get_data(as_text=True)
    token = re.search(r'name="csrf_token"\s+value="([^"]+)"', html).group(1)

    if secret is None:
        with client.session_transaction() as session:
            secret = session["two_factor_new_secret"]

    return client.post(path, data={
        "csrf_token": token,
        "code": current_code(secret, user_id),
    })
