"""
Two-factor authentication with time-based one-time codes (TOTP, RFC 6238).

Every user has a secret key that is shared with an authenticator app on
the user's phone (for example Google Authenticator or Microsoft
Authenticator). The app shows a new six-digit code every 30 seconds, and
the system calculates the same code from the secret key and the time.
"""

import hmac
import time

import pyotp
import segno


ISSUER_NAME = "CSIMS"

# A code from the previous or the next 30-second step is also accepted,
# so a small difference between the clocks of the phone and the server
# does not block the login.
ALLOWED_TIME_STEPS = (-1, 0, 1)


def new_secret():
    """Create a random secret key (32 Base32 characters, 160 bits)."""

    return pyotp.random_base32()


def format_secret(secret):
    """Split the key into groups of four characters for manual entry."""

    return " ".join(
        secret[index:index + 4] for index in range(0, len(secret), 4)
    )


def setup_uri(secret, username):
    """Return the otpauth:// address that the QR code contains."""

    return pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name=ISSUER_NAME
    )


def qr_code_image(uri):
    """Return the QR code as an SVG image that can be used in an <img> tag."""

    return segno.make(uri, error="m").svg_data_uri(scale=5, border=2)


def matching_time_step(secret, code, now=None):
    """
    Return the 30-second time step of a correct code, or None.

    The time step is saved after a successful login, so the same code
    cannot be used a second time.
    """

    code = "".join((code or "").split())

    if len(code) != 6 or not code.isdigit():
        return None

    totp = pyotp.TOTP(secret)
    current_step = int((time.time() if now is None else now) // totp.interval)

    for offset in ALLOWED_TIME_STEPS:
        step = current_step + offset

        if hmac.compare_digest(totp.generate_otp(step), code):
            return step

    return None
