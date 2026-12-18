from datetime import datetime, timezone
import os
import secrets
import sqlite3
from pathlib import Path

from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from werkzeug.security import check_password_hash, generate_password_hash


# ============================================================
# DATABASE CONFIGURATION
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASE_PATH = PROJECT_ROOT / "csims_v2.db"
SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


VALID_ROLES = {
    "Administrator",
    "Security Analyst"
}

VALID_SEVERITIES = {
    "Low",
    "Medium",
    "High",
    "Critical"
}

# Initial severity is determined by the incident category (Thesis Table 4).
CATEGORY_INITIAL_SEVERITY = {
    "Reconnaissance": "Low",
    "Dos / DDoS": "High",
    "Exploitation": "Critical",
    "Other suspicious activity": "Medium"
}

VALID_CATEGORIES = set(CATEGORY_INITIAL_SEVERITY)

VALID_STATUSES = {
    "New",
    "In Progress",
    "Resolved",
    "Closed"
}


# ============================================================
# CONNECTION
# ============================================================

def get_connection():
    """Create a connection to the CSIMS database."""

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=30
    )

    connection.execute("PRAGMA foreign_keys = ON")
    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():
    """Create database tables and migrate category columns."""

    if not SCHEMA_PATH.exists():
        raise FileNotFoundError(
            f"Database schema not found: {SCHEMA_PATH}"
        )

    connection = get_connection()

    try:
        with open(SCHEMA_PATH, "r", encoding="utf-8") as file:
            schema = file.read()

        connection.executescript(schema)

        # Migrate users.must_change_password.
        user_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        if "must_change_password" not in user_columns:
            connection.execute(
                """
                ALTER TABLE users
                ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT 0
                CHECK (must_change_password IN (0, 1))
                """
            )
        # Migrate users.recovery_code_hash.
        if "recovery_code_hash" not in user_columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN recovery_code_hash VARCHAR(255)"
            )

        # Migrate the two-factor authentication columns.
        if "totp_secret" not in user_columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN totp_secret VARCHAR(32)"
            )

        if "totp_last_step" not in user_columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN totp_last_step INTEGER"
            )

        # Migrate incidents.category.
        incident_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(incidents)"
            ).fetchall()
        }

        if "category" not in incident_columns:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN category TEXT"
            )
            
        # Migrate incident connection features.
        for column, column_type, _ in INCIDENT_FEATURE_COLUMNS.values():
            if column not in incident_columns:
                connection.execute(
                    f"ALTER TABLE incidents ADD COLUMN {column} {column_type}"
                )

        # Migrate detection_rules.category.
        rule_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(detection_rules)"
            ).fetchall()
        }

        if "category" not in rule_columns:
            connection.execute(
                """
                ALTER TABLE detection_rules
                ADD COLUMN category TEXT
                CHECK (
                    category IS NULL
                    OR category IN (
                        'Reconnaissance',
                        'Dos / DDoS',
                        'Exploitation',
                        'Other suspicious activity'
                    )
                )
                """
            )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# USER MANAGEMENT
# ============================================================


def authenticate_user(username, password):
    """Authenticate an active user."""

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT
                user_id AS id,
                username,
                password_hash,
                role,
                is_active
            FROM users
            WHERE username = ?
            """,
            (username,)
        ).fetchone()

        if not user or not user["is_active"]:
            return None

        if not check_password_hash(user["password_hash"], password):
            return None

        return {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"]
        }

    finally:
        connection.close()


def get_active_user(user_id):
    """Return the current data of an active user."""

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT
                user_id AS id,
                username,
                role,
                is_active,
                must_change_password
            FROM users
            WHERE user_id = ?
            AND is_active = 1
            """,
            (user_id,)
        ).fetchone()

        if user is None:
            return None

        return dict(user)

    finally:
        connection.close()


def get_users():
    """Return all users without password hashes."""

    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT
                user_id AS id,
                username,
                role,
                is_active,
                must_change_password,
                totp_secret IS NOT NULL AS has_two_factor,
                CASE
                    WHEN username = 'deleted_user_' || user_id THEN 1
                    ELSE 0
                END AS is_deleted,
                created_at
            FROM users
            ORDER BY user_id
            """
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def administrator_exists():
    """Check whether an active administrator already exists."""

    connection = get_connection()

    try:
        administrator = connection.execute(
            """
            SELECT user_id
            FROM users
            WHERE role = 'Administrator'
            AND is_active = 1
            LIMIT 1
            """
        ).fetchone()

        return administrator is not None

    finally:
        connection.close()
        

def administrator_account_exists():
    """Check whether any administrator account already exists."""

    connection = get_connection()

    try:
        administrator = connection.execute(
            """
            SELECT user_id
            FROM users
            WHERE role = 'Administrator'
            LIMIT 1
            """
        ).fetchone()

        return administrator is not None

    finally:
        connection.close()


def create_initial_administrator(username, password):
    """Atomically create the first administrator account."""

    username = username.strip()

    if not username or not password:
        raise ValueError("Username and password are required.")

    check_password_rules(password)

    password_hash = generate_password_hash(password)
    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        administrator = connection.execute(
            """
            SELECT user_id
            FROM users
            WHERE role = 'Administrator'
            LIMIT 1
            """
        ).fetchone()

        if administrator is not None:
            raise ValueError("An administrator account already exists.")

        cursor = connection.execute(
            """
            INSERT INTO users (
                username,
                password_hash,
                role
            )
            VALUES (?, ?, ?)
            """,
            (username, password_hash, "Administrator")
        )

        connection.commit()
        return cursor.lastrowid

    except sqlite3.IntegrityError:
        connection.rollback()
        raise ValueError("Username already exists.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def create_user(username, password, role):
    """
    Create a user with a securely hashed temporary password.

    The password is chosen by the Administrator, so the user must replace
    it with a personal password at the first login.
    """

    username = username.strip()

    if not username or not password:
        raise ValueError("Username and password are required.")
    
    check_password_rules(password)

    if role not in VALID_ROLES:
        raise ValueError("Invalid user role.")

    password_hash = generate_password_hash(password)
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            INSERT INTO users (
                username,
                password_hash,
                role,
                must_change_password
            )
            VALUES (?, ?, ?, 1)
            """,
            (username, password_hash, role)
        )

        connection.commit()
        return cursor.lastrowid

    except sqlite3.IntegrityError:
        connection.rollback()
        raise ValueError("Username already exists.")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


MIN_PASSWORD_LENGTH = 8

PASSWORD_RULES_MESSAGE = (
    "Password must be at least 8 characters long and contain an uppercase "
    "letter, a lowercase letter, a digit and a special character."
)


def password_follows_rules(password):
    """
    Check the password policy: at least 8 characters, with at least one
    uppercase letter, one lowercase letter, one digit and one special
    character (any character that is not a letter or a digit).
    """

    password = password or ""

    return (
        len(password) >= MIN_PASSWORD_LENGTH
        and any(character.isupper() for character in password)
        and any(character.islower() for character in password)
        and any(character.isdigit() for character in password)
        and any(not character.isalnum() for character in password)
    )


def check_password_rules(password):
    """Raise ValueError with a clear message if the policy is not met."""

    if not password_follows_rules(password):
        raise ValueError(PASSWORD_RULES_MESSAGE)


def change_password(user_id, current_password, new_password):
    """
    Let a user replace their own password.

    The current password must be confirmed. After the change the
    must_change_password flag is cleared, so a temporary password set by
    an Administrator is no longer valid.
    """

    if not current_password or not new_password:
        raise ValueError("All password fields are required.")

    check_password_rules(new_password)

    if new_password == current_password:
        raise ValueError(
            "The new password must be different from the current password."
        )

    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        user = connection.execute(
            """
            SELECT password_hash
            FROM users
            WHERE user_id = ?
            AND is_active = 1
            """,
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("Active user not found.")

        if not check_password_hash(user["password_hash"], current_password):
            raise ValueError("The current password is incorrect.")

        connection.execute(
            """
            UPDATE users
            SET password_hash = ?,
                must_change_password = 0
            WHERE user_id = ?
            """,
            (generate_password_hash(new_password), user_id)
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def reset_user_password(user_id, temporary_password):
    """
    Set a temporary password for another user (Administrator action).

    The user must replace the temporary password at the next login, so the
    Administrator does not keep knowing the user's personal password.
    Two-factor authentication is also reset, so a user who has lost the
    phone sets up the authenticator app again at the next login.
    """

    if not temporary_password:
        raise ValueError("A temporary password is required.")

    check_password_rules(temporary_password)

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            UPDATE users
            SET password_hash = ?,
                must_change_password = 1,
                totp_secret = NULL,
                totp_last_step = NULL
            WHERE user_id = ?
            AND is_active = 1
            """,
            (generate_password_hash(temporary_password), user_id)
        )

        if cursor.rowcount == 0:
            raise ValueError("Active user not found.")

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def set_user_active(user_id, is_active):
    """
    Activate or deactivate a user account.

    A deactivated user cannot log in and is signed out at the next request,
    while the account and its comments are preserved. The last active
    Administrator cannot be deactivated, and accounts that were anonymized
    by delete_user() cannot be activated again.
    """

    connection = get_connection()

    try:
        # Keep the checks and the update in one transaction.
        connection.execute("BEGIN IMMEDIATE")

        user = connection.execute(
            """
            SELECT user_id, username, role, is_active
            FROM users
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("User not found.")

        if is_active and user["username"] == f"deleted_user_{user_id}":
            raise ValueError("Deleted accounts cannot be activated.")

        if (
            not is_active
            and user["role"] == "Administrator"
            and user["is_active"]
        ):
            active_admins = connection.execute(
                """
                SELECT COUNT(*)
                FROM users
                WHERE role = 'Administrator'
                AND is_active = 1
                """
            ).fetchone()[0]

            if active_admins <= 1:
                raise ValueError(
                    "Cannot deactivate the last active administrator."
                )

        connection.execute(
            """
            UPDATE users
            SET is_active = ?
            WHERE user_id = ?
            """,
            (int(bool(is_active)), user_id)
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def set_user_role(user_id, role):
    """Change a user's role."""

    if role not in VALID_ROLES:
        raise ValueError("Invalid user role.")

    connection = get_connection()

    try:
        user = connection.execute(
            """
            SELECT user_id, role, is_active
            FROM users
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("User not found.")

        if (
            user["role"] == "Administrator"
            and role != "Administrator"
            and user["is_active"]
        ):
            active_admins = connection.execute(
                """
                SELECT COUNT(*)
                FROM users
                WHERE role = 'Administrator'
                AND is_active = 1
                """
            ).fetchone()[0]

            if active_admins <= 1:
                raise ValueError(
                    "Cannot change the role of the last active administrator."
                )

        connection.execute(
            """
            UPDATE users
            SET role = ?
            WHERE user_id = ?
            """,
            (role, user_id)
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def delete_user(user_id):
    """
    Delete a user account while preserving comment authorship.

    Users without comments and history entries are physically deleted.
    Other users are anonymized and deactivated.
    """

    connection = get_connection()

    try:
        # Keep the check and the following operation in one transaction.
        connection.execute("BEGIN IMMEDIATE")

        user = connection.execute(
            """
            SELECT user_id, role, is_active
            FROM users
            WHERE user_id = ?
            """,
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("User not found.")

        # Only an active Administrator can be the last active one.
        if user["role"] == "Administrator" and user["is_active"]:
            admin_count = connection.execute(
                """
                SELECT COUNT(*)
                FROM users
                WHERE role = 'Administrator'
                AND is_active = 1
                """
            ).fetchone()[0]

            if admin_count <= 1:
                raise ValueError(
                    "Cannot delete the last active administrator."
                )

        # Comments and history entries must keep their author.
        activity_count = connection.execute(
            """
            SELECT
                (SELECT COUNT(*) FROM incident_comments WHERE user_id = ?)
                + (SELECT COUNT(*) FROM incident_history WHERE user_id = ?)
            """,
            (user_id, user_id)
        ).fetchone()[0]

        if activity_count > 0:
            connection.execute(
                """
                UPDATE users
                SET username = ?,
                    is_active = 0
                WHERE user_id = ?
                """,
                (f"deleted_user_{user_id}", user_id)
            )

            connection.commit()
            return "anonymized"

        connection.execute(
            """
            DELETE FROM users
            WHERE user_id = ?
            """,
            (user_id,)
        )

        connection.commit()
        return "deleted"

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# DETECTION RULES
# ============================================================


def register_detection_rules(rules):
    """Register detection rules while preserving their enabled states."""

    connection = get_connection()

    try:
        for rule in rules:
            existing = connection.execute(
                """
                SELECT rule_id
                FROM detection_rules
                WHERE name = ?
                """,
                (rule.name,)
            ).fetchone()

            if existing is None:
                connection.execute(
                    """
                    INSERT INTO detection_rules (
                        name,
                        description,
                        category,
                        default_severity
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        rule.name,
                        rule.description,
                        rule.category,
                        rule.severity
                    )
                )
            else:
                connection.execute(
                    """
                    UPDATE detection_rules
                    SET description = ?,
                        category = ?,
                        default_severity = ?
                    WHERE rule_id = ?
                    """,
                    (
                        rule.description,
                        rule.category,
                        rule.severity,
                        existing["rule_id"]
                    )
                )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()



def get_enabled_rule_ids(rules, connection=None):
    """Return logical IDs of currently enabled detection rules."""

    owns_connection = connection is None

    if owns_connection:
        connection = get_connection()

    try:
        enabled_rule_ids = set()

        for rule in rules:
            row = connection.execute(
                """
                SELECT rule_id
                FROM detection_rules
                WHERE name = ?
                AND is_enabled = 1
                """,
                (rule.name,)
            ).fetchone()

            if row is not None:
                enabled_rule_ids.add(rule.rule_id)

        return enabled_rule_ids

    finally:
        if owns_connection:
            connection.close()


def get_detection_rules():
    """Return all registered detection rules."""

    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT
                rule_id AS id,
                name,
                description,
                category,
                default_severity AS severity,
                is_enabled,
                created_at
            FROM detection_rules
            ORDER BY rule_id
            """
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def toggle_detection_rule(rule_id):
    """Toggle the enabled state of a detection rule."""

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            UPDATE detection_rules
            SET is_enabled = 1 - is_enabled
            WHERE rule_id = ?
            """,
            (rule_id,)
        )

        if cursor.rowcount == 0:
            raise ValueError("Detection rule not found.")

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()



# ============================================================
# DATASET PROCESSING
# ============================================================



def get_detection_rule_database_ids(rules):
    """Resolve database IDs for registered detection rules."""

    connection = get_connection()

    try:
        rule_database_ids = {}

        for rule in rules:
            row = connection.execute(
                """
                SELECT rule_id
                FROM detection_rules
                WHERE name = ?
                """,
                (rule.name,)
            ).fetchone()

            if row is None:
                raise ValueError(
                    f"Detection rule is not registered: {rule.name}"
                )

            rule_database_ids[rule.rule_id] = row["rule_id"]

        return rule_database_ids

    finally:
        connection.close()



# ============================================================
# INCIDENT STORAGE
# ============================================================

# Connection features copied from the dataset record into the incident.
# Dataset column -> (incident column, SQL type, Python type).
# They are used only to compare incidents, detection does not use them.
INCIDENT_FEATURE_COLUMNS = {
    "proto": ("proto", "VARCHAR(20)", str),
    "service": ("service", "VARCHAR(20)", str),
    "state": ("state", "VARCHAR(10)", str),
    "sbytes": ("sbytes", "INTEGER", int),
    "dbytes": ("dbytes", "INTEGER", int),
    "Sload": ("sload", "REAL", float),
    "tcprtt": ("tcprtt", "REAL", float),
}


def extract_incident_features(records, source_record_id):
    """Return the connection features of one dataset record."""

    values = {
        column: None
        for column, _, _ in INCIDENT_FEATURE_COLUMNS.values()
    }

    row = records.loc[source_record_id]

    for feature, (column, _, value_type) in INCIDENT_FEATURE_COLUMNS.items():
        if feature not in records.columns:
            continue

        value = row[feature]

        try:
            if value is None or value != value:  # empty or NaN
                continue

            if value_type is str:
                text = str(value).strip().lower()
                values[column] = text if text and text != "-" else None
            else:
                values[column] = value_type(float(value))

        except (TypeError, ValueError):
            values[column] = None

    return values

def save_detection_results(
    incidents,
    records,
    rules,
    rule_database_ids=None,
    connection=None
): # save detected incidents and their matched rules

    owns_connection = connection is None

    if owns_connection:
        connection = get_connection()

    inserted_incidents = 0

    try:
        connection.execute("BEGIN IMMEDIATE")

        # resolve database rule IDs if no mapping was happened 
        if rule_database_ids is None:
            rule_database_ids = {}

            for rule in rules:
                row = connection.execute(
                    """
                    SELECT rule_id
                    FROM detection_rules
                    WHERE name = ?
                    """,
                    (rule.name,)
                ).fetchone()

                if row is None:
                    raise ValueError(
                        f"Detection rule is not registered: {rule.rule_id}"
                    )

                rule_database_ids[rule.rule_id] = row["rule_id"]

        # validate the mapping
        missing_rule_ids = [
            rule.rule_id
            for rule in rules
            if rule.rule_id not in rule_database_ids
        ]

        if missing_rule_ids:
            raise ValueError(
                "Missing database IDs for detection rules: "
                + ", ".join(sorted(missing_rule_ids))
            )

        for _, incident in incidents.iterrows():

            source_record_id = int(
                incident["source_record_id"]
            )

            category = incident["category"]
            severity = incident["severity"]

            matched_rule_ids = set(
                incident["matched_rule_ids"]
            )

            if category not in VALID_CATEGORIES:
                raise ValueError(
                    f"Invalid incident category: {category}"
                )

            expected_severity = CATEGORY_INITIAL_SEVERITY[category]

            if severity != expected_severity:
                raise ValueError(
                    f"Category '{category}' requires initial severity "
                    f"'{expected_severity}', not '{severity}'."
                )

            unknown_rule_ids = (
                matched_rule_ids - set(rule_database_ids)
            )

            if unknown_rule_ids:
                raise ValueError(
                    "Unknown matched detection rules: "
                    + ", ".join(sorted(unknown_rule_ids))
                )

            matched_rules = [
                rule
                for rule in rules
                if rule.rule_id in matched_rule_ids
            ]
            
            # Recheck rule states inside the write transaction.
            # This prevents disabled rules from creating new incidents.
            active_matched_rules = []
            
            for rule in matched_rules:
                database_rule_id = rule_database_ids[rule.rule_id]
                
                rule_state = connection.execute(
                    """
                    SELECT is_enabled
                    FROM detection_rules
                    WHERE rule_id = ?
                    """,
                    (database_rule_id,)
                    ).fetchone()
                
                if rule_state is not None and rule_state["is_enabled"] == 1:
                    active_matched_rules.append(rule)
                    
                    # If all matched rules were disabled, do not create an incident.
            if not active_matched_rules:
                continue
            
            matched_rules = active_matched_rules
            
            # Recalculate category and severity using only currently enabled rules.
            severity_priority = {
            "Low": 1,
            "Medium": 2,
            "High": 3,
            "Critical": 4
            }

            highest_priority_rule = max(
            matched_rules,
            key=lambda rule: severity_priority[rule.severity]
            )

            category = highest_priority_rule.category
            severity = highest_priority_rule.severity

            if not matched_rules:
                raise ValueError(
                    f"Incident for source record {source_record_id} "
                    "has no matched detection rules."
                )

            # Check whether this source record already has an incident.
            existing_incident = connection.execute(
                """
                SELECT incident_id
                FROM incidents
                WHERE source_record_id = ?
                """,
                (source_record_id,)
            ).fetchone()

            # Preserve existing incidents and their history.
            if existing_incident is not None:
                continue

            if source_record_id not in records.index:
                raise ValueError(
                    f"Source record {source_record_id} "
                    "does not exist in the supplied batch."
                )

            # Build the incident description from matched rules.
            description = " ".join(
                rule.description.strip()
                for rule in matched_rules
                if rule.description
            )

            features = extract_incident_features(records, source_record_id)

            # insert one incident
            cursor = connection.execute(
                """
                INSERT INTO incidents (
                    source_record_id,
                    category,
                    severity,
                    status,
                    description,
                    proto,
                    service,
                    state,
                    sbytes,
                    dbytes,
                    sload,
                    tcprtt
                )
                VALUES (?, ?, ?, 'New', ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    source_record_id,
                    category,
                    severity,
                    description,
                    features["proto"],
                    features["service"],
                    features["state"],
                    features["sbytes"],
                    features["dbytes"],
                    features["sload"],
                    features["tcprtt"]
                )
            )

            incident_id = cursor.lastrowid
            inserted_incidents += 1

            for rule in matched_rules:
                connection.execute(
                    """
                    INSERT INTO incident_rules (
                        incident_id,
                        rule_id
                    )
                    VALUES (?, ?)
                    """,
                    (
                        incident_id,
                        rule_database_ids[rule.rule_id]
                    )
                )

        connection.commit()
        return inserted_incidents

    except Exception:
        connection.rollback()
        raise

    finally:
        if owns_connection:
            connection.close()

# ============================================================
# LOCAL TIME
# ============================================================

# All times are stored in the database in UTC. They are shown to the
# users in the local time zone of the organisation, which is set with
# the CSIMS_TIMEZONE environment variable (default: Europe/Vilnius).
# Daylight saving time is taken into account automatically.

STORED_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
DEFAULT_TIMEZONE = "Europe/Vilnius"


def timezone_name():
    """Return the name of the configured local time zone."""

    return os.environ.get("CSIMS_TIMEZONE", "").strip() or DEFAULT_TIMEZONE


def local_timezone():
    """Return the configured local time zone."""

    name = timezone_name()

    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as error:
        raise RuntimeError(
            f"Unknown time zone in CSIMS_TIMEZONE: {name}"
        ) from error


def to_local(value):
    """
    Convert a stored UTC time ('2026-12-08 20:15:30' or a datetime
    without time zone) into the local time. Wrong values return None.
    """

    if isinstance(value, datetime):
        moment = value
    else:
        try:
            moment = datetime.strptime(str(value), STORED_TIME_FORMAT)
        except (TypeError, ValueError):
            return None

    return (
        moment.replace(tzinfo=timezone.utc)
        .astimezone(local_timezone())
        .replace(tzinfo=None)
    )


def format_local(value, pattern=STORED_TIME_FORMAT):
    """Show a stored UTC time in the local time zone."""

    local = to_local(value)

    if local is None:
        return "" if value is None else str(value)

    return local.strftime(pattern)


def local_to_utc(value):
    """
    Convert a local time in the stored format into UTC, for example
    for the From and To fields of the incident filter.
    """

    try:
        moment = datetime.strptime(str(value), STORED_TIME_FORMAT)
    except (TypeError, ValueError):
        return None

    return (
        moment.replace(tzinfo=local_timezone())
        .astimezone(timezone.utc)
        .strftime(STORED_TIME_FORMAT)
    )


def normalise_filter_datetime(value, end_of_minute=False):
    """
    Convert a time filter value such as '2026-11-27T20:50' into the
    stored format '2026-11-27 20:50:00'. Invalid values return None,
    so an unknown filter value is ignored instead of causing an error.
    """

    if not value or not str(value).strip():
        return None

    text = str(value).strip().replace("T", " ")

    for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            moment = datetime.strptime(text, pattern)
        except ValueError:
            continue

        if pattern == "%Y-%m-%d" and end_of_minute:
            moment = moment.replace(hour=23, minute=59, second=59)
        elif pattern == "%Y-%m-%d %H:%M" and end_of_minute:
            moment = moment.replace(second=59)

        return moment.strftime("%Y-%m-%d %H:%M:%S")

    return None


def get_incidents_page(
    search=None,
    severity=None,
    status=None,
    category=None,
    date_from=None,
    date_to=None,
    limit=20,
    offset=0
):
    """Return one page of incidents and the total number of matching records."""

    limit = max(1, min(int(limit), 100))
    offset = max(0, int(offset))

    connection = get_connection()

    try:
        where_clause = "WHERE 1 = 1"
        parameters = []

        if search and search.strip():
            pattern = f"%{search.strip()}%"
            where_clause += """
                AND (
                    CAST(incidents.incident_id AS TEXT) LIKE ?
                    OR incidents.category LIKE ?
                    OR incidents.description LIKE ?
                    OR CAST(incidents.source_record_id AS TEXT) LIKE ?
                )
            """
            parameters.extend([pattern] * 4)

        if severity in VALID_SEVERITIES:
            where_clause += " AND incidents.severity = ?"
            parameters.append(severity)

        if status in VALID_STATUSES:
            where_clause += " AND incidents.status = ?"
            parameters.append(status)

        if category in VALID_CATEGORIES:
            where_clause += " AND incidents.category = ?"
            parameters.append(category)
            
        date_from = normalise_filter_datetime(date_from)
        date_to = normalise_filter_datetime(date_to, end_of_minute=True)

        if date_from:
            where_clause += " AND incidents.created_at >= ?"
            parameters.append(date_from)

        if date_to:
            where_clause += " AND incidents.created_at <= ?"
            parameters.append(date_to)

        total = connection.execute(
            f"""
                SELECT COUNT(*)
                FROM incidents
                {where_clause}
            """,
            parameters
        ).fetchone()[0]

        query = f"""
            SELECT
                incidents.incident_id AS id,
                incidents.source_record_id,
                incidents.category,
                incidents.severity,
                incidents.status,
                incidents.description,
                incidents.created_at AS detected_at,
                (
                    SELECT incident_comments.comment_text
                    FROM incident_comments
                    WHERE incident_comments.incident_id =
                        incidents.incident_id
                    ORDER BY incident_comments.comment_id DESC
                    LIMIT 1
                ) AS latest_comment
            FROM incidents
            {where_clause}
            ORDER BY incidents.created_at DESC,
                    incidents.incident_id DESC
            LIMIT ? OFFSET ?
        """

        query_parameters = parameters + [limit, offset]

        rows = connection.execute(
            query,
            query_parameters
        ).fetchall()

        return {
            "incidents": [dict(row) for row in rows],
            "total": total
        }

    finally:
        connection.close()


def get_latest_incident_id():
    """Return the highest incident ID currently stored, or zero."""

    connection = get_connection()

    try:
        row = connection.execute(
            """
            SELECT COALESCE(MAX(incident_id), 0) AS latest_id
            FROM incidents
            """
        ).fetchone()

        return int(row["latest_id"])

    finally:
        connection.close()



def get_incidents_after_id(
    after_id,
    search=None,
    severity=None,
    status=None,
    category=None,
    date_from=None,
    date_to=None,
    limit=500
):
    """Return newly created incidents after an ID, in ascending order."""

    after_id = max(0, int(after_id))
    limit = max(1, min(int(limit), 500))

    connection = get_connection()

    try:
        query = """
            SELECT
                incidents.incident_id AS id,
                incidents.source_record_id,
                incidents.category,
                incidents.severity,
                incidents.status,
                incidents.description,
                incidents.created_at AS detected_at,
                (
                    SELECT incident_comments.comment_text
                    FROM incident_comments
                    WHERE incident_comments.incident_id =
                        incidents.incident_id
                    ORDER BY incident_comments.comment_id DESC
                    LIMIT 1
                ) AS latest_comment
            FROM incidents
            WHERE incidents.incident_id > ?
        """

        parameters = [after_id]

        if search:
            pattern = f"%{search.strip()}%"
            query += """
                AND (
                    CAST(incidents.incident_id AS TEXT) LIKE ?
                    OR incidents.category LIKE ?
                    OR incidents.description LIKE ?
                    OR CAST(incidents.source_record_id AS TEXT) LIKE ?
                )
            """
            parameters.extend([pattern] * 4)

        if severity in VALID_SEVERITIES:
            query += " AND incidents.severity = ?"
            parameters.append(severity)

        if status in VALID_STATUSES:
            query += " AND incidents.status = ?"
            parameters.append(status)

        if category in VALID_CATEGORIES:
            query += " AND incidents.category = ?"
            parameters.append(category)
            
        date_from = normalise_filter_datetime(date_from)
        date_to = normalise_filter_datetime(date_to, end_of_minute=True)

        if date_from:
            query += " AND incidents.created_at >= ?"
            parameters.append(date_from)

        if date_to:
            query += " AND incidents.created_at <= ?"
            parameters.append(date_to)

        query += """
            ORDER BY incidents.incident_id ASC
            LIMIT ?
        """

        parameters.append(limit)

        rows = connection.execute(query, parameters).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()



def get_incident_detail(incident_id):
    """Return incident details, matched rules and comments."""

    connection = get_connection()

    try:
        incident = connection.execute(
            """
            SELECT
                incident_id AS id,
                source_record_id,
                category,
                severity,
                status,
                description,
                created_at AS detected_at,
                created_at,
                proto,
                service,
                state,
                sbytes,
                dbytes,
                sload,
                tcprtt
            FROM incidents
            WHERE incident_id = ?
            """,
            (incident_id,)
        ).fetchone()

        if incident is None:
            return None

        rules = connection.execute(
            """
            SELECT
                detection_rules.rule_id,
                detection_rules.name,
                detection_rules.description,
                detection_rules.category,
                detection_rules.default_severity AS severity
            FROM incident_rules
            JOIN detection_rules
                ON detection_rules.rule_id = incident_rules.rule_id
            WHERE incident_rules.incident_id = ?
            ORDER BY detection_rules.rule_id
            """,
            (incident_id,)
        ).fetchall()

        comments = connection.execute(
            """
            SELECT
                incident_comments.comment_id AS id,
                incident_comments.comment_text AS comment,
                incident_comments.created_at,
                users.username,
                users.role
            FROM incident_comments
            JOIN users
                ON users.user_id = incident_comments.user_id
            WHERE incident_comments.incident_id = ?
            ORDER BY incident_comments.comment_id ASC
            """,
            (incident_id,)
        ).fetchall()

        return {
            "incident": dict(incident),
            "rules": [dict(row) for row in rules],
            "comments": [dict(row) for row in comments]
        }

    finally:
        connection.close()

def get_incidents_for_comparison(incident_ids):
    """Return the selected incidents with features, rules and comment count."""

    incident_ids = sorted({int(incident_id) for incident_id in incident_ids})

    if not incident_ids:
        return []

    placeholders = ", ".join("?" for _ in incident_ids)

    connection = get_connection()

    try:
        rows = connection.execute(
            f"""
            SELECT
                incident_id AS id,
                source_record_id,
                category,
                severity,
                status,
                description,
                created_at AS detected_at,
                proto,
                service,
                state,
                sbytes,
                dbytes,
                sload,
                tcprtt,
                (
                    SELECT COUNT(*)
                    FROM incident_comments
                    WHERE incident_comments.incident_id =
                        incidents.incident_id
                ) AS comment_count
            FROM incidents
            WHERE incident_id IN ({placeholders})
            ORDER BY created_at ASC, incident_id ASC
            """,
            incident_ids
        ).fetchall()

        incidents = [dict(row) for row in rows]

        for incident in incidents:
            rules = connection.execute(
                """
                SELECT detection_rules.name
                FROM incident_rules
                JOIN detection_rules
                    ON detection_rules.rule_id = incident_rules.rule_id
                WHERE incident_rules.incident_id = ?
                ORDER BY detection_rules.rule_id
                """,
                (incident["id"],)
            ).fetchall()

            incident["rule_names"] = [row["name"] for row in rules]

        return incidents

    finally:
        connection.close()


def update_incident_status(incident_id, status, user_id=None):
    """
    Update incident status according to the defined lifecycle.

    Allowed transitions:
    New -> In Progress -> Resolved -> Closed

    Skipping stages and moving backwards are not allowed.
    """

    allowed_transitions = {
        "New": "In Progress",
        "In Progress": "Resolved",
        "Resolved": "Closed"
    }

    if status not in VALID_STATUSES:
        raise ValueError("Invalid incident status.")

    connection = get_connection()

    try:
        # Prevent concurrent status updates from bypassing the lifecycle validation.
        connection.execute("BEGIN IMMEDIATE")

        incident = connection.execute(
            """
            SELECT status
            FROM incidents
            WHERE incident_id = ?
            """,
            (incident_id,)
        ).fetchone()

        if incident is None:
            raise ValueError("Incident not found.")

        current_status = incident["status"]
        expected_next_status = allowed_transitions.get(current_status)

        if expected_next_status is None:
            raise ValueError(
                "The incident is already Closed and cannot be changed."
            )

        if status != expected_next_status:
            raise ValueError(
                f"Invalid status transition: "
                f"{current_status} -> {status}. "
                f"The next allowed status is "
                f"{expected_next_status}."
            )

        connection.execute(
            """
            UPDATE incidents
            SET status = ?
            WHERE incident_id = ?
            """,
            (status, incident_id)
        )

        add_history_entry(
            connection, incident_id, user_id,
            "Status changed", current_status, status
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def update_incident_severity(incident_id, severity, user_id=None):
    """Update incident severity and record the change in the history."""

    if severity not in VALID_SEVERITIES:
        raise ValueError("Invalid incident severity.")

    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        incident = connection.execute(
            """
            SELECT severity
            FROM incidents
            WHERE incident_id = ?
            """,
            (incident_id,)
        ).fetchone()

        if incident is None:
            raise ValueError("Incident not found.")

        if incident["severity"] == severity:
            connection.rollback()
            return

        connection.execute(
            """
            UPDATE incidents
            SET severity = ?
            WHERE incident_id = ?
            """,
            (severity, incident_id)
        )

        add_history_entry(
            connection, incident_id, user_id,
            "Severity changed", incident["severity"], severity
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def add_incident_comment(incident_id, user_id, comment):
    """Add a comment to an incident."""

    comment = comment.strip()

    if not comment:
        raise ValueError("Comment cannot be empty.")

    connection = get_connection()

    try:
        incident = connection.execute(
            """
            SELECT incident_id
            FROM incidents
            WHERE incident_id = ?
            """,
            (incident_id,)
        ).fetchone()

        if incident is None:
            raise ValueError("Incident not found.")

        user = connection.execute(
            """
            SELECT user_id
            FROM users
            WHERE user_id = ?
            AND is_active = 1
            """,
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("Active user not found.")

        connection.execute(
            """
            INSERT INTO incident_comments (
                incident_id,
                user_id,
                comment_text
            )
            VALUES (?, ?, ?)
            """,
            (incident_id, user_id, comment)
        )

        add_history_entry(
            connection, incident_id, user_id, "Comment added"
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# DASHBOARD STATISTICS
# ============================================================


def get_dashboard_statistics():
    """Return incident statistics for the dashboard."""

    connection = get_connection()

    try:
        incident_counts = connection.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'New' THEN 1 ELSE 0 END)
                    AS new,
                SUM(CASE WHEN status = 'In Progress' THEN 1 ELSE 0 END)
                    AS in_progress,
                SUM(CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END)
                    AS resolved,
                SUM(CASE WHEN status = 'Closed' THEN 1 ELSE 0 END)
                    AS closed,
                SUM(CASE WHEN severity = 'Critical' THEN 1 ELSE 0 END)
                    AS critical,
                SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END)
                    AS high,
                SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END)
                    AS medium,
                SUM(CASE WHEN severity = 'Low' THEN 1 ELSE 0 END)
                    AS low,
                SUM(CASE WHEN category = 'Dos / DDoS' THEN 1 ELSE 0 END)
                    AS category_dos,
                SUM(CASE WHEN category = 'Reconnaissance' THEN 1 ELSE 0 END)
                    AS category_reconnaissance,
                SUM(CASE WHEN category = 'Exploitation' THEN 1 ELSE 0 END)
                    AS category_exploitation,
                SUM(CASE WHEN category = 'Other suspicious activity'
                    THEN 1 ELSE 0 END)
                    AS category_other
            FROM incidents
            """
        ).fetchone()

        return {
            "incidents": {
                key: incident_counts[key] or 0
                for key in incident_counts.keys()
            }
        }

    finally:
        connection.close()
        
# ============================================================
# ANALYTICS
# ============================================================

def get_incidents_between(date_from, date_to):
    """Return detection time, category, severity and status of incidents
    detected between two UTC timestamps ('YYYY-MM-DD HH:MM:SS')."""

    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT
                created_at AS detected_at,
                category,
                severity,
                status
            FROM incidents
            WHERE created_at >= ? AND created_at <= ?
            ORDER BY created_at ASC
            """,
            (date_from, date_to)
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


def get_latest_incident_time():
    """Return the detection time of the newest incident, or None."""

    connection = get_connection()

    try:
        row = connection.execute(
            "SELECT MAX(created_at) FROM incidents"
        ).fetchone()

        return row[0]

    finally:
        connection.close()
        


# ============================================================
# REPORTS
# ============================================================

def get_incident_report_data(
    search=None,
    severity=None,
    status=None,
    category=None,
    date_from=None,
    date_to=None,
    limit=50
):
    """Return counts and the first incidents for the PDF summary report.
    The filters work in the same way as on the incident list."""

    connection = get_connection()

    try:
        where_clause = "WHERE 1 = 1"
        parameters = []

        if search and search.strip():
            pattern = f"%{search.strip()}%"
            where_clause += """
                AND (
                    CAST(incident_id AS TEXT) LIKE ?
                    OR category LIKE ?
                    OR description LIKE ?
                    OR CAST(source_record_id AS TEXT) LIKE ?
                )
            """
            parameters.extend([pattern] * 4)

        if severity in VALID_SEVERITIES:
            where_clause += " AND severity = ?"
            parameters.append(severity)

        if status in VALID_STATUSES:
            where_clause += " AND status = ?"
            parameters.append(status)

        if category in VALID_CATEGORIES:
            where_clause += " AND category = ?"
            parameters.append(category)

        date_from = normalise_filter_datetime(date_from)
        date_to = normalise_filter_datetime(date_to, end_of_minute=True)

        if date_from:
            where_clause += " AND created_at >= ?"
            parameters.append(date_from)

        if date_to:
            where_clause += " AND created_at <= ?"
            parameters.append(date_to)

        def count_by(column):
            rows = connection.execute(
                f"""
                SELECT {column} AS name, COUNT(*) AS total
                FROM incidents
                {where_clause}
                GROUP BY {column}
                """,
                parameters
            ).fetchall()
            return {row["name"]: row["total"] for row in rows}

        period = connection.execute(
            f"""
            SELECT
                COUNT(*) AS total,
                MIN(created_at) AS first_detected,
                MAX(created_at) AS last_detected
            FROM incidents
            {where_clause}
            """,
            parameters
        ).fetchone()

        incidents = connection.execute(
            f"""
            SELECT
                incident_id AS id,
                source_record_id,
                category,
                severity,
                status,
                created_at AS detected_at
            FROM incidents
            {where_clause}
            ORDER BY created_at DESC, incident_id DESC
            LIMIT ?
            """,
            parameters + [int(limit)]
        ).fetchall()

        return {
            "total": period["total"],
            "first_detected": period["first_detected"],
            "last_detected": period["last_detected"],
            "by_severity": count_by("severity"),
            "by_status": count_by("status"),
            "by_category": count_by("category"),
            "incidents": [dict(row) for row in incidents],
        }

    finally:
        connection.close()
    


# ============================================================
# PASSWORD RECOVERY
# ============================================================

# Letters and digits that are easy to read: no O/0 and no I/1.
RECOVERY_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def normalise_recovery_code(code):
    """Ignore spaces, dashes and letter case, so 'abcd-efgh' == 'ABCDEFGH'."""

    return "".join(
        character for character in str(code or "").upper()
        if character.isalnum()
    )


def generate_recovery_code():
    """Return a random code like 'K7QM-2XPA-9RTW-H4NC' (16 characters)."""

    characters = "".join(
        secrets.choice(RECOVERY_CODE_ALPHABET) for _ in range(16)
    )

    return "-".join(
        characters[index:index + 4] for index in range(0, 16, 4)
    )


def create_recovery_code(user_id):
    """
    Create a new recovery code for an Administrator.

    Only the hash is stored, like a password. The plain code is returned
    once, to be shown to the Administrator. A new code replaces the old one.
    """

    code = generate_recovery_code()
    code_hash = generate_password_hash(normalise_recovery_code(code))

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            UPDATE users
            SET recovery_code_hash = ?
            WHERE user_id = ?
            AND role = 'Administrator'
            AND is_active = 1
            """,
            (code_hash, user_id)
        )

        if cursor.rowcount == 0:
            raise ValueError(
                "Only an active Administrator can have a recovery code."
            )

        connection.commit()
        return code

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def has_recovery_code(user_id):
    """Return True if the user has an unused recovery code."""

    connection = get_connection()

    try:
        row = connection.execute(
            "SELECT recovery_code_hash FROM users WHERE user_id = ?",
            (user_id,)
        ).fetchone()

        return bool(row and row["recovery_code_hash"])

    finally:
        connection.close()


def reset_password_with_recovery_code(username, recovery_code, new_password):
    """
    Set a new Administrator password using the recovery code.

    Returns True on success and False if the username or the code is wrong.
    The code can be used only once: it is deleted after a successful reset.
    Two-factor authentication is reset as well, so an Administrator who has
    lost the phone sets up the authenticator app again at the next login.
    """

    check_password_rules(new_password)

    code = normalise_recovery_code(recovery_code)

    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        user = connection.execute(
            """
            SELECT user_id, recovery_code_hash
            FROM users
            WHERE username = ?
            AND role = 'Administrator'
            AND is_active = 1
            """,
            ((username or "").strip(),)
        ).fetchone()

        if (
            user is None
            or not user["recovery_code_hash"]
            or not code
            or not check_password_hash(user["recovery_code_hash"], code)
        ):
            connection.rollback()
            return False

        connection.execute(
            """
            UPDATE users
            SET password_hash = ?,
                must_change_password = 0,
                recovery_code_hash = NULL,
                totp_secret = NULL,
                totp_last_step = NULL
            WHERE user_id = ?
            """,
            (generate_password_hash(new_password), user["user_id"])
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
        

# ============================================================
# TWO-FACTOR AUTHENTICATION
# ============================================================

def get_two_factor_secret(user_id):
    """Return the secret key of an active user, or None if it is not set up."""

    connection = get_connection()

    try:
        row = connection.execute(
            """
            SELECT totp_secret
            FROM users
            WHERE user_id = ?
            AND is_active = 1
            """,
            (user_id,)
        ).fetchone()

        return row["totp_secret"] if row else None

    finally:
        connection.close()


def enable_two_factor(user_id, secret, time_step):
    """
    Save the secret key after the user has entered a correct first code.

    The time step of that code is saved too, so it cannot be used again.
    An existing key is never replaced here; it is removed only by a
    password reset.
    """

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            UPDATE users
            SET totp_secret = ?,
                totp_last_step = ?
            WHERE user_id = ?
            AND is_active = 1
            AND totp_secret IS NULL
            """,
            (secret, time_step, user_id)
        )

        connection.commit()
        return cursor.rowcount == 1

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def use_two_factor_code(user_id, time_step):
    """
    Accept a code only if its time step is newer than the last used one.

    The check and the update are one statement, so the same code cannot
    be used twice, even by two requests at the same time.
    """

    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            UPDATE users
            SET totp_last_step = ?
            WHERE user_id = ?
            AND is_active = 1
            AND totp_secret IS NOT NULL
            AND (totp_last_step IS NULL OR totp_last_step < ?)
            """,
            (time_step, user_id, time_step)
        )

        connection.commit()
        return cursor.rowcount == 1

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ============================================================
# INCIDENT HISTORY (AUDIT TRAIL)
# ============================================================

def add_history_entry(
    connection,
    incident_id,
    user_id,
    action,
    old_value=None,
    new_value=None
):
    """
    Record one change of an incident.

    It uses the connection of the change itself, so the change and its
    history entry are saved together or not at all. Changes made without
    a known user (for example by scripts) are not recorded.
    """

    if user_id is None:
        return

    connection.execute(
        """
        INSERT INTO incident_history (
            incident_id,
            user_id,
            action,
            old_value,
            new_value
        )
        VALUES (?, ?, ?, ?, ?)
        """,
        (incident_id, user_id, action, old_value, new_value)
    )


def get_incident_history(incident_id):
    """Return the history of one incident, oldest entry first."""

    connection = get_connection()

    try:
        rows = connection.execute(
            """
            SELECT
                incident_history.action,
                incident_history.old_value,
                incident_history.new_value,
                incident_history.created_at,
                users.username,
                users.role
            FROM incident_history
            JOIN users
                ON users.user_id = incident_history.user_id
            WHERE incident_history.incident_id = ?
            ORDER BY incident_history.created_at ASC,
                    incident_history.history_id ASC
            """,
            (incident_id,)
        ).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()