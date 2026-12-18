import os
from datetime import datetime, timedelta, timezone
from functools import wraps
import threading
import time
from dataset.processor import process_dataset
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    abort,
    jsonify
)

from flask_wtf.csrf import CSRFProtect

from storage.db import (
    initialize_database,
    administrator_exists,
    authenticate_user,
    get_active_user,
    get_users,
    set_user_role,
    create_user,
    delete_user,
    administrator_account_exists,
    create_initial_administrator,
    get_detection_rules,
    toggle_detection_rule,
    get_incidents_page,
    get_incidents_after_id,
    get_latest_incident_id,
    get_incident_detail,
    get_incidents_for_comparison,
    get_incidents_between,
    get_latest_incident_time,
    get_incident_report_data,
    create_recovery_code,
    has_recovery_code,
    reset_password_with_recovery_code,
    password_follows_rules,
    PASSWORD_RULES_MESSAGE,
    get_two_factor_secret,
    enable_two_factor,
    use_two_factor_code,
    get_incident_history,
    update_incident_status,
    update_incident_severity,
    add_incident_comment,
    get_dashboard_statistics,
    change_password,
    reset_user_password,
    set_user_active,
    normalise_filter_datetime,
    format_local,
    local_timezone,
    local_to_utc
)

from reports import build_incident_report, build_summary_report
from mfa import (
    new_secret,
    format_secret,
    setup_uri,
    qr_code_image,
    matching_time_step
)
from dataset.loader import DATASET_FILE
from analytics import (
    ANALYTICS_PERIODS,
    DEFAULT_PERIOD,
    build_analytics,
    get_period_bounds,
    parse_time
)
from detection.config import DETECTION_THRESHOLDS
from detection.rules import build_detection_rules
from pathlib import Path

app = Flask(__name__)

csrf = CSRFProtect(app)

app.secret_key = os.environ.get("CSIMS_SECRET_KEY")

if not app.secret_key:
    raise RuntimeError(
        "CSIMS_SECRET_KEY environment variable is not configured."
    ) 

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # The Secure flag sends the session cookie only over HTTPS. It is off
    # for the local HTTP demonstration and enabled with CSIMS_HTTPS=1.
    SESSION_COOKIE_SECURE=os.environ.get("CSIMS_HTTPS") == "1"
)

# Times are stored in UTC and shown in the local time zone set with
# CSIMS_TIMEZONE. A wrong time zone name stops the application here.
local_timezone()
app.add_template_filter(format_local, "local_time")



dataset_thread = None
dataset_lock = threading.Lock()

# Logical rule codes (DOS-001, REC-001, ...) by rule name. The database
# identifies registered rules by their names, so the codes defined in
# detection/rules.py can be shown in the interface without a schema change.
RULE_CODES = {
    rule.name: rule.rule_id
    for rule in build_detection_rules(DETECTION_THRESHOLDS)
}


def add_rule_codes(rules):
    """Attach the logical rule code to each rule read from the database."""

    for rule in rules:
        rule["code"] = RULE_CODES.get(rule["name"])

    return rules

PROCESSING_STATE_FILE = (
    Path(__file__).resolve().parent / ".dataset_processed"
)


def run_dataset_processing(max_records=None):
    global dataset_thread

    try:
        process_dataset(
            max_records=max_records
        )
    except Exception:
        app.logger.exception("Background dataset processing failed")
    finally:
        with dataset_lock:
            dataset_thread = None


def start_dataset_processing(max_records=None):
    global dataset_thread

    with dataset_lock:
        if dataset_thread is not None and dataset_thread.is_alive():
            return False

        dataset_thread = threading.Thread(
            target=run_dataset_processing,
            args=(max_records,),
            daemon=True
        )
        dataset_thread.start()

        return True


def should_process_dataset():
    if not DATASET_FILE.exists():
        raise FileNotFoundError(
            f"Dataset file not found: {DATASET_FILE}"
        )

    dataset_stat = DATASET_FILE.stat()
    current_signature = (
        f"{dataset_stat.st_size}:{dataset_stat.st_mtime_ns}"
    )

    if not PROCESSING_STATE_FILE.exists():
        return True

    saved_signature = PROCESSING_STATE_FILE.read_text(
        encoding="utf-8"
    ).strip()

    return saved_signature != current_signature

# ============================================================
# LOGIN ATTEMPT LIMITING
# ============================================================

# After MAX_FAILED_LOGIN_ATTEMPTS consecutive failed logins for one
# username, logins for that username are blocked for
# LOGIN_LOCKOUT_SECONDS, even with the correct password. This slows down
# password guessing (brute-force attacks).
#
# The counters are kept in application memory, so they are reset when the
# application restarts. This is sufficient for a single-process deployment.
# Unknown usernames are counted in the same way, so the response does not
# reveal whether an account exists.
MAX_FAILED_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 5 * 60
MAX_TRACKED_USERNAMES = 10000

failed_logins = {}
failed_logins_lock = threading.Lock()


def _forget_old_failed_logins(now):
    """Remove entries that are no longer locked and no longer recent."""

    for username in list(failed_logins):
        entry = failed_logins[username]
        if (
            entry["locked_until"] <= now
            and now - entry["last_failure"] >= LOGIN_LOCKOUT_SECONDS
        ):
            del failed_logins[username]


def login_lock_remaining(username):
    """Return the remaining lockout time in seconds (0 if not locked)."""

    now = time.monotonic()

    with failed_logins_lock:
        entry = failed_logins.get(username)

        if entry is None:
            return 0

        if entry["locked_until"] > now:
            return entry["locked_until"] - now

        return 0


def register_failed_login(username):
    """Count a failed login and lock the username after too many failures."""

    now = time.monotonic()

    with failed_logins_lock:
        if len(failed_logins) >= MAX_TRACKED_USERNAMES:
            _forget_old_failed_logins(now)

        entry = failed_logins.get(username)

        # Failures older than the lockout period are not counted.
        if (
            entry is None
            or now - entry["last_failure"] >= LOGIN_LOCKOUT_SECONDS
        ):
            entry = {"count": 0, "locked_until": 0.0, "last_failure": now}
            failed_logins[username] = entry

        entry["count"] += 1
        entry["last_failure"] = now

        if entry["count"] >= MAX_FAILED_LOGIN_ATTEMPTS:
            entry["count"] = 0
            entry["locked_until"] = now + LOGIN_LOCKOUT_SECONDS


def clear_failed_logins(username):
    """Reset the counter after a successful login or a password reset."""

    with failed_logins_lock:
        failed_logins.pop(username, None)


def lockout_message(seconds):
    minutes = max(1, int((seconds + 59) // 60))
    unit = "minute" if minutes == 1 else "minutes"

    return (
        "Too many failed login attempts. "
        f"Try again in {minutes} {unit}."
    )


# ============================================================
# ACCESS CONTROL
# ============================================================


# A session ends after 30 minutes without activity and, in any case, 8 hours after the login, so an unattended computer does not stay signed in.
SESSION_IDLE_TIMEOUT_SECONDS = 30 * 60
SESSION_MAX_AGE_SECONDS = 8 * 60 * 60

# Automatic page updates are not user activity, so they do not extend the session.
BACKGROUND_ENDPOINTS = {"dashboard_updates"}


def session_expired():
    """Check the session time limits and record the user's activity."""

    now = time.time()
    login_time = session.setdefault("login_time", now)
    last_activity = session.setdefault("last_activity", now)

    if (
        now - last_activity > SESSION_IDLE_TIMEOUT_SECONDS
        or now - login_time > SESSION_MAX_AGE_SECONDS
    ):
        return True

    if request.endpoint not in BACKGROUND_ENDPOINTS:
        session["last_activity"] = now

    return False


def get_authenticated_user():
    """Return the current active user and refresh session data."""

    user_id = session.get("user_id")

    if user_id is None:
        return None

    if session_expired():
        session.clear()
        flash("Your session has expired. Please sign in again.", "info")
        return None

    user = get_active_user(user_id)

    if user is None:
        session.clear()
        return None

    # Synchronize session with the current database values.
    session["user"] = user["username"]
    session["role"] = user["role"]

    return user


# Pages that stay available while a user must replace a temporary password.
PASSWORD_CHANGE_ALLOWED_ENDPOINTS = {"change_password_page", "logout"}


def password_change_required(user):
    """Return True when the user must replace a temporary password first."""

    return (
        bool(user["must_change_password"])
        and request.endpoint not in PASSWORD_CHANGE_ALLOWED_ENDPOINTS
    )


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        user = get_authenticated_user()

        if user is None:
            # Automatic page updates get a status code instead of the
            # login page, so the page can open the login page itself.
            if request.endpoint in BACKGROUND_ENDPOINTS:
                return jsonify({"error": "Not signed in."}), 401

            return redirect(url_for("login"))

        if password_change_required(user):
            return redirect(url_for("change_password_page"))

        return function(*args, **kwargs)

    return wrapper


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        user = get_authenticated_user()

        if user is None:
            return redirect(url_for("login"))

        if password_change_required(user):
            return redirect(url_for("change_password_page"))

        if user["role"] != "Administrator":
            abort(403)

        return function(*args, **kwargs)

    return wrapper


# ============================================================
# INITIAL ADMINISTRATOR SETUP
# ============================================================

@app.route("/setup", methods=["GET", "POST"])
def initial_setup():

    if administrator_account_exists():
        return redirect(url_for("login"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not password:
            flash("Username and password are required.", "error")

        elif not password_follows_rules(password):
            flash(PASSWORD_RULES_MESSAGE, "error")

        elif password != confirm_password:
            flash("Passwords do not match.", "error")

        else:
            try:
                administrator_id = create_initial_administrator(
                    username=username,
                    password=password
                )

                recovery_code = create_recovery_code(administrator_id)
                # Start dataset processing after the first administrator is created.
                try:
                    if should_process_dataset():
                        started = start_dataset_processing()

                        if started:
                            app.logger.info(
                                "Dataset processing started after administrator setup."
                            )
                        else:
                            app.logger.info(
                                "Dataset processing is already running."
                            )
                    else:
                        app.logger.info(
                            "Dataset has already been processed. "
                            "Automatic processing skipped."
                        )

                except Exception:
                    app.logger.exception(
                        "Could not start dataset processing after administrator setup."
                    )



            # The recovery code is shown only once, on this page.
                return show_recovery_code(
                    recovery_code,
                    message="Administrator account created.",
                    next_url=url_for("login"),
                    next_label="Continue to Sign In"
                )

            except ValueError as error:
                flash(str(error), "error")

    return render_template("setup.html")

# ============================================================
# PASSWORD RECOVERY
# ============================================================

def show_recovery_code(code, message, next_url, next_label):
    """Show a new recovery code once. The browser must not cache the page."""

    response = app.make_response(render_template(
        "recovery_code.html",
        recovery_code=code,
        message=message,
        next_url=next_url,
        next_label=next_label
    ))
    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    """Let an Administrator set a new password with the recovery code.
    Security Analysts ask their Administrator to reset the password."""

    if not administrator_account_exists():
        return redirect(url_for("initial_setup"))

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        recovery_code = request.form.get("recovery_code", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        # The same lockout as on the login page stops guessing of codes.
        remaining = login_lock_remaining(username)

        if remaining:
            flash(lockout_message(remaining), "error")
            return render_template("forgot_password.html"), 429

        if not password_follows_rules(new_password):
            flash(PASSWORD_RULES_MESSAGE, "error")
            return render_template("forgot_password.html")

        if new_password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("forgot_password.html")

        if reset_password_with_recovery_code(
            username, recovery_code, new_password
        ):
            clear_failed_logins(username)

            flash(
                "Password changed. The recovery code has been used, "
                "so create a new one after you sign in. Two-factor "
                "authentication was reset, so set up the authenticator "
                "app again.",
                "success"
            )

            return redirect(url_for("login"))

        register_failed_login(username)

        remaining = login_lock_remaining(username)

        if remaining:
            flash(lockout_message(remaining), "error")
            return render_template("forgot_password.html"), 429

        flash("Invalid username or recovery code.", "error")

    return render_template("forgot_password.html")


@app.route("/recovery_code", methods=["POST"])
@admin_required
def new_recovery_code():
    """Create a new recovery code. The current password is asked again."""

    password = request.form.get("current_password", "")

    if not authenticate_user(session.get("user", ""), password):
        flash("The current password is incorrect.", "error")
        return redirect(url_for("change_password_page"))

    code = create_recovery_code(session["user_id"])

    return show_recovery_code(
        code,
        message="A new recovery code was created. The old code no longer works.",
        next_url=url_for("dashboard"),
        next_label="Back to Dashboard"
    )


# ============================================================
# LOGIN AND LOGOUT
# ============================================================

@app.route("/", methods=["GET", "POST"])
def login():

    # Until the first Administrator account is created, nobody can log in,
    # so the user is sent to the initial setup page (FR-17).
    if not administrator_account_exists():
        return redirect(url_for("initial_setup"))

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        remaining = login_lock_remaining(username)

        # While a username is locked, even the correct password is refused.
        if remaining:
            flash(lockout_message(remaining), "error")
            return render_template("login.html"), 429

        user = authenticate_user(username, password)

        if user:

            # The password is correct, but the user is not signed in yet:
            # the second step asks for a code from the authenticator app.
            # The failed attempts are not reset here, so wrong codes are
            # counted together with wrong passwords.
            clear_session_keeping_new_key(user["id"])

            session["two_factor_user_id"] = user["id"]
            session["two_factor_started"] = time.time()

            if get_two_factor_secret(user["id"]):
                return redirect(url_for("verify_code"))

            return redirect(url_for("two_factor_setup"))

        register_failed_login(username)

        remaining = login_lock_remaining(username)

        if remaining:
            flash(lockout_message(remaining), "error")
            return render_template("login.html"), 429

        flash("Invalid username or password.", "error")

    return render_template("login.html")


# ============================================================
# TWO-FACTOR AUTHENTICATION
# ============================================================

# Time to enter the code after the correct password.
TWO_FACTOR_TIMEOUT_SECONDS = 5 * 60


def get_two_factor_user():
    """Return the user who has entered the correct password, or None."""

    user_id = session.get("two_factor_user_id")
    started = session.get("two_factor_started", 0)

    if user_id is None:
        return None

    if time.time() - started > TWO_FACTOR_TIMEOUT_SECONDS:
        session.clear()
        return None

    return get_active_user(user_id)


def clear_session_keeping_new_key(user_id=None):
    """
    Clear the session, but keep a key that is not confirmed yet.

    If the user has already scanned the QR code and then signs in again
    in the same browser, the same key and QR code are shown, so the code
    in the authenticator app still works.
    """

    secret = session.get("two_factor_new_secret")
    owner = session.get("two_factor_new_owner")

    session.clear()

    if secret and (user_id is None or owner == user_id):
        session["two_factor_new_secret"] = secret
        session["two_factor_new_owner"] = owner


def finish_login(user):
    """Sign the user in after both steps were completed."""

    clear_failed_logins(user["username"])

    session.clear()

    session["user_id"] = user["id"]
    session["user"] = user["username"]
    session["role"] = user["role"]
    
    
    
    session["login_time"] = time.time()
    session["last_activity"] = session["login_time"]


def refuse_code(user, template, status=200, **context):
    """Count a wrong code; after too many, return to the login page."""

    register_failed_login(user["username"])

    remaining = login_lock_remaining(user["username"])

    if remaining:
        clear_session_keeping_new_key()
        flash(lockout_message(remaining), "error")
        return render_template("login.html"), 429

    flash("Invalid verification code.", "error")

    return no_store(render_template(template, **context)), status


def no_store(page):
    """Pages with the secret key or a code must not be cached."""

    response = app.make_response(page)
    response.headers["Cache-Control"] = "no-store"

    return response


@app.route("/verify_code", methods=["GET", "POST"])
def verify_code():
    """Second login step: the code from the authenticator app."""

    user = get_two_factor_user()

    if user is None:
        return redirect(url_for("login"))

    secret = get_two_factor_secret(user["id"])

    if secret is None:
        return redirect(url_for("two_factor_setup"))

    if request.method == "POST":

        remaining = login_lock_remaining(user["username"])

        if remaining:
            clear_session_keeping_new_key()
            flash(lockout_message(remaining), "error")
            return render_template("login.html"), 429

        step = matching_time_step(secret, request.form.get("code", ""))

        # A code is accepted only once (use_two_factor_code).
        if step is not None and use_two_factor_code(user["id"], step):
            finish_login(user)
            return redirect(url_for("dashboard"))

        return refuse_code(user, "verify_code.html")

    return no_store(render_template("verify_code.html"))


@app.route("/two_factor_setup", methods=["GET", "POST"])
def two_factor_setup():
    """
    First login without two-factor authentication: connect the
    authenticator app. It is required for both roles.
    """

    user = get_two_factor_user()

    if user is None:
        return redirect(url_for("login"))

    if get_two_factor_secret(user["id"]):
        return redirect(url_for("verify_code"))

    # The new key is kept in the session until the first code is correct,
    # so reloading the page or signing in again shows the same QR code.
    secret = session.get("two_factor_new_secret")

    if secret is None or session.get("two_factor_new_owner") != user["id"]:
        secret = new_secret()
        session["two_factor_new_secret"] = secret
        session["two_factor_new_owner"] = user["id"]

    context = {
        "qr_code": qr_code_image(setup_uri(secret, user["username"])),
        "secret": format_secret(secret),
        "username": user["username"]
    }

    if request.method == "POST":

        remaining = login_lock_remaining(user["username"])

        if remaining:
            clear_session_keeping_new_key()
            flash(lockout_message(remaining), "error")
            return render_template("login.html"), 429

        step = matching_time_step(secret, request.form.get("code", ""))

        if step is not None and enable_two_factor(user["id"], secret, step):
            finish_login(user)
            flash("Two-factor authentication is set up.", "success")
            return redirect(url_for("dashboard"))

        return refuse_code(user, "two_factor_setup.html", **context)

    return no_store(render_template("two_factor_setup.html", **context))


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()

    return redirect(url_for("login"))


@app.route("/change_password", methods=["GET", "POST"])
@login_required
def change_password_page():
    """
    Let the current user replace their password.

    A user whose account was created or reset by an Administrator is sent
    here after logging in and cannot open other pages until the temporary
    password has been replaced.
    """

    user = get_authenticated_user()
    must_change = bool(user["must_change_password"])

    if request.method == "POST":

        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        try:
            if new_password != confirm_password:
                raise ValueError("New passwords do not match.")

            change_password(
                user_id=user["id"],
                current_password=current_password,
                new_password=new_password
            )

            flash("Password changed successfully.", "success")

            return redirect(url_for("dashboard"))

        except ValueError as error:
            flash(str(error), "error")

    return render_template(
        "change_password.html",
        must_change=must_change,
        has_recovery_code=has_recovery_code(user["id"])
    )


# ============================================================
# DASHBOARD
# ============================================================

# Filter options shown on the incidents page, in display order.
SEVERITY_OPTIONS = ["Critical", "High", "Medium", "Low"]
STATUS_OPTIONS = ["New", "In Progress", "Resolved", "Closed"]
CATEGORY_OPTIONS = [
    "Dos / DDoS",
    "Exploitation",
    "Reconnaissance",
    "Other suspicious activity",
]

# Number of latest incidents shown on the dashboard overview.
RECENT_INCIDENTS_LIMIT = 10


@app.route("/dashboard")
@login_required
def dashboard():
    """Overview: incident statistics and the latest incidents."""

    statistics = get_dashboard_statistics()["incidents"]

    recent_incidents = get_incidents_page(
        limit=RECENT_INCIDENTS_LIMIT
    )["incidents"]

    return render_template(
        "dashboard.html",
        statistics=statistics,
        recent_incidents=recent_incidents,
        recent_limit=RECENT_INCIDENTS_LIMIT,
        latest_incident_id=get_latest_incident_id()
    )

@app.context_processor
def inject_role_theme():
    """Give every page a CSS class for the signed-in user's role."""

    role = session.get("role")

    if role == "Administrator":
        return {"role_theme": "role-admin"}

    if role == "Security Analyst":
        return {"role_theme": "role-analyst"}

    return {"role_theme": ""}


# Quick time ranges for the incident list: value -> minutes back from now.
QUICK_TIME_RANGES = {
    "15": ("Last 15 minutes", 15),
    "60": ("Last hour", 60),
    "1440": ("Last 24 hours", 1440),
}

INCIDENT_FILTER_ARGUMENTS = (
    "q", "severity", "status", "category", "date_from", "date_to", "last"
)


def read_incident_filters():
    """Read the incident list filters from the request URL."""

    # The From and To fields are entered in local time, while the
    # incidents are stored in UTC, so both values are converted.
    date_from = local_to_utc(
        normalise_filter_datetime(request.args.get("date_from"))
    )
    date_to = local_to_utc(
        normalise_filter_datetime(
            request.args.get("date_to"), end_of_minute=True
        )
    )

    # A quick range replaces the manual period. Times are stored in UTC.
    quick_range = QUICK_TIME_RANGES.get(request.args.get("last"))

    if quick_range is not None:
        start = datetime.now(timezone.utc) - timedelta(minutes=quick_range[1])
        date_from = start.strftime("%Y-%m-%d %H:%M:%S")
        date_to = None

    return {
        "search": request.args.get("q"),
        "severity": request.args.get("severity"),
        "status": request.args.get("status"),
        "category": request.args.get("category"),
        "date_from": date_from,
        "date_to": date_to,
    }


def active_filter_arguments():
    """Return the non-empty filter values, used to keep filters in links."""

    return {
        name: request.args.get(name)
        for name in INCIDENT_FILTER_ARGUMENTS
        if request.args.get(name)
    }


@app.route("/incidents")
@login_required
def incidents():
    """Full incident list with search, filters and pagination."""

    try:
        page = max(1, int(request.args.get("page", 1)))
    except (TypeError, ValueError):
        page = 1

    per_page = 20
    
    filters = read_incident_filters()

    result = get_incidents_page(
        **filters,
        limit=per_page,
        offset=(page - 1) * per_page
    )

    total_incidents = result["total"]
    total_pages = max(
        1,
        (total_incidents + per_page - 1) // per_page
    )

    if page > total_pages:
        page = total_pages

        result = get_incidents_page(
            **filters,
            limit=per_page,
            offset=(page - 1) * per_page
        )

    incident_list = result["incidents"]

    start_record = (page - 1) * per_page + 1 if total_incidents else 0
    end_record = (page - 1) * per_page + len(incident_list)

    return render_template(
        "incidents.html",
        incidents=incident_list,
        latest_incident_id=get_latest_incident_id(),
        page=page,
        per_page=per_page,
        total_incidents=total_incidents,
        total_pages=total_pages,
        start_record=start_record,
        end_record=end_record,
        severity_options=SEVERITY_OPTIONS,
        status_options=STATUS_OPTIONS,
        category_options=CATEGORY_OPTIONS,
        quick_time_ranges=QUICK_TIME_RANGES,
        filter_arguments=active_filter_arguments()
    )


@app.route("/api/dashboard-updates")
@login_required
def dashboard_updates():
    """Return incidents created since the browser's last update."""

    try:
        after_id = max(0, int(request.args.get("after_id", 0)))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid after_id."}), 400

    new_incidents = get_incidents_after_id(
        after_id=after_id,
        **read_incident_filters(),
        limit=500
    )

    statistics = get_dashboard_statistics()

    if len(new_incidents) >= 500:
        latest_id = new_incidents[-1]["id"]
    else:
        latest_id = get_latest_incident_id()

    # The browser shows the detection time in local time.
    for incident in new_incidents:
        incident["detected_at"] = format_local(incident["detected_at"])

    return jsonify({
        "incidents": new_incidents,
        "latest_id": latest_id,
        "statistics": statistics["incidents"],
    })


# ============================================================
# INCIDENT MANAGEMENT
# ============================================================

@app.route("/incident/<int:id>")
@login_required
def incident_detail(id):

    result = get_incident_detail(id)

    if result is None:
        abort(404)

    rules = add_rule_codes(result["rules"])
    timeline, response_times = build_incident_timeline(
        result["incident"], rules, get_incident_history(id)
    )

    return render_template(
        "incident_detail.html",
        incident=result["incident"],
        rules=rules,
        comments=result["comments"],
        timeline=timeline,
        response_times=response_times
    )


# Status -> name of the response time measured from detection.
RESPONSE_TIME_LABELS = {
    "In Progress": "Time to start",
    "Resolved": "Time to resolve",
    "Closed": "Time to close",
}


def build_incident_timeline(incident, rules, history):
    """
    Prepare the incident history for display: the detection event first,
    then every recorded change, and the response times measured from
    the detection time.
    """

    rule_codes = ", ".join(rule.get("code") or rule["name"] for rule in rules)

    timeline = [{
        "time": incident["detected_at"],
        "user": "System",
        "role": "Detection engine",
        "kind": "detected",
        "text": f"Incident detected by rule {rule_codes or '-'}",
    }]

    detected = parse_detection_time(incident["detected_at"])
    response_times = []

    for entry in history:
        if entry["action"] == "Status changed":
            kind = "status"
            text = f"Status changed: {entry['old_value']} → {entry['new_value']}"
        elif entry["action"] == "Severity changed":
            kind = "severity"
            text = (
                f"Severity changed: {entry['old_value']} → {entry['new_value']}"
            )
        else:
            kind = "comment"
            text = "Comment added"

        timeline.append({
            "time": entry["created_at"],
            "user": entry["username"],
            "role": entry["role"],
            "kind": kind,
            "text": text,
        })

        label = RESPONSE_TIME_LABELS.get(entry["new_value"])
        changed = parse_detection_time(entry["created_at"])

        if kind == "status" and label and detected and changed:
            response_times.append({
                "label": label,
                "value": format_duration(
                    max(0, (changed - detected).total_seconds())
                ),
            })

    return timeline, response_times
    
# ============================================================
# PDF REPORTS
# ============================================================

def describe_filters():
    """Write the active incident filters as text for the report."""

    labels = {
        "q": "Search",
        "severity": "Severity",
        "status": "Status",
        "category": "Category",
        "date_from": "From",
        "date_to": "To",
    }

    parts = []

    for name, value in active_filter_arguments().items():
        if name == "last" and value in QUICK_TIME_RANGES:
            parts.append(QUICK_TIME_RANGES[value][0])
        elif name in labels:
            parts.append(f"{labels[name]}: {value.replace('T', ' ')}")

    return "; ".join(parts)


def pdf_response(content, file_name):
    """Send PDF bytes to the browser as a file download."""

    return app.response_class(
        content,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{file_name}"'
        }
    )


def report_author():
    return f"{session.get('user', 'unknown')} ({session.get('role', '')})"


@app.route("/reports/summary.pdf")
@login_required
def summary_report():
    """PDF summary of the incidents that match the current filters."""

    data = get_incident_report_data(**read_incident_filters(), limit=50)

    content = build_summary_report(data, describe_filters(), report_author())

    file_date = format_local(
        datetime.now(timezone.utc).replace(tzinfo=None), "%Y%m%d_%H%M"
    )
    return pdf_response(content, f"csims_summary_{file_date}.pdf")


@app.route("/incident/<int:id>/report.pdf")
@login_required
def incident_report(id):
    """PDF report of one incident."""

    result = get_incident_detail(id)

    if result is None:
        abort(404)

    rules = add_rule_codes(result["rules"])
    timeline, response_times = build_incident_timeline(
        result["incident"], rules, get_incident_history(id)
    )

    content = build_incident_report(
        result["incident"],
        rules,
        result["comments"],
        report_author(),
        timeline,
        response_times
    )

    return pdf_response(content, f"csims_incident_{id}.pdf")


# ============================================================
# ANALYTICS
# ============================================================

@app.route("/analytics")
@login_required
def analytics():
    """Charts that compare the selected period with the period before it."""

    period = request.args.get("period", DEFAULT_PERIOD)
    if period not in ANALYTICS_PERIODS:
        period = DEFAULT_PERIOD

    # The period can end now or at the newest incident. The second option
    # is useful when the dataset was processed some time ago.
    end_mode = request.args.get("end", "now")
    if end_mode not in ("now", "latest"):
        end_mode = "now"

    end_time = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)

    if end_mode == "latest":
        latest = parse_time(get_latest_incident_time())
        if latest is not None:
            end_time = latest

    previous_start, _, _ = get_period_bounds(period, end_time)

    incidents_in_range = get_incidents_between(
        previous_start.strftime("%Y-%m-%d %H:%M:%S"),
        end_time.strftime("%Y-%m-%d %H:%M:%S")
    )

    return render_template(
        "analytics.html",
        analytics=build_analytics(incidents_in_range, period, end_time),
        periods=ANALYTICS_PERIODS,
        period=period,
        period_label=ANALYTICS_PERIODS[period][0],
        end_mode=end_mode
    )

# ============================================================
# INCIDENT COMPARISON
# ============================================================

MAX_COMPARED_INCIDENTS = 5

# Rows of the comparison table: (label, incident key).
COMPARISON_FIELDS = [
    ("Category", "category"),
    ("Severity", "severity"),
    ("Status", "status"),
    ("Detected at", "detected_at_local"),
    ("Time after first incident", "time_after_first"),
    ("Source record ID", "source_record_id"),
    ("Matched rules", "rules_text"),
    ("Protocol", "proto"),
    ("Service", "service"),
    ("Connection state", "state"),
    ("Source bytes", "sbytes"),
    ("Destination bytes", "dbytes"),
    ("Source load (bits/s)", "sload"),
    ("TCP round-trip time (s)", "tcprtt"),
    ("Comments", "comment_count"),
]

# These values are different for every incident, so they are not marked.
NOT_MARKED_FIELDS = {
    "detected_at_local", "time_after_first", "source_record_id"
}


def parse_detection_time(value):
    """Read a SQLite timestamp such as '2026-12-08 20:15:30'."""

    try:
        return datetime.strptime(str(value), "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def format_duration(seconds):
    """Show a number of seconds as '1 h 5 min 3 s'."""

    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, seconds = divmod(rest, 60)

    parts = []
    if hours:
        parts.append(f"{hours} h")
    if minutes:
        parts.append(f"{minutes} min")
    if seconds or not parts:
        parts.append(f"{seconds} s")

    return " ".join(parts)


def format_compare_value(value):
    """Show empty values as a dash and large numbers with separators."""

    if value is None or value == "":
        return "—"

    if isinstance(value, float):
        return f"{value:,.6f}".rstrip("0").rstrip(".")

    if isinstance(value, int):
        return f"{value:,}"

    return str(value)


def build_comparison(incidents):
    """Prepare comparison rows and statistics for the selected incidents."""

    first_time = parse_detection_time(incidents[0]["detected_at"])

    for incident in incidents:
        incident["rules_text"] = ", ".join(
            RULE_CODES.get(name, name) for name in incident["rule_names"]
        )

        detected = parse_detection_time(incident["detected_at"])
        incident["detected_at_local"] = format_local(incident["detected_at"])

        if first_time and detected:
            incident["time_after_first"] = format_duration(
                (detected - first_time).total_seconds()
            )
        else:
            incident["time_after_first"] = None

    rows = []

    for label, key in COMPARISON_FIELDS:
        values = [incident.get(key) for incident in incidents]

        rows.append({
            "label": label,
            "cells": [format_compare_value(value) for value in values],
            "different": (
                key not in NOT_MARKED_FIELDS
                and len(set(values)) > 1
            ),
        })

    times = [
        parse_detection_time(incident["detected_at"])
        for incident in incidents
    ]
    times = [value for value in times if value]

    def count_by(key):
        counts = {}
        for incident in incidents:
            counts[incident[key]] = counts.get(incident[key], 0) + 1
        return counts

    def average(key):
        values = [
            incident[key]
            for incident in incidents
            if incident.get(key) is not None
        ]
        if not values:
            return None
        return round(sum(values) / len(values), 1)

    common_rules = set(incidents[0]["rule_names"])
    for incident in incidents[1:]:
        common_rules &= set(incident["rule_names"])

    statistics = {
        "count": len(incidents),
        "time_span": (
            format_duration((max(times) - min(times)).total_seconds())
            if times else None
        ),
        "by_severity": count_by("severity"),
        "by_category": count_by("category"),
        "by_status": count_by("status"),
        "common_rules": sorted(
            RULE_CODES.get(name, name) for name in common_rules
        ),
        "average_sbytes": format_compare_value(average("sbytes")),
        "average_dbytes": format_compare_value(average("dbytes")),
        "different_rows": sum(1 for row in rows if row["different"]),
    }

    return rows, statistics


@app.route("/incidents/compare")
@login_required
def compare_incidents():
    """Show the selected incidents side by side."""

    incident_ids = []

    for value in request.args.getlist("ids"):
        try:
            incident_ids.append(int(value))
        except (TypeError, ValueError):
            continue

    incident_ids = list(dict.fromkeys(incident_ids))

    if len(incident_ids) < 2 or len(incident_ids) > MAX_COMPARED_INCIDENTS:
        flash(
            f"Select from 2 to {MAX_COMPARED_INCIDENTS} incidents to compare.",
            "error"
        )
        return redirect(url_for("incidents"))

    selected = get_incidents_for_comparison(incident_ids)

    if len(selected) < 2:
        flash("Some selected incidents were not found.", "error")
        return redirect(url_for("incidents"))

    rows, statistics = build_comparison(selected)

    return render_template(
        "compare.html",
        incidents=selected,
        rows=rows,
        statistics=statistics
    )


@app.route("/update_status/<int:id>/<status>", methods=["POST"])
@login_required
def update_status(id, status):

    try:
        update_incident_status(id, status, user_id=session["user_id"])


        flash("Incident status updated.", "success")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("incident_detail", id=id))


@app.route("/close/<int:id>", methods=["POST"])
@login_required
def close_incident(id):

    try:
        update_incident_status(id, "Closed", user_id=session["user_id"])

        flash("Incident closed.", "success")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("incident_detail", id=id))


@app.route("/update_severity/<int:id>", methods=["POST"])
@login_required
def update_severity(id):

    severity = request.form.get("severity", "")

    try:
        update_incident_severity(id, severity, user_id=session["user_id"])

        flash("Incident severity updated.", "success")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("incident_detail", id=id))


@app.route("/add_comment/<int:id>", methods=["POST"])
@login_required
def add_comment(id):

    comment = request.form.get("comment", "")

    try:
        add_incident_comment(
            incident_id=id,
            user_id=session["user_id"],
            comment=comment
        )


        flash("Comment added.", "success")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("incident_detail", id=id))


# ============================================================
# USER MANAGEMENT
# ============================================================

@app.route("/admin")
@admin_required
def admin_panel():

    users = get_users()

    return render_template(
        "admin.html",
        users=users
    )


@app.route("/add_user", methods=["POST"])
@admin_required
def add_user():

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "")

    try:
        create_user(
            username=username,
            password=password,
            role=role
        )

        flash(
            "User created successfully. The user must change the "
            "temporary password at the first login.",
            "success"
        )

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("admin_panel"))


@app.route("/update_user_role/<int:id>", methods=["POST"])
@admin_required
def update_user_role(id):

    role = request.form.get("role", "")

    try:
        if id == session["user_id"] and role != "Administrator":
            raise ValueError(
                "You cannot change your own administrator role."
            )

        set_user_role(id, role)

        flash("User role updated successfully.", "success")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("admin_panel"))


@app.route("/reset_user_password/<int:id>", methods=["POST"])
@admin_required
def reset_user_password_route(id):

    if id == session["user_id"]:
        flash(
            "Use Change Password to change your own password.",
            "error"
        )
        return redirect(url_for("admin_panel"))

    temporary_password = request.form.get("temporary_password", "")

    try:
        user = get_active_user(id)

        reset_user_password(id, temporary_password)

        # A password reset also removes a login lockout for that user.
        if user is not None:
            clear_failed_logins(user["username"])

        flash(
            "Temporary password set. The user must change it and "
            "set up two-factor authentication again at the next login.",
            "success"
        )

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("admin_panel"))


@app.route("/set_user_active/<int:id>", methods=["POST"])
@admin_required
def set_user_active_route(id):

    activate = request.form.get("active") == "1"

    if id == session["user_id"] and not activate:
        flash("You cannot deactivate your own account.", "error")
        return redirect(url_for("admin_panel"))

    try:
        set_user_active(id, activate)

        if activate:
            flash("User account activated.", "success")
        else:
            flash(
                "User account deactivated. The user can no longer "
                "log in, and existing records are preserved.",
                "success"
            )

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("admin_panel"))


@app.route("/delete_user/<int:id>", methods=["POST"])
@admin_required
def delete_user_route(id):

    if id == session["user_id"]:
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("admin_panel"))

    try:
        result = delete_user(id)

        if result == "anonymized":
            flash(
                "User account anonymized and deactivated. "
                "Existing comments have been preserved.",
                "success"
            )
        else:
            flash("User deleted successfully.", "success")

    except ValueError as error:
        flash(str(error), "error")

    except Exception:
        # Unexpected errors are logged, but technical details are not shown.
        app.logger.exception("Could not delete user %s", id)
        flash("The user account could not be deleted.", "error")

    return redirect(url_for("admin_panel"))


# ============================================================
# DETECTION RULES
# ============================================================

@app.route("/rules")
@admin_required
def rules():

    detection_rules = add_rule_codes(get_detection_rules())

    return render_template(
        "rules.html",
        rules=detection_rules
    )


@app.route("/toggle_rule/<int:id>", methods=["POST"])
@admin_required
def toggle_rule(id):

    try:
        toggle_detection_rule(id)

        flash("Detection rule updated.", "success")

    except ValueError as error:
        flash(str(error), "error")

    return redirect(url_for("rules"))


# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(403)
def access_denied(error):
    return "Access denied", 403


@app.errorhandler(404)
def page_not_found(error):
    return "Page not found", 404


# ============================================================
# APPLICATION START
# ============================================================

if __name__ == "__main__":

    initialize_database()

    if administrator_exists() and should_process_dataset():
        started = start_dataset_processing()

        if started:
            app.logger.info("Automatic dataset processing started.")
    else:
        app.logger.info(
            "Automatic dataset processing skipped. "
            "Administrator setup is incomplete or dataset is already processed."
        )

    # The Flask debugger must never be enabled where other people can
    # reach the server. It is off by default and can be enabled only
    # explicitly for local development: set CSIMS_DEBUG=1.
    debug_mode = os.environ.get("CSIMS_DEBUG") == "1"

    # By default, the system can be opened only on this computer.
    # Set CSIMS_HOST=0.0.0.0 to allow other computers in the local
    # network to open it.
    host = os.environ.get("CSIMS_HOST", "127.0.0.1")
    port = int(os.environ.get("CSIMS_PORT", "5000"))

    app.run(host=host, port=port, debug=debug_mode, use_reloader=False)
