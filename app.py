"""Private fax tool: send and receive faxes through the Telnyx Programmable Fax API.

Invite-only accounts. Each person sees only their own faxes. Run behind an HTTPS
reverse proxy (see README.md).
"""
import base64
import hashlib
import hmac
import io
import mimetypes
import os
import re
import secrets
import shutil
import smtplib
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

import requests
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, send_file, session, url_for)
from nacl import pwhash
from nacl import utils as nacl_utils
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.secret import SecretBox
from nacl.signing import VerifyKey
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

TELNYX_API = "https://api.telnyx.com/v2"
ALLOWED_EXT = {"pdf", "tif", "tiff", "jpg", "jpeg", "png", "doc", "docx", "rtf", "txt"}
FINAL_STATUSES = {"delivered", "failed", "received"}
WEBHOOK_TOLERANCE_SECS = 300
PW_METHOD = "pbkdf2:sha256:600000"
MIN_PASSWORD = 10

FAILURE_TEXT = {
    "user_busy": "The line was busy.",
    "receiver_no_answer": "Nobody answered.",
    "receiver_call_dropped": "The call dropped before the fax finished.",
    "receiver_communication_error": "The receiving machine had a communication error.",
    "receiver_incompatible_destination": "The number answered but is not a fax machine.",
    "receiver_invalid_number_format": "The fax number is not valid.",
    "receiver_unallocated_number": "That number is not in service.",
    "receiver_decline": "The call was declined.",
    "receiver_no_response": "The receiving machine did not respond.",
    "destination_unreachable": "The number could not be reached.",
    "destination_invalid": "The fax number is not valid.",
    "file_format_invalid": "The document format is not supported. Try a PDF.",
    "file_download_failed": "Telnyx could not fetch the document from this server.",
    "file_size_limit_exceeded": "The document is too large.",
    "page_count_limit_exceeded": "The document has too many pages.",
    "page_dimension_limit_exceeded": "A page in the document is too large.",
    "unverified_origination_number": "The sending number is not allowed to send faxes yet.",
    "account_disabled": "The Telnyx account is disabled.",
    "connection_channel_limit_exceeded": "Too many faxes at once. Try again shortly.",
    "sender_call_dropped": "The call dropped while sending.",
    "sender_communication_error": "A communication error occurred while sending.",
    "sender_no_response": "The sending side got no response.",
    "service_unavailable": "The fax service was temporarily unavailable.",
}


def env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        raise SystemExit(f"Missing required setting: {name} (see .env.example)")
    return value


API_KEY = env("TELNYX_API_KEY", required=True)
CONNECTION_ID = env("TELNYX_CONNECTION_ID", required=True)
FROM_NUMBER = env("TELNYX_FROM_NUMBER", required=True)
PUBLIC_KEY = env("TELNYX_PUBLIC_KEY", "")
# Only used once, to create the first (administrator) account.
APP_PASSWORD = env("APP_PASSWORD", "")
ADMIN_USERNAME = env("ADMIN_USERNAME", "admin")
DATA_DIR = Path(env("DATA_DIR", "./data")).resolve()
# Used when a fax number is typed without a + (10 digits become +<code><number>).
DEFAULT_COUNTRY_CODE = env("DEFAULT_COUNTRY_CODE", "1")

# Email notifications are optional: leave SMTP_HOST empty to turn them off.
SMTP_HOST = env("SMTP_HOST", "")
SMTP_PORT = int(env("SMTP_PORT", "587"))
SMTP_USER = env("SMTP_USER", "")
SMTP_PASSWORD = env("SMTP_PASSWORD", "")
SMTP_FROM = env("SMTP_FROM", "") or SMTP_USER
NOTIFY_EMAIL = env("NOTIFY_EMAIL", "") or SMTP_USER
MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024

# Public address of this app, e.g. https://fax.example.com. Optional: worked out from the request if empty.
PUBLIC_URL = env("PUBLIC_URL", "")
MEDIA_LINK_SECS = 3600
# Stored documents are deleted after this many days (the history line stays). 0 keeps them forever.
RETENTION_DAYS = int(env("RETENTION_DAYS", "30"))

# Automatic retries: minutes to wait before attempt 2, 3, ... (the last value repeats).
RETRY_DELAYS_MIN = [2, 5, 10, 20, 30, 60, 60, 120, 120]
MAX_ATTEMPTS_CAP = 10
# Failures worth trying again. Anything else (wrong number, not a fax machine, bad file) will not
# get better by itself, so those stop at once.
RETRIABLE = {
    "user_busy", "receiver_no_answer", "receiver_call_dropped", "receiver_communication_error",
    "receiver_no_response", "receiver_decline", "destination_unreachable", "sender_call_dropped",
    "sender_communication_error", "sender_no_response", "service_unavailable",
    "connection_channel_limit_exceeded",
}

(DATA_DIR / "sent").mkdir(parents=True, exist_ok=True)
(DATA_DIR / "received").mkdir(parents=True, exist_ok=True)
(DATA_DIR / "retry").mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "faxes.db"
ASSET_VERSION = str(int(time.time()))
# Checked when a sign-in names an unknown user, so both cases take the same time.
DUMMY_HASH = generate_password_hash(secrets.token_hex(16), method=PW_METHOD)

app = Flask(__name__)
app.secret_key = env("SECRET_KEY", required=True)
# Wraps each person's document key inside their own session cookie, so the key is never stored on the server.
COOKIE_BOX = SecretBox(hashlib.sha256(b"fax-cookie-wrap:" + app.secret_key.encode()).digest())
# Locks the temporary copy of a document that is kept only while automatic retries are pending.
# The server must be able to resend it while its owner is signed out, so this key is the server's.
RETRY_BOX = SecretBox(hashlib.sha256(b"fax-retry-copy:" + app.secret_key.encode()).digest())
app.config.update(
    MAX_CONTENT_LENGTH=20 * 1024 * 1024,  # Telnyx direct-upload limit
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=env("INSECURE_COOKIES", "0") != "1",
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.path.startswith(("/api/", "/fax/", "/admin", "/account")):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


# ---------- database ----------

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=15)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def now(offset_secs=0):
    moment = datetime.now(timezone.utc) + timedelta(seconds=offset_secs)
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def month_start():
    return datetime.now(timezone.utc).strftime("%Y-%m-01 00:00:00")


def iso(stamp):
    return stamp.replace(" ", "T") + "Z" if stamp else None


def add_column(conn, table, column, definition):
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
        except sqlite3.OperationalError:
            pass  # another worker added it first


# ---------- document encryption ----------
# Each person has a key pair. Documents are sealed with the public key, so the server can lock a
# document at any time (also for a fax that arrives while the person is signed out) but can only
# open it with the private key, which is itself locked with the person's password.

def b64e(raw):
    return base64.b64encode(raw).decode()


def b64d(text):
    return base64.b64decode(text)


def password_key(password, salt):
    return pwhash.argon2id.kdf(SecretBox.KEY_SIZE, password.encode(), salt,
                               opslimit=pwhash.argon2id.OPSLIMIT_INTERACTIVE,
                               memlimit=pwhash.argon2id.MEMLIMIT_INTERACTIVE)


def wrap_private(private, password):
    salt = nacl_utils.random(pwhash.argon2id.SALTBYTES)
    return b64e(SecretBox(password_key(password, salt)).encrypt(bytes(private))), b64e(salt)


def new_keys(password):
    """Returns (private key, public key text, locked private key text, salt text)."""
    private = PrivateKey.generate()
    wrapped, salt = wrap_private(private, password)
    return private, b64e(bytes(private.public_key)), wrapped, salt


def unlock_private(user, password):
    key = password_key(password, b64d(user["kdf_salt"]))
    return PrivateKey(SecretBox(key).decrypt(b64d(user["enc_private_key"])))


def session_private():
    return PrivateKey(COOKIE_BOX.decrypt(b64d(session["k"])))


def encrypt_fax_file(conn, row):
    """Replace a plain document on disk with a copy that only its owner can open."""
    if not row["file_path"] or row["encrypted"]:
        return
    owner = conn.execute("SELECT public_key FROM users WHERE id = ?", (row["user_id"],)).fetchone()
    path = Path(row["file_path"])
    if not owner or not owner["public_key"] or not path.is_file():
        return
    sealed = SealedBox(PublicKey(b64d(owner["public_key"]))).encrypt(path.read_bytes())
    locked_path = path.with_name(path.name + ".enc")
    locked_path.write_bytes(sealed)
    conn.execute("UPDATE faxes SET file_path = ?, encrypted = 1 WHERE id = ?", (str(locked_path), row["id"]))
    conn.commit()
    path.unlink(missing_ok=True)


def remove_document(conn, row):
    path = Path(row["file_path"]).resolve()
    if DATA_DIR in path.parents:
        path.unlink(missing_ok=True)
    conn.execute("UPDATE faxes SET file_path = NULL, file_deleted_at = ? WHERE id = ?", (now(), row["id"]))


_last_maintenance = 0.0


def maintenance(conn):
    """Hourly housekeeping: lock any document still stored plain, and delete documents past retention."""
    global _last_maintenance
    if time.time() - _last_maintenance < 3600:
        return
    _last_maintenance = time.time()
    try:
        plain = conn.execute(
            "SELECT * FROM faxes WHERE file_path IS NOT NULL AND COALESCE(encrypted, 0) = 0 AND created_at < ?",
            (now(-MEDIA_LINK_SECS),),
        ).fetchall()
        for row in plain:
            encrypt_fax_file(conn, row)
        # A retry chain lasts some hours at most; anything older is abandoned.
        for row in conn.execute(
            "SELECT * FROM faxes WHERE retry_path IS NOT NULL AND created_at < ?", (now(-86400),)
        ).fetchall():
            end_retries(conn, row)
            conn.execute("UPDATE faxes SET status = 'failed' WHERE id = ? AND status IN ('retry_wait', 'retrying')",
                         (row["id"],))
        if RETENTION_DAYS > 0:
            old = conn.execute(
                "SELECT id, file_path FROM faxes WHERE file_path IS NOT NULL AND created_at < ?",
                (now(-RETENTION_DAYS * 86400),),
            ).fetchall()
            for row in old:
                remove_document(conn, row)
        conn.commit()
    except Exception:
        app.logger.exception("Housekeeping failed")


def init_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS faxes (
            id TEXT PRIMARY KEY,
            direction TEXT NOT NULL,
            from_number TEXT,
            to_number TEXT,
            status TEXT,
            page_count INTEGER,
            failure_reason TEXT,
            file_path TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT UNIQUE,
            fax_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail TEXT,
            occurred_at TEXT NOT NULL
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS events_fax ON events (fax_id)")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            is_admin INTEGER NOT NULL DEFAULT 0,
            active INTEGER NOT NULL DEFAULT 1,
            fax_number TEXT,
            notify_email TEXT,
            monthly_page_limit INTEGER,
            created_at TEXT NOT NULL
        )"""
    )
    add_column(conn, "faxes", "filename", "TEXT")
    add_column(conn, "faxes", "user_id", "INTEGER")
    add_column(conn, "faxes", "encrypted", "INTEGER DEFAULT 0")
    add_column(conn, "faxes", "file_deleted_at", "TEXT")
    add_column(conn, "faxes", "doc_sha256", "TEXT")
    add_column(conn, "faxes", "doc_bytes", "INTEGER")
    add_column(conn, "faxes", "duration_secs", "INTEGER")
    # Retries: `id` stays the first attempt's carrier id; `telnyx_id` is the current attempt's.
    add_column(conn, "faxes", "telnyx_id", "TEXT")
    add_column(conn, "faxes", "attempt", "INTEGER DEFAULT 1")
    add_column(conn, "faxes", "max_attempts", "INTEGER DEFAULT 1")
    add_column(conn, "faxes", "next_retry_at", "TEXT")
    add_column(conn, "faxes", "retry_path", "TEXT")
    add_column(conn, "faxes", "base_url", "TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS faxes_telnyx ON faxes (telnyx_id)")
    add_column(conn, "users", "public_key", "TEXT")
    add_column(conn, "users", "enc_private_key", "TEXT")
    add_column(conn, "users", "kdf_salt", "TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS faxes_user ON faxes (user_id, created_at)")

    # First run: create the administrator from APP_PASSWORD.
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        if not APP_PASSWORD:
            raise SystemExit("Set APP_PASSWORD in .env: it becomes the first administrator's password.")
        _private, public_key, wrapped, salt = new_keys(APP_PASSWORD)
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, is_admin, fax_number, notify_email, created_at,"
            " public_key, enc_private_key, kdf_salt) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)",
            (ADMIN_USERNAME, generate_password_hash(APP_PASSWORD, method=PW_METHOD), FROM_NUMBER,
             NOTIFY_EMAIL or None, now(), public_key, wrapped, salt),
        )
    # Faxes from before accounts existed belong to the administrator.
    admin = conn.execute("SELECT id FROM users WHERE is_admin = 1 ORDER BY id LIMIT 1").fetchone()
    if admin:
        conn.execute("UPDATE faxes SET user_id = ? WHERE user_id IS NULL", (admin[0],))
    conn.commit()
    conn.close()


init_db()


def add_event(conn, fax_id, event_type, detail=None, event_id=None):
    conn.execute(
        "INSERT OR IGNORE INTO events (event_id, fax_id, event_type, detail, occurred_at) VALUES (?, ?, ?, ?, ?)",
        (event_id, fax_id, event_type, detail, now()),
    )


def admin_id(conn):
    row = conn.execute("SELECT id FROM users WHERE is_admin = 1 AND active = 1 ORDER BY id LIMIT 1").fetchone()
    return row["id"] if row else None


# ---------- auth / CSRF ----------

def current_user():
    """The signed-in person, or None. Sessions end when the account is disabled or its password changes."""
    if "user" not in g:
        g.user = None
        uid = session.get("uid")
        if uid:
            row = db().execute("SELECT * FROM users WHERE id = ? AND active = 1", (uid,)).fetchone()
            if row and session.get("k") and session.get("pv") == row["password_hash"][-16:]:
                g.user = row
    return g.user


def sign_in(row, private):
    session.clear()
    session["uid"] = row["id"]
    session["pv"] = row["password_hash"][-16:]
    session["k"] = b64e(COOKIE_BOX.encrypt(bytes(private)))
    session.permanent = True
    g.pop("user", None)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            if request.path.startswith("/api/"):
                return jsonify(error="Signed out"), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        if not user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def csrf_ok():
    sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf", "")
    return bool(sent) and hmac.compare_digest(sent, session.get("csrf", ""))


def require_csrf():
    if not csrf_ok():
        abort(400, "This page is out of date. Go back, reload it and try again.")


def pretty_number(number):
    match = re.fullmatch(r"\+1(\d{3})(\d{3})(\d{4})", number or "")
    return f"({match[1]}) {match[2]}-{match[3]}" if match else (number or "")


app.jinja_env.filters["pretty"] = pretty_number
app.jinja_env.filters["iso"] = lambda stamp: iso(stamp) or ""


@app.context_processor
def template_globals():
    return {"csrf_token": csrf_token, "asset_version": ASSET_VERSION, "me": current_user()}


# ---------- sign in / out ----------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        require_csrf()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        row = db().execute("SELECT * FROM users WHERE username = ? AND active = 1", (username,)).fetchone()
        matches = check_password_hash(row["password_hash"] if row else DUMMY_HASH, password)
        if row and matches:
            conn = db()
            try:
                if row["enc_private_key"]:
                    private = unlock_private(row, password)
                else:
                    # Account from before encryption existed: give it keys now.
                    private, public_key, wrapped, salt = new_keys(password)
                    conn.execute("UPDATE users SET public_key = ?, enc_private_key = ?, kdf_salt = ? WHERE id = ?",
                                 (public_key, wrapped, salt, row["id"]))
                    conn.commit()
            except CryptoError:
                app.logger.error("Could not unlock the document key for user %s", row["id"])
                flash("Your documents could not be unlocked. Ask the administrator for help.", "error")
                return render_template("login.html")
            sign_in(row, private)
            # Lock any of this person's documents that are still stored plain and no longer in transit.
            for fax in conn.execute(
                "SELECT * FROM faxes WHERE user_id = ? AND file_path IS NOT NULL AND COALESCE(encrypted, 0) = 0"
                " AND (direction = 'inbound' OR status IN ('delivered', 'failed') OR created_at < ?)",
                (row["id"], now(-MEDIA_LINK_SECS)),
            ).fetchall():
                encrypt_fax_file(conn, fax)
            return redirect(url_for("home"))
        time.sleep(1.5)  # slow down guessing
        flash("That name and password do not match.", "error")
    return render_template("login.html")


@app.post("/logout")
def logout():
    require_csrf()
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@login_required
def home():
    return render_template("index.html", shared_number=FROM_NUMBER)


# ---------- account (each person's own settings) ----------

def clean_email(raw):
    value = (raw or "").strip()
    if not value:
        return None
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value) or len(value) > 200:
        raise ValueError("That email address does not look right.")
    return value


@app.get("/account")
@login_required
def account():
    return render_template("account.html", email_available=bool(SMTP_HOST and SMTP_FROM),
                           retention_days=RETENTION_DAYS)


@app.post("/account/password")
@login_required
def account_password():
    require_csrf()
    user = current_user()
    new = request.form.get("new", "")
    if not check_password_hash(user["password_hash"], request.form.get("current", "")):
        time.sleep(1.5)
        flash("Your current password is not right.", "error")
    elif len(new) < MIN_PASSWORD:
        flash(f"Choose a new password of at least {MIN_PASSWORD} characters.", "error")
    elif new != request.form.get("confirm", ""):
        flash("The two new passwords do not match.", "error")
    else:
        # Re-lock the same document key with the new password, so existing documents stay readable.
        private = session_private()
        wrapped, salt = wrap_private(private, new)
        db().execute("UPDATE users SET password_hash = ?, enc_private_key = ?, kdf_salt = ? WHERE id = ?",
                     (generate_password_hash(new, method=PW_METHOD), wrapped, salt, user["id"]))
        db().commit()
        sign_in(db().execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone(), private)
        flash("Password changed. Other devices have been signed out.", "ok")
    return redirect(url_for("account"))


@app.post("/account/email")
@login_required
def account_email():
    require_csrf()
    try:
        email = clean_email(request.form.get("email"))
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("account"))
    db().execute("UPDATE users SET notify_email = ? WHERE id = ?", (email, current_user()["id"]))
    db().commit()
    flash("Email notifications turned off." if not email else f"Notifications will go to {email}.", "ok")
    return redirect(url_for("account"))


# ---------- admin (manage people; never their documents) ----------

def parse_person_form(existing_id=None):
    """Read the number, email and limit fields shared by the add and edit forms."""
    number_raw = request.form.get("fax_number", "").strip()
    number = None
    if number_raw:
        number = normalize_number(number_raw)
        if not number:
            raise ValueError("That fax number does not look right.")
        clash = db().execute("SELECT id FROM users WHERE fax_number = ?", (number,)).fetchone()
        if clash and clash["id"] != existing_id:
            raise ValueError("Another person already has that fax number.")
    email = clean_email(request.form.get("notify_email"))
    limit_raw = request.form.get("monthly_page_limit", "").strip()
    limit = None
    if limit_raw:
        if not limit_raw.isdigit() or int(limit_raw) > 100000:
            raise ValueError("The monthly page limit must be a whole number, or empty for no limit.")
        limit = int(limit_raw)
    return number, email, limit


@app.get("/admin")
@admin_required
def admin():
    people = db().execute(
        """SELECT u.*,
                  (SELECT COUNT(*) FROM faxes f WHERE f.user_id = u.id AND f.direction = 'outbound'
                      AND f.created_at >= :m) AS sent_month,
                  (SELECT COALESCE(SUM(page_count), 0) FROM faxes f WHERE f.user_id = u.id
                      AND f.direction = 'outbound' AND f.status = 'delivered' AND f.created_at >= :m) AS pages_month,
                  (SELECT COUNT(*) FROM faxes f WHERE f.user_id = u.id AND f.direction = 'inbound'
                      AND f.created_at >= :m) AS received_month
           FROM users u ORDER BY u.is_admin DESC, u.username""",
        {"m": month_start()},
    ).fetchall()
    return render_template("admin.html", people=people, shared_number=FROM_NUMBER, min_password=MIN_PASSWORD)


@app.post("/admin/users")
@admin_required
def admin_create():
    require_csrf()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    try:
        if not re.fullmatch(r"[A-Za-z0-9._-]{2,40}", username):
            raise ValueError("Names use 2 to 40 letters, digits, dots, dashes or underscores.")
        if db().execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise ValueError("Someone already has that name.")
        if len(password) < MIN_PASSWORD:
            raise ValueError(f"The starting password needs at least {MIN_PASSWORD} characters.")
        number, email, limit = parse_person_form()
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin"))
    _private, public_key, wrapped, salt = new_keys(password)
    db().execute(
        "INSERT INTO users (username, password_hash, fax_number, notify_email, monthly_page_limit, created_at,"
        " public_key, enc_private_key, kdf_salt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (username, generate_password_hash(password, method=PW_METHOD), number, email, limit, now(),
         public_key, wrapped, salt),
    )
    db().commit()
    flash(f"{username} can now sign in. Give them their name and starting password, and ask them to change it.", "ok")
    return redirect(url_for("admin"))


@app.post("/admin/users/<int:user_id>")
@admin_required
def admin_update(user_id):
    require_csrf()
    person = db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not person:
        abort(404)
    try:
        number, email, limit = parse_person_form(existing_id=user_id)
        password = request.form.get("password", "")
        if password and user_id == current_user()["id"]:
            raise ValueError("Change your own password under Account, so your documents stay readable.")
        if password and len(password) < MIN_PASSWORD:
            raise ValueError(f"A new password needs at least {MIN_PASSWORD} characters.")
    except ValueError as exc:
        flash(str(exc), "error")
        return redirect(url_for("admin"))
    active = 1 if (request.form.get("active") == "1" or user_id == current_user()["id"]) else 0
    db().execute(
        "UPDATE users SET fax_number = ?, notify_email = ?, monthly_page_limit = ?, active = ? WHERE id = ?",
        (number, email, limit, active, user_id),
    )
    if password:
        # Only the old password could open this person's documents, so a reset starts them on a new
        # key and the documents locked with the old one are removed.
        conn = db()
        _private, public_key, wrapped, salt = new_keys(password)
        conn.execute(
            "UPDATE users SET password_hash = ?, public_key = ?, enc_private_key = ?, kdf_salt = ? WHERE id = ?",
            (generate_password_hash(password, method=PW_METHOD), public_key, wrapped, salt, user_id),
        )
        for row in conn.execute(
            "SELECT id, file_path FROM faxes WHERE user_id = ? AND file_path IS NOT NULL AND encrypted = 1",
            (user_id,),
        ).fetchall():
            remove_document(conn, row)
    db().commit()
    if password:
        flash(f"New password set for {person['username']}. Their stored documents were removed, because only"
              " the old password could open them.", "ok")
    else:
        flash(f"Saved changes for {person['username']}.", "ok")
    return redirect(url_for("admin"))


@app.post("/admin/users/<int:user_id>/delete")
@admin_required
def admin_delete(user_id):
    require_csrf()
    person = db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not person:
        abort(404)
    if user_id == current_user()["id"]:
        flash("You cannot delete your own account.", "error")
        return redirect(url_for("admin"))
    conn = db()
    for row in conn.execute("SELECT file_path FROM faxes WHERE user_id = ? AND file_path IS NOT NULL", (user_id,)):
        path = Path(row["file_path"]).resolve()
        if DATA_DIR in path.parents:
            path.unlink(missing_ok=True)
    for row in conn.execute("SELECT * FROM faxes WHERE user_id = ? AND retry_path IS NOT NULL", (user_id,)).fetchall():
        end_retries(conn, row)
    conn.execute("DELETE FROM events WHERE fax_id IN (SELECT id FROM faxes WHERE user_id = ?)", (user_id,))
    conn.execute("DELETE FROM faxes WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    flash(f"{person['username']} and all of their faxes and documents were deleted.", "ok")
    return redirect(url_for("admin"))


# ---------- monitoring ----------

_telnyx_cache = {"at": 0.0, "item": None}


def telnyx_health():
    """Check the API key and read the account balance. Cached so polling stays cheap."""
    cached = _telnyx_cache["item"]
    ttl = 120 if cached and cached["state"] == "good" else 30
    if cached and time.time() - _telnyx_cache["at"] < ttl:
        return cached
    item = {"key": "telnyx", "label": "Telnyx connection"}
    try:
        resp = requests.get(f"{TELNYX_API}/balance", headers={"Authorization": f"Bearer {API_KEY}"}, timeout=8)
        if resp.status_code == 200:
            data = resp.json().get("data") or {}
            item.update(state="good", text="Connected")
            try:
                amount = float(data.get("available_credit") or data.get("balance"))
                symbol = "$" if data.get("currency", "USD") == "USD" else f"{data.get('currency')} "
                if amount < 2:
                    item.update(state="warning", text=f"Balance low: {symbol}{amount:,.2f}. Add funds in Telnyx.")
                else:
                    item["text"] = f"Connected. Balance {symbol}{amount:,.2f}"
            except (TypeError, ValueError):
                pass
        elif resp.status_code in (401, 403):
            item.update(state="critical", text="Telnyx rejected the API key. Check TELNYX_API_KEY.")
        else:
            item.update(state="warning", text=f"Telnyx answered with error {resp.status_code}.")
    except (requests.RequestException, ValueError):
        item.update(state="critical", text="Cannot reach Telnyx from this server.")
    _telnyx_cache.update(at=time.time(), item=item)
    return item


def pages_used(user_id):
    return db().execute(
        "SELECT COALESCE(SUM(page_count), 0) FROM faxes WHERE user_id = ? AND direction = 'outbound'"
        " AND status = 'delivered' AND created_at >= ?",
        (user_id, month_start()),
    ).fetchone()[0]


def health(user):
    conn = db()
    items = []
    telnyx = telnyx_health()

    if user["is_admin"]:
        items.append(telnyx)
        hook = {"key": "webhooks", "label": "Status updates"}
        last = conn.execute("SELECT MAX(occurred_at) FROM events WHERE event_type LIKE 'fax.%'").fetchone()[0]
        stuck = conn.execute(
            "SELECT COUNT(*) FROM faxes f WHERE direction = 'outbound' AND status NOT IN ('delivered', 'failed')"
            " AND created_at < ? AND created_at > ? AND NOT EXISTS"
            " (SELECT 1 FROM events e WHERE e.fax_id = f.id AND e.event_type LIKE 'fax.%')",
            (now(-180), now(-86400)),
        ).fetchone()[0]
        if not PUBLIC_KEY:
            hook.update(state="critical",
                        text="Off: TELNYX_PUBLIC_KEY is missing, so statuses and incoming faxes cannot arrive.")
        elif stuck:
            hook.update(state="warning", text="Not arriving. Check the webhook URL in your Telnyx fax application.")
        elif last:
            hook.update(state="good", text="Working. Last update", at=iso(last))
        else:
            hook.update(state="off", text="Waiting for the first fax.")
        items.append(hook)
    elif telnyx["state"] == "good":
        items.append({"key": "service", "label": "Fax service", "state": "good", "text": "Working"})
    else:
        items.append({"key": "service", "label": "Fax service", "state": "warning",
                      "text": "There is a problem with the fax service. Let the administrator know."})

    if user["fax_number"]:
        items.append({"key": "number", "label": "Your fax number", "state": "good",
                      "text": f"{pretty_number(user['fax_number'])}. You can send and receive."})
    else:
        items.append({"key": "number", "label": "Your fax number", "state": "off",
                      "text": "Send only. You have no number of your own, so replies to your faxes"
                              " go to the administrator, not to you."})

    if not (SMTP_HOST and SMTP_FROM):
        text = "Off. Add SMTP settings to turn on." if user["is_admin"] else "Not available on this server."
        items.append({"key": "email", "label": "Email notifications", "state": "off", "text": text})
    elif user["notify_email"]:
        items.append({"key": "email", "label": "Email notifications", "state": "good",
                      "text": f"On, to {user['notify_email']}"})
    else:
        items.append({"key": "email", "label": "Email notifications", "state": "off",
                      "text": "Off. Add your email under Account."})

    keep = f" and deleted after {RETENTION_DAYS} days" if RETENTION_DAYS > 0 else ""
    items.append({"key": "privacy", "label": "Document privacy", "state": "good",
                  "text": f"Stored documents are encrypted with your password{keep}."})

    limit = user["monthly_page_limit"]
    if limit is not None:
        used = pages_used(user["id"])
        if used >= limit:
            items.append({"key": "allowance", "label": "Monthly allowance", "state": "warning",
                          "text": f"Used up: {used} of {limit} pages sent this month. Sending resumes next month."})
        else:
            items.append({"key": "allowance", "label": "Monthly allowance", "state": "good",
                          "text": f"{used} of {limit} pages sent this month"})

    if user["is_admin"]:
        free_gb = shutil.disk_usage(DATA_DIR).free / 1024 ** 3
        items.append({"key": "storage", "label": "Storage",
                      "state": "good" if free_gb >= 1 else "warning",
                      "text": f"{free_gb:.1f} GB free" + ("" if free_gb >= 1 else ". Running low.")})

    worst = "good"
    for item in items:
        if item["state"] == "critical":
            worst = "critical"
        elif item["state"] == "warning" and worst != "critical":
            worst = "warning"
    return {"overall": worst, "items": items}


def stats(user_id):
    rows = db().execute(
        "SELECT direction, status, COUNT(*) AS n, COALESCE(SUM(page_count), 0) AS pages"
        " FROM faxes WHERE user_id = ? AND created_at >= ? GROUP BY direction, status",
        (user_id, now(-30 * 86400)),
    ).fetchall()
    out = {"sent": 0, "delivered": 0, "failed": 0, "in_progress": 0, "received": 0, "pages": 0}
    for row in rows:
        out["pages"] += row["pages"]
        if row["direction"] == "inbound":
            if row["status"] == "received":
                out["received"] += row["n"]
            continue
        out["sent"] += row["n"]
        if row["status"] == "delivered":
            out["delivered"] += row["n"]
        elif row["status"] == "failed":
            out["failed"] += row["n"]
        else:
            out["in_progress"] += row["n"]
    finished = out["delivered"] + out["failed"]
    out["success_rate"] = round(100 * out["delivered"] / finished) if finished else None
    return out


def fax_dict(row):
    reason = row["failure_reason"]
    return {
        "id": row["id"],
        "direction": row["direction"],
        "from": row["from_number"],
        "to": row["to_number"],
        "status": row["status"] or "queued",
        "pages": row["page_count"],
        "failure_reason": reason,
        "failure_text": FAILURE_TEXT.get(reason, reason.replace("_", " ").capitalize() + "." if reason else None),
        "filename": row["filename"],
        "has_file": bool(row["file_path"]),
        "has_report": row["direction"] == "outbound" and row["status"] in ("delivered", "failed"),
        "attempt": row["attempt"] or 1,
        "max_attempts": row["max_attempts"] or 1,
        "next_retry_at": iso(row["next_retry_at"]),
        "will_retry": bool(row["retry_path"]) and (row["attempt"] or 1) < (row["max_attempts"] or 1),
        "file_note": "The stored document has been deleted. Only this history entry remains."
                     if row["file_deleted_at"] and not row["file_path"] else None,
        "created_at": iso(row["created_at"]),
        "updated_at": iso(row["updated_at"]),
    }


def my_fax(fax_id):
    """A fax only if it belongs to the signed-in person."""
    return db().execute("SELECT * FROM faxes WHERE id = ? AND user_id = ?",
                        (fax_id, current_user()["id"])).fetchone()


@app.get("/api/overview")
@login_required
def api_overview():
    user = current_user()
    maintenance(db())
    rows = db().execute("SELECT * FROM faxes WHERE user_id = ? ORDER BY created_at DESC LIMIT 300",
                        (user["id"],)).fetchall()
    return jsonify(faxes=[fax_dict(r) for r in rows], stats=stats(user["id"]), health=health(user))


@app.get("/api/fax/<fax_id>")
@login_required
def api_fax(fax_id):
    row = my_fax(fax_id)
    if not row:
        return jsonify(error="Not found"), 404
    events = db().execute(
        "SELECT event_type, detail, occurred_at FROM events WHERE fax_id = ? ORDER BY id", (fax_id,)
    ).fetchall()
    return jsonify(
        fax=fax_dict(row),
        events=[{"type": e["event_type"], "detail": FAILURE_TEXT.get(e["detail"], e["detail"]),
                 "at": iso(e["occurred_at"])} for e in events],
    )


# ---------- sending ----------

def normalize_number(raw):
    number = re.sub(r"[\s\-().]", "", raw or "")
    if number and not number.startswith("+") and number.isdigit():
        number = f"+{DEFAULT_COUNTRY_CODE}{number}" if len(number) == 10 else f"+{number}"
    return number if re.fullmatch(r"\+[1-9]\d{6,14}", number) else None


def telnyx_send(name, data, to, from_number, base_url):
    """Hand a document to Telnyx. `name` is its stored file name and `data` its bytes.

    Returns (response, sent_by_link). When sent by link, Telnyx still has to fetch the document
    from <base_url>/media/<name>.
    """
    headers = {"Authorization": f"Bearer {API_KEY}"}
    fields = {"connection_id": CONNECTION_ID, "to": to, "from": from_number}
    mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
    resp = requests.post(f"{TELNYX_API}/faxes", headers=headers, data=fields,
                         files={"contents": (name, data, mime)}, timeout=120)
    if resp.status_code != 422 or not base_url:
        return resp, False
    # Direct upload refused: let Telnyx fetch the document from a short-lived link instead.
    app.logger.warning("Telnyx refused the direct upload (%s), retrying with a link", resp.text[:300])
    media_url = f"{base_url.rstrip('/')}/media/{name}"
    return requests.post(f"{TELNYX_API}/faxes", headers=headers,
                         json={**fields, "media_url": media_url}, timeout=60), True


@app.get("/media/<name>")
def media(name):
    """Temporary link Telnyx uses to fetch an outgoing document. The name is a random,
    unguessable ID and the link stops working after MEDIA_LINK_SECS."""
    if not re.fullmatch(r"[0-9a-f]{32}\.[a-z]{2,4}", name):
        abort(404)
    path = DATA_DIR / "sent" / name
    if path.is_file() and time.time() - path.stat().st_mtime <= MEDIA_LINK_SECS:
        return send_file(path)
    # During an automatic retry the document exists only as a locked retry copy.
    locked = DATA_DIR / "retry" / f"{name}.bin"
    if locked.is_file() and time.time() - locked.stat().st_mtime <= MEDIA_LINK_SECS:
        try:
            data = RETRY_BOX.decrypt(locked.read_bytes())
        except CryptoError:
            abort(404)
        return send_file(io.BytesIO(data), mimetype=mimetypes.guess_type(name)[0] or "application/octet-stream")
    abort(404)


@app.post("/api/send")
@login_required
def api_send():
    if not csrf_ok():
        return jsonify(error="This page is out of date. Reload it and try again."), 400
    user = current_user()
    limit = user["monthly_page_limit"]
    if limit is not None and pages_used(user["id"]) >= limit:
        return jsonify(error=f"You have used your {limit} pages for this month. Sending resumes next month."), 403

    to = normalize_number(request.form.get("to"))
    upload = request.files.get("document")
    if not to:
        return jsonify(error="That fax number does not look right. Include the area code, e.g. (312) 555-0123."), 400
    if not upload or not upload.filename:
        return jsonify(error="Choose a document to send."), 400
    ext = upload.filename.rsplit(".", 1)[-1].lower() if "." in upload.filename else ""
    if ext not in ALLOWED_EXT:
        return jsonify(error="That file type cannot be faxed. Use a PDF, image or Word document."), 400

    local_path = DATA_DIR / "sent" / f"{uuid.uuid4().hex}.{ext}"
    upload.save(local_path)
    # Fingerprint of exactly what was sent, kept for the delivery confirmation even after the document is deleted.
    data = local_path.read_bytes()
    doc_bytes = len(data)
    doc_sha256 = hashlib.sha256(data).hexdigest()
    from_number = user["fax_number"] or FROM_NUMBER
    max_attempts = 1
    if request.form.get("retry") == "1":
        wanted = request.form.get("max_attempts", "")
        max_attempts = min(MAX_ATTEMPTS_CAP, max(2, int(wanted))) if wanted.isdigit() else 5
    base_url = PUBLIC_URL or request.url_root
    try:
        resp, by_link = telnyx_send(local_path.name, data, to, from_number, base_url)
    except requests.RequestException:
        local_path.unlink(missing_ok=True)
        return jsonify(error="Could not reach the fax service. Please try again in a moment."), 502

    if resp.status_code >= 300:
        local_path.unlink(missing_ok=True)
        try:
            detail = "; ".join(e.get("detail") or e.get("title", "") for e in resp.json()["errors"])
        except Exception:
            detail = resp.text[:300]
        return jsonify(error=f"The fax service did not accept the fax: {detail}"), 502

    fax = resp.json()["data"]
    conn = db()
    conn.execute(
        "INSERT OR REPLACE INTO faxes (id, user_id, direction, from_number, to_number, status, file_path, filename,"
        " created_at, updated_at) VALUES (?, ?, 'outbound', ?, ?, ?, ?, ?, ?, ?)",
        (fax["id"], user["id"], from_number, to, fax.get("status", "queued"), str(local_path),
         Path(upload.filename).name[:200], now(), now()),
    )
    retry_path = None
    if max_attempts > 1:
        # Kept, locked with the server's key, only until the fax is delivered or the attempts run out.
        retry_file = DATA_DIR / "retry" / f"{local_path.name}.bin"
        retry_file.write_bytes(RETRY_BOX.encrypt(data))
        retry_path = str(retry_file)
    conn.execute(
        "UPDATE faxes SET doc_sha256 = ?, doc_bytes = ?, attempt = 1, max_attempts = ?, retry_path = ?, base_url = ?"
        " WHERE id = ?",
        (doc_sha256, doc_bytes, max_attempts, retry_path, base_url, fax["id"]),
    )
    add_event(conn, fax["id"], "app.submitted")
    conn.commit()
    if not by_link:
        # Telnyx already has the document, so lock our copy straight away. A document sent by link
        # is locked as soon as Telnyx reports it has fetched it.
        encrypt_fax_file(conn, my_fax(fax["id"]))
    return jsonify(fax=fax_dict(my_fax(fax["id"])))


@app.get("/fax/<fax_id>/file")
@login_required
def fax_file(fax_id):
    row = my_fax(fax_id)
    if not row or not row["file_path"]:
        abort(404)
    path = Path(row["file_path"]).resolve()
    if DATA_DIR not in path.parents or not path.is_file():
        abort(404)
    data = path.read_bytes()
    if row["encrypted"]:
        try:
            data = SealedBox(session_private()).decrypt(data)
        except CryptoError:
            abort(410, "This document can no longer be opened.")
    name = row["filename"] or "fax.pdf"
    return send_file(io.BytesIO(data), download_name=name,
                     mimetype=mimetypes.guess_type(name)[0] or "application/octet-stream")


# ---------- automatic retries ----------

def end_retries(conn, row):
    """Stop retrying a fax and delete its retry copy."""
    if row["retry_path"]:
        path = Path(row["retry_path"]).resolve()
        if DATA_DIR in path.parents:
            path.unlink(missing_ok=True)
    conn.execute("UPDATE faxes SET retry_path = NULL, next_retry_at = NULL WHERE id = ?", (row["id"],))


def schedule_retry(conn, row, reason):
    """After a failed attempt, schedule the next one if that is allowed. Returns True if it was."""
    attempt = row["attempt"] or 1
    if not row["retry_path"] or attempt >= (row["max_attempts"] or 1) or reason not in RETRIABLE:
        end_retries(conn, row)
        return False
    delay = RETRY_DELAYS_MIN[min(attempt - 1, len(RETRY_DELAYS_MIN) - 1)]
    conn.execute(
        "UPDATE faxes SET status = 'retry_wait', next_retry_at = ?, failure_reason = ?, updated_at = ? WHERE id = ?",
        (now(delay * 60), reason, now(), row["id"]),
    )
    add_event(conn, row["id"], "app.retry_scheduled", reason)
    return True


def attempt_retry(conn, row):
    """Send the next attempt of a fax whose turn has come (already claimed by the caller)."""
    attempt = (row["attempt"] or 1) + 1
    conn.execute("UPDATE faxes SET attempt = ? WHERE id = ?", (attempt, row["id"]))
    resp = None
    try:
        path = Path(row["retry_path"])
        data = RETRY_BOX.decrypt(path.read_bytes())
        os.utime(path)  # restarts the window in which Telnyx may fetch the document by link
        resp, _by_link = telnyx_send(path.name[:-4], data, row["to_number"], row["from_number"], row["base_url"])
    except (OSError, TypeError, CryptoError, requests.RequestException):
        app.logger.exception("Retry of fax %s could not be sent", row["id"])

    new_id = None
    if resp is not None and resp.status_code < 300:
        try:
            new_id = resp.json()["data"]["id"]
        except (ValueError, KeyError, TypeError):
            new_id = None
    if new_id:
        # If the carrier's first report for the new attempt got here before this line, it created a
        # stray record: fold it back into this fax.
        conn.execute("UPDATE events SET fax_id = ? WHERE fax_id = ?", (row["id"], new_id))
        conn.execute("DELETE FROM faxes WHERE id = ? AND id != ?", (new_id, row["id"]))
        conn.execute(
            "UPDATE faxes SET telnyx_id = ?, status = 'queued', failure_reason = NULL, next_retry_at = NULL,"
            " updated_at = ? WHERE id = ?",
            (new_id, now(), row["id"]),
        )
        add_event(conn, row["id"], "app.retry_sent", f"Attempt {attempt} of {row['max_attempts']}")
    else:
        fresh = conn.execute("SELECT * FROM faxes WHERE id = ?", (row["id"],)).fetchone()
        if not schedule_retry(conn, fresh, "service_unavailable"):
            conn.execute(
                "UPDATE faxes SET status = 'failed', failure_reason = 'service_unavailable', updated_at = ? WHERE id = ?",
                (now(), row["id"]),
            )
            add_event(conn, row["id"], "fax.failed", "service_unavailable")
    conn.commit()


def run_due_retries():
    conn = db()
    # An attempt that was claimed but never finished (the worker was restarted) goes back in the queue.
    conn.execute("UPDATE faxes SET status = 'retry_wait' WHERE status = 'retrying' AND updated_at < ?", (now(-600),))
    conn.commit()
    due = conn.execute("SELECT id FROM faxes WHERE status = 'retry_wait' AND next_retry_at <= ?", (now(),)).fetchall()
    for item in due:
        # Claim it first, so two workers never send the same attempt.
        claimed = conn.execute(
            "UPDATE faxes SET status = 'retrying', updated_at = ? WHERE id = ? AND status = 'retry_wait'",
            (now(), item["id"]),
        )
        conn.commit()
        if claimed.rowcount == 1:
            attempt_retry(conn, conn.execute("SELECT * FROM faxes WHERE id = ?", (item["id"],)).fetchone())


def retry_worker():
    while True:
        time.sleep(30)
        try:
            with app.app_context():
                run_due_retries()
        except Exception:
            app.logger.exception("Retry worker error")


@app.post("/api/fax/<fax_id>/stop-retry")
@login_required
def api_stop_retry(fax_id):
    if not csrf_ok():
        return jsonify(error="This page is out of date. Reload it and try again."), 400
    row = my_fax(fax_id)
    if not row:
        return jsonify(error="Not found"), 404
    conn = db()
    conn.execute("UPDATE faxes SET max_attempts = COALESCE(attempt, 1) WHERE id = ?", (fax_id,))
    conn.execute("UPDATE faxes SET status = 'failed', updated_at = ? WHERE id = ? AND status = 'retry_wait'",
                 (now(), fax_id))
    end_retries(conn, row)
    add_event(conn, fax_id, "app.retry_cancelled")
    conn.commit()
    return jsonify(fax=fax_dict(my_fax(fax_id)))


# ---------- delivery confirmation ----------

EVENT_LABEL = {
    "app.retry_scheduled": "Another attempt scheduled",
    "app.retry_sent": "New attempt handed to the carrier",
    "app.retry_cancelled": "Further attempts cancelled",
    "app.submitted": "Handed to the carrier",
    "fax.queued": "Queued by the carrier",
    "fax.media.processed": "Document prepared for sending",
    "fax.sending.started": "Call placed and transmission started",
    "fax.delivered": "Delivery confirmed by the receiving fax machine",
    "fax.failed": "Transmission failed",
}


@app.get("/fax/<fax_id>/report")
@login_required
def fax_report(fax_id):
    """Printable record of a finished outgoing fax, built only from what the carrier reported."""
    row = my_fax(fax_id)
    if not row or row["direction"] != "outbound" or row["status"] not in ("delivered", "failed"):
        abort(404)
    events = db().execute(
        "SELECT event_type, occurred_at FROM events WHERE fax_id = ? ORDER BY id", (fax_id,)
    ).fetchall()
    finished = next((e["occurred_at"] for e in reversed(events) if e["event_type"] in ("fax.delivered", "fax.failed")),
                    row["updated_at"])
    duration = None
    if row["duration_secs"] is not None:
        minutes, seconds = divmod(row["duration_secs"], 60)
        duration = f"{minutes} min {seconds} s" if minutes else f"{seconds} s"
    reason = row["failure_reason"]
    return render_template(
        "report.html",
        fax=row,
        delivered=row["status"] == "delivered",
        submitted=row["created_at"],
        finished=finished,
        duration=duration,
        failure_text=FAILURE_TEXT.get(reason) or (reason or "").replace("_", " ") or "No reason was reported.",
        events=[{"label": EVENT_LABEL.get(e["event_type"], e["event_type"]), "at": e["occurred_at"]} for e in events],
        generated=now(),
    )


# ---------- email notifications ----------

def send_email(to, subject, text, attachment=None):
    """Send a notification. Never raises: a mail problem must not break fax handling."""
    if not (SMTP_HOST and SMTP_FROM and to):
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_FROM
    msg["To"] = to
    try:
        if attachment:
            path = Path(attachment)
            if path.stat().st_size <= MAX_ATTACHMENT_BYTES:
                msg.set_content(text)
                msg.add_attachment(path.read_bytes(), maintype="application", subtype="pdf",
                                   filename="fax.pdf")
            else:
                msg.set_content(text + "\n\nThe document is too large to attach. Open it in the fax tool.")
        else:
            msg.set_content(text)

        if SMTP_PORT == 465:
            server = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30)
        else:
            server = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30)
        with server:
            if SMTP_PORT != 465:
                server.starttls()
            if SMTP_USER:
                server.login(SMTP_USER, SMTP_PASSWORD)
            server.send_message(msg)
    except Exception:
        app.logger.exception("Could not send notification email")


def notify(to, event, direction, p):
    """Notifications never carry the document itself: email would send it out unencrypted."""
    sender, recipient = p.get("from") or "unknown", p.get("to") or "unknown"
    site = (PUBLIC_URL or request.url_root).rstrip("/")
    pages = p.get("page_count")
    page_text = f"Pages: {pages}\n" if pages else ""
    if event == "fax.delivered":
        send_email(to, f"Fax delivered to {recipient}",
                   f"Your fax to {recipient} was delivered.\n{page_text}\n"
                   f"Delivery confirmation: {site}/fax/{p.get('fax_id')}/report\n")
    elif event == "fax.received":
        send_email(to, f"Fax received from {sender}",
                   f"A fax from {sender} arrived on {recipient}.\n{page_text}\nSign in to read it: {site}\n")
    elif event == "fax.failed":
        code = p.get("failure_reason")
        reason = FAILURE_TEXT.get(code) or code or "no reason given"
        if direction == "inbound":
            send_email(to, f"Incoming fax from {sender} failed",
                       f"A fax from {sender} could not be received.\nReason: {reason}\n")
        else:
            send_email(to, f"Fax to {recipient} failed",
                       f"Your fax to {recipient} was not delivered.\nReason: {reason}\n")


# ---------- Telnyx webhook ----------

def verify_telnyx_signature():
    """Telnyx signs '<timestamp>|<raw body>' with Ed25519; signature and key are base64."""
    signature = request.headers.get("telnyx-signature-ed25519", "")
    timestamp = request.headers.get("telnyx-timestamp", "")
    if not signature or not timestamp.isdigit():
        return False
    if abs(time.time() - int(timestamp)) > WEBHOOK_TOLERANCE_SECS:
        return False
    try:
        key = VerifyKey(base64.b64decode(PUBLIC_KEY))
        key.verify(timestamp.encode() + b"|" + request.get_data(), base64.b64decode(signature))
        return True
    except (BadSignatureError, ValueError):
        return False


def download_received(fax_id, media_url):
    path = DATA_DIR / "received" / f"{fax_id}.pdf"
    with requests.get(media_url, stream=True, timeout=120) as resp:
        resp.raise_for_status()
        with open(path, "wb") as fh:
            for chunk in resp.iter_content(65536):
                fh.write(chunk)
    return str(path)


def owner_of_new_fax(conn, direction, to_number):
    """Incoming faxes belong to whoever owns the number they were sent to; anything else to the administrator."""
    if direction == "inbound" and to_number:
        row = conn.execute("SELECT id FROM users WHERE fax_number = ? AND active = 1", (to_number,)).fetchone()
        if row:
            return row["id"]
    return admin_id(conn)


@app.post("/webhooks/telnyx")
def telnyx_webhook():
    if not PUBLIC_KEY:
        abort(503, "TELNYX_PUBLIC_KEY is not configured")
    if not verify_telnyx_signature():
        app.logger.warning("Rejected a webhook with a bad or missing signature")
        abort(403)

    body = request.get_json(silent=True) or {}
    data = body.get("data", body)
    event = data.get("event_type", "")
    event_id = data.get("id")
    p = data.get("payload") or {}
    fax_id = p.get("fax_id")
    if not event.startswith("fax.") or not fax_id or not re.fullmatch(r"[0-9a-fA-F\-]{8,64}", fax_id):
        return "", 200

    conn = db()
    if event_id and conn.execute("SELECT 1 FROM events WHERE event_id = ?", (event_id,)).fetchone():
        return "", 200  # Telnyx repeated a webhook we already handled

    row = conn.execute("SELECT * FROM faxes WHERE id = ? OR telnyx_id = ?", (fax_id, fax_id)).fetchone()
    if row is not None:
        if fax_id != (row["telnyx_id"] or row["id"]) or row["status"] in ("retry_wait", "retrying"):
            return "", 200  # a report about an earlier attempt that has already been dealt with
        fax_id = row["id"]  # from here on: this fax's own record (named after its first attempt)
    is_new = row is None
    if is_new:
        direction = p.get("direction", "inbound")
        conn.execute(
            "INSERT OR IGNORE INTO faxes (id, user_id, direction, from_number, to_number, status, created_at,"
            " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (fax_id, owner_of_new_fax(conn, direction, p.get("to")), direction, p.get("from"), p.get("to"),
             p.get("status"), now(), now()),
        )
        row = conn.execute("SELECT * FROM faxes WHERE id = ?", (fax_id,)).fetchone()

    # Webhooks can arrive out of order: never move a finished fax back to an earlier state.
    new_status = p.get("status") or event.removeprefix("fax.")
    if row["status"] not in FINAL_STATUSES or event in ("fax.delivered", "fax.failed", "fax.received"):
        conn.execute(
            "UPDATE faxes SET status = ?, page_count = COALESCE(?, page_count),"
            " failure_reason = COALESCE(?, failure_reason), updated_at = ? WHERE id = ?",
            (new_status, p.get("page_count"), p.get("failure_reason"), now(), fax_id),
        )

    if event == "fax.delivered" and str(p.get("call_duration_secs", "")).isdigit():
        conn.execute("UPDATE faxes SET duration_secs = ? WHERE id = ?", (int(p["call_duration_secs"]), fax_id))

    downloaded = None
    if event == "fax.received" and p.get("media_url") and not row["file_path"]:
        try:
            # The link is short-lived, so fetch the PDF right away.
            downloaded = download_received(fax_id, p["media_url"])
            conn.execute("UPDATE faxes SET file_path = ?, filename = ? WHERE id = ?",
                         (downloaded, "received-fax.pdf", fax_id))
        except requests.RequestException:
            conn.commit()
            abort(500)  # Telnyx will retry the webhook
        conn.commit()
        encrypt_fax_file(conn, conn.execute("SELECT * FROM faxes WHERE id = ?", (fax_id,)).fetchone())
    elif (row["direction"] == "outbound" and row["file_path"] and not row["encrypted"]
          and event != "fax.queued"):
        # Any progress past "queued" means Telnyx has the document, so our plain copy can be locked now.
        encrypt_fax_file(conn, row)

    add_event(conn, fax_id, event, p.get("failure_reason"), event_id)
    will_retry = False
    if row["direction"] == "outbound" and event in ("fax.failed", "fax.delivered"):
        fresh = conn.execute("SELECT * FROM faxes WHERE id = ?", (fax_id,)).fetchone()
        if event == "fax.failed":
            will_retry = schedule_retry(conn, fresh, p.get("failure_reason"))
        else:
            end_retries(conn, fresh)
    conn.commit()
    maintenance(conn)
    p = {**p, "fax_id": fax_id}

    # Email the fax's owner once per outcome: skip repeats of an outcome already recorded.
    owner = conn.execute("SELECT notify_email FROM users WHERE id = ? AND active = 1", (row["user_id"],)).fetchone()
    to = owner["notify_email"] if owner else None
    if event == "fax.received":
        if downloaded:
            notify(to, event, row["direction"], p)
    elif event in ("fax.delivered", "fax.failed") and (is_new or row["status"] != new_status) and not will_retry:
        notify(to, event, row["direction"], p)

    return "", 200


# One retry loop per worker process; the claim in run_due_retries keeps them from colliding.
threading.Thread(target=retry_worker, name="fax-retries", daemon=True).start()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000)
