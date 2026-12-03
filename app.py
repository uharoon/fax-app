"""Personal fax tool: send and receive faxes through the Telnyx Programmable Fax API.

One-user web app. Run behind an HTTPS reverse proxy (see README.md).
"""
import base64
import hmac
import mimetypes
import os
import re
import secrets
import smtplib
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from functools import wraps
from pathlib import Path

import requests
from flask import (Flask, abort, flash, g, redirect, render_template_string,
                   request, send_file, session, url_for)
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from werkzeug.middleware.proxy_fix import ProxyFix

TELNYX_API = "https://api.telnyx.com/v2"
ALLOWED_EXT = {"pdf", "tif", "tiff", "jpg", "jpeg", "png", "doc", "docx", "rtf", "txt"}
FINAL_STATUSES = {"delivered", "failed", "received"}
WEBHOOK_TOLERANCE_SECS = 300


def env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        raise SystemExit(f"Missing required setting: {name} (see .env.example)")
    return value


API_KEY = env("TELNYX_API_KEY", required=True)
CONNECTION_ID = env("TELNYX_CONNECTION_ID", required=True)
FROM_NUMBER = env("TELNYX_FROM_NUMBER", required=True)
PUBLIC_KEY = env("TELNYX_PUBLIC_KEY", "")
APP_PASSWORD = env("APP_PASSWORD", required=True)
DATA_DIR = Path(env("DATA_DIR", "./data")).resolve()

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

(DATA_DIR / "sent").mkdir(parents=True, exist_ok=True)
(DATA_DIR / "received").mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "faxes.db"

app = Flask(__name__)
app.secret_key = env("SECRET_KEY", required=True)
app.config.update(
    MAX_CONTENT_LENGTH=20 * 1024 * 1024,  # Telnyx direct-upload limit
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=env("INSECURE_COOKIES", "0") != "1",
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


# ---------- database ----------

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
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
    conn.commit()
    conn.close()


init_db()


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ---------- auth / CSRF ----------

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("auth"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    sent = request.form.get("csrf", "")
    if not hmac.compare_digest(sent, session.get("csrf", "")) or not sent:
        abort(400, "Invalid form token, reload the page and try again.")


app.jinja_env.globals["csrf_token"] = csrf_token


# ---------- pages ----------

LAYOUT = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fax</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 16px/1.5 system-ui, sans-serif; max-width: 860px; margin: 2rem auto; padding: 0 1rem; }
  h1 { font-size: 1.4rem; } h2 { font-size: 1.1rem; margin-top: 2rem; }
  form.card { border: 1px solid #8884; border-radius: 8px; padding: 1rem; display: grid; gap: .75rem; }
  label { display: grid; gap: .25rem; font-size: .9rem; }
  input, button { font: inherit; padding: .5rem; }
  button { cursor: pointer; }
  table { width: 100%; border-collapse: collapse; font-size: .9rem; }
  th, td { text-align: left; padding: .4rem .5rem; border-bottom: 1px solid #8883; }
  .flash { padding: .6rem .8rem; border-radius: 6px; background: #8882; margin: .5rem 0; }
  .ok { color: #1a7f37; } .bad { color: #c62828; } .muted { opacity: .65; }
  header { display: flex; justify-content: space-between; align-items: center; }
</style></head><body>
{% for m in get_flashed_messages() %}<div class="flash">{{ m }}</div>{% endfor %}
{{ body|safe }}
</body></html>"""

LOGIN = """<h1>Fax</h1>
<form class="card" method="post">
  <input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <label>Password <input type="password" name="password" autofocus required></label>
  <button>Sign in</button>
</form>"""

HOME = """<header><h1>Fax <span class="muted">{{ from_number }}</span></h1>
<form method="post" action="{{ url_for('logout') }}">
  <input type="hidden" name="csrf" value="{{ csrf_token() }}"><button>Sign out</button></form></header>

<h2>Send a fax</h2>
<form class="card" method="post" action="{{ url_for('send') }}" enctype="multipart/form-data">
  <input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <label>To (with country code, e.g. +13125550123)
    <input name="to" required placeholder="+1..." inputmode="tel"></label>
  <label>Document (PDF, TIFF, JPG, PNG, DOC, DOCX, RTF or TXT, up to 20 MB)
    <input type="file" name="document" required></label>
  <button>Send fax</button>
</form>

<h2>History</h2>
{% if faxes %}
<table><tr><th>When (UTC)</th><th></th><th>From</th><th>To</th><th>Status</th><th>Pages</th><th>File</th></tr>
{% for f in faxes %}<tr>
  <td>{{ f.created_at }}</td>
  <td>{{ 'Received' if f.direction == 'inbound' else 'Sent' }}</td>
  <td>{{ f.from_number or '' }}</td><td>{{ f.to_number or '' }}</td>
  <td class="{{ 'ok' if f.status in ('delivered', 'received') else 'bad' if f.status == 'failed' else '' }}">
    {{ f.status }}{% if f.failure_reason %} ({{ f.failure_reason }}){% endif %}</td>
  <td>{{ f.page_count or '' }}</td>
  <td>{% if f.file_path %}<a href="{{ url_for('fax_file', fax_id=f.id) }}">Open</a>{% endif %}</td>
</tr>{% endfor %}</table>
<p class="muted">Statuses update as Telnyx reports them. Reload to refresh.</p>
{% else %}<p class="muted">No faxes yet.</p>{% endif %}"""


def page(body_template, **ctx):
    body = render_template_string(body_template, **ctx)
    return render_template_string(LAYOUT, body=body)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        check_csrf()
        if hmac.compare_digest(request.form.get("password", "").encode(), APP_PASSWORD.encode()):
            session.clear()
            session["auth"] = True
            session.permanent = True
            return redirect(url_for("home"))
        time.sleep(1.5)  # slow down guessing
        flash("Wrong password.")
    return page(LOGIN)


@app.post("/logout")
def logout():
    check_csrf()
    session.clear()
    return redirect(url_for("login"))


@app.get("/")
@login_required
def home():
    faxes = db().execute("SELECT * FROM faxes ORDER BY created_at DESC LIMIT 200").fetchall()
    return page(HOME, faxes=faxes, from_number=FROM_NUMBER)


def normalize_number(raw):
    number = re.sub(r"[\s\-().]", "", raw or "")
    return number if re.fullmatch(r"\+[1-9]\d{6,14}", number) else None


def telnyx_send(local_path, to):
    headers = {"Authorization": f"Bearer {API_KEY}"}
    fields = {"connection_id": CONNECTION_ID, "to": to, "from": FROM_NUMBER}
    mime = mimetypes.guess_type(local_path.name)[0] or "application/octet-stream"
    with open(local_path, "rb") as fh:
        resp = requests.post(f"{TELNYX_API}/faxes", headers=headers, data=fields,
                             files={"contents": (local_path.name, fh, mime)}, timeout=120)
    if resp.status_code != 422:
        return resp
    # Direct upload refused: let Telnyx fetch the document from a short-lived link instead.
    app.logger.warning("Telnyx refused the direct upload (%s), retrying with a link", resp.text[:300])
    base = PUBLIC_URL or request.url_root
    media_url = base.rstrip("/") + url_for("media", name=local_path.name)
    return requests.post(f"{TELNYX_API}/faxes", headers=headers,
                         json={**fields, "media_url": media_url}, timeout=60)


@app.get("/media/<name>")
def media(name):
    """Temporary link Telnyx uses to fetch an outgoing document. The name is a random,
    unguessable ID and the link stops working after MEDIA_LINK_SECS."""
    if not re.fullmatch(r"[0-9a-f]{32}\.[a-z]{2,4}", name):
        abort(404)
    path = DATA_DIR / "sent" / name
    if not path.is_file() or time.time() - path.stat().st_mtime > MEDIA_LINK_SECS:
        abort(404)
    return send_file(path)


@app.post("/send")
@login_required
def send():
    check_csrf()
    to = normalize_number(request.form.get("to"))
    upload = request.files.get("document")
    if not to:
        flash("Enter the fax number with a + and country code, e.g. +13125550123.")
        return redirect(url_for("home"))
    ext = upload.filename.rsplit(".", 1)[-1].lower() if upload and "." in upload.filename else ""
    if ext not in ALLOWED_EXT:
        flash("Unsupported file type.")
        return redirect(url_for("home"))

    local_path = DATA_DIR / "sent" / f"{uuid.uuid4().hex}.{ext}"
    upload.save(local_path)

    try:
        resp = telnyx_send(local_path, to)
    except requests.RequestException as exc:
        local_path.unlink(missing_ok=True)
        flash(f"Could not reach Telnyx: {exc}")
        return redirect(url_for("home"))

    if resp.status_code >= 300:
        local_path.unlink(missing_ok=True)
        try:
            detail = "; ".join(e.get("detail") or e.get("title", "") for e in resp.json()["errors"])
        except Exception:
            detail = resp.text[:300]
        flash(f"Telnyx rejected the fax ({resp.status_code}): {detail}")
        return redirect(url_for("home"))

    fax = resp.json()["data"]
    db().execute(
        "INSERT OR REPLACE INTO faxes (id, direction, from_number, to_number, status, file_path, created_at, updated_at)"
        " VALUES (?, 'outbound', ?, ?, ?, ?, ?, ?)",
        (fax["id"], FROM_NUMBER, to, fax.get("status", "queued"), str(local_path), now(), now()),
    )
    db().commit()
    flash(f"Fax to {to} queued.")
    return redirect(url_for("home"))


@app.get("/fax/<fax_id>/file")
@login_required
def fax_file(fax_id):
    row = db().execute("SELECT file_path FROM faxes WHERE id = ?", (fax_id,)).fetchone()
    if not row or not row["file_path"]:
        abort(404)
    path = Path(row["file_path"]).resolve()
    if DATA_DIR not in path.parents or not path.is_file():
        abort(404)
    return send_file(path)


# ---------- email notifications ----------

def send_email(subject, text, attachment=None):
    """Send a notification. Never raises: a mail problem must not break fax handling."""
    if not (SMTP_HOST and SMTP_FROM and NOTIFY_EMAIL):
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_FROM
    msg["To"] = NOTIFY_EMAIL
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


def notify(event, direction, p, attachment=None):
    sender, recipient = p.get("from") or "unknown", p.get("to") or "unknown"
    pages = p.get("page_count")
    page_text = f"Pages: {pages}\n" if pages else ""
    if event == "fax.delivered":
        send_email(f"Fax delivered to {recipient}",
                   f"Your fax to {recipient} was delivered.\n{page_text}")
    elif event == "fax.received":
        send_email(f"Fax received from {sender}",
                   f"A fax from {sender} arrived on {recipient}.\n{page_text}", attachment)
    elif event == "fax.failed":
        reason = p.get("failure_reason") or "no reason given"
        if direction == "inbound":
            send_email(f"Incoming fax from {sender} failed",
                       f"A fax from {sender} could not be received.\nReason: {reason}\n")
        else:
            send_email(f"Fax to {recipient} failed",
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


@app.post("/webhooks/telnyx")
def telnyx_webhook():
    if not PUBLIC_KEY:
        abort(503, "TELNYX_PUBLIC_KEY is not configured")
    if not verify_telnyx_signature():
        abort(403)

    body = request.get_json(silent=True) or {}
    data = body.get("data", body)
    event = data.get("event_type", "")
    p = data.get("payload") or {}
    fax_id = p.get("fax_id")
    if not event.startswith("fax.") or not fax_id or not re.fullmatch(r"[0-9a-fA-F\-]{8,64}", fax_id):
        return "", 200

    conn = db()
    row = conn.execute("SELECT * FROM faxes WHERE id = ?", (fax_id,)).fetchone()
    is_new = row is None
    if is_new:
        conn.execute(
            "INSERT OR IGNORE INTO faxes (id, direction, from_number, to_number, status, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (fax_id, p.get("direction", "inbound"), p.get("from"), p.get("to"), p.get("status"), now(), now()),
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

    downloaded = None
    if event == "fax.received" and p.get("media_url") and not row["file_path"]:
        try:
            # The link is short-lived, so fetch the PDF right away.
            downloaded = download_received(fax_id, p["media_url"])
            conn.execute("UPDATE faxes SET file_path = ? WHERE id = ?", (downloaded, fax_id))
        except requests.RequestException:
            conn.commit()
            abort(500)  # Telnyx will retry the webhook

    conn.commit()

    # Email once per outcome: Telnyx can repeat a webhook, so skip ones already recorded.
    if event == "fax.received":
        if downloaded:
            notify(event, row["direction"], p, downloaded)
    elif event in ("fax.delivered", "fax.failed") and (is_new or row["status"] != new_status):
        notify(event, row["direction"], p)

    return "", 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000)
