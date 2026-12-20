"""Local workspace routes with CSRF and short-lived, session-bound downloads."""

import hmac
import io
import secrets
import threading
import time

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    render_template,
    request,
    send_file,
    session,
)

from .cli import demo
from .report import pdf_report
from .scanner import ScanError, scan
from .workspace import verify_control

main = Blueprint("main", __name__)
_lock = threading.Lock()
_scan_slot = threading.BoundedSemaphore(3)
_last_scan = {}
_reports = {}
MAX_SESSIONS = 64
REPORT_TTL = 900
MIN_INTERVAL = 5


def browser_session():
    if "token" not in session:
        session["token"] = secrets.token_urlsafe(32)
    return session["token"]


def prune(now):
    for key, value in list(_reports.items()):
        if now - value[0] > REPORT_TTL:
            del _reports[key]
    for key, previous in list(_last_scan.items()):
        if now - previous > REPORT_TTL:
            del _last_scan[key]


@main.route("/")
def index():
    return render_template(
        "index.html",
        token=browser_session(),
        allowed=sorted(current_app.config["SCAN_SCOPE"]),
    )


@main.route("/scan", methods=["POST"])
def scan_site():
    token = session.get("token", "")
    if request.form.get("authorized") != "yes":
        return render_template(
            "index.html",
            token=token,
            error="Confirm that you have permission to assess this target.",
            allowed=sorted(current_app.config["SCAN_SCOPE"]),
        ), 400
    now = time.monotonic()
    with _lock:
        prune(now)
        if len(_last_scan) >= MAX_SESSIONS and token not in _last_scan:
            abort(429)
        if now - _last_scan.get(token, -MIN_INTERVAL) < MIN_INTERVAL:
            abort(429)
        _last_scan[token] = now
    if not _scan_slot.acquire(blocking=False):
        abort(429)
    try:
        verify_control(request.form.get("target", ""))
        result = scan(request.form.get("target", ""), current_app.config["SCAN_SCOPE"])
    except ScanError as exc:
        return render_template(
            "index.html",
            token=token,
            error=str(exc),
            allowed=sorted(current_app.config["SCAN_SCOPE"]),
        ), 400
    finally:
        _scan_slot.release()
    return display(result)


@main.post("/demo")
def sample():
    return display(demo())


def display(result):
    now = time.monotonic()
    token = browser_session()
    report_id = secrets.token_urlsafe(24)
    with _lock:
        prune(now)
        if token not in _reports and len(_reports) >= MAX_SESSIONS:
            abort(429)
        _reports[token] = (now, report_id, pdf_report(result))
    if g.db:
        g.db.save(result, g.actor)
    return render_template(
        "index.html",
        token=token,
        allowed=sorted(current_app.config["SCAN_SCOPE"]),
        result=result,
        report_id=report_id,
    )


@main.route("/download/<report_id>")
def download(report_id):
    token = session.get("token")
    with _lock:
        prune(time.monotonic())
        record = _reports.get(token)
    if not record or not hmac.compare_digest(record[1].encode(), report_id.encode()):
        abort(404)
    return send_file(
        io.BytesIO(record[2]),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="cyber-hygiene-report.pdf",
    )
