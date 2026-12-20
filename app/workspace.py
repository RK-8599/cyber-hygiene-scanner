"""Access control and read-only API for a single shared team workspace."""

import json
import os
import secrets
from urllib.parse import urlsplit

import dns.resolver
from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from .evidence import priorities
from .history import History
from .scanner import ScanError

workspace = Blueprint("workspace", __name__)


def setup(app):
    users = app.config.get("USERS", json.loads(os.getenv("HYGIENE_USERS", "{}")))
    url = app.config.get("DATABASE", os.getenv("HYGIENE_DATABASE"))
    if not isinstance(users, dict) or any(
        not name
        or user["role"] not in ("viewer", "operator", "admin")
        or not user["hash"].startswith("scrypt:")
        for name, user in users.items()
    ):
        raise ValueError("Expected named users with roles and scrypt hashes")
    if url and not users:
        raise ValueError("Configure HYGIENE_USERS before enabling history")
    if os.getenv("HYGIENE_USERS") and not users:
        raise ValueError("Empty user configuration")
    app.config["USERS"] = users
    app.config.setdefault("PROOFS", json.loads(os.getenv("HYGIENE_PROOFS", "{}")))
    app.extensions["history"] = History(url) if url else None
    app.register_blueprint(workspace)
    app.jinja_env.globals["priorities"] = priorities

    @app.before_request
    def guard():
        g.db = app.extensions["history"]
        g.role = "admin"
        g.actor = "local"
        if users:
            auth = request.authorization
            user = users.get(auth.username) if auth and auth.type == "basic" else None
            if not user or not check_password_hash(user["hash"], auth.password or ""):
                return Response(
                    "Sign in required",
                    401,
                    {"WWW-Authenticate": 'Basic realm="Local hygiene workspace"'},
                )
            g.role = user["role"]
            g.actor = auth.username
            if session.get("actor") != g.actor:
                session.clear()
                session["actor"] = g.actor
        if request.endpoint and request.method == "POST":
            token = session.get("token")
            if (
                g.role == "viewer"
                or not token
                or not secrets.compare_digest(
                    token.encode(), request.form.get("token", "").encode()
                )
            ):
                abort(403)


def verify_control(origin):
    if not current_app.config["USERS"]:
        return
    if origin not in current_app.config["SCAN_SCOPE"]:
        raise ScanError("Origin outside scope.")
    challenge = current_app.config["PROOFS"].get(origin, "")
    if len(challenge) < 32:
        raise ScanError("Configure a DNS ownership challenge first.")
    try:
        records = dns.resolver.resolve(
            "_hygiene." + urlsplit(origin).hostname + ".", "TXT", lifetime=4
        )
        if any(b"".join(r.strings) == challenge.encode() for r in records):
            return
    except dns.exception.DNSException:
        pass
    raise ScanError("DNS ownership verification failed.")


def lookup(number):
    row = g.db.get(number) if g.db else None
    if not row:
        abort(404)
    return dict(row)


@workspace.get("/api/v1/history")
def history():
    if not g.db:
        abort(404)
    return {"results": g.db.recent(request.args.get("asset"))}


@workspace.get("/api/v1/history/<int:number>")
def detail(number):
    return lookup(number)


@workspace.get("/history")
def timeline():
    if not g.db:
        abort(404)
    from .routes import browser_session

    asset = request.args.get("asset")
    return render_template(
        "history.html", rows=g.db.recent(asset), asset=asset, token=browser_session()
    )


@workspace.post("/history/<int:number>")
def change(number):
    lookup(number)
    state = request.form.get("state")
    if state == "delete" and g.role != "admin":
        abort(403)
    try:
        g.db.change(number, state, g.actor)
    except ValueError:
        abort(400)
    return redirect(url_for("workspace.timeline"), 303)


@workspace.get("/history/<int:number>/evidence")
def evidence(number):
    return render_template("evidence.html", row=lookup(number))
