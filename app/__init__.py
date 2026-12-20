"""Local web UI for Cyber Hygiene Scanner."""

from flask import Flask
from .config import Config
from .scanner import normalize_origin


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if config:
        app.config.update(config)
    app.config["SCAN_SCOPE"] = frozenset(
        normalize_origin(value.strip())
        for value in app.config["ALLOWED_ORIGINS"].split(",")
        if value.strip()
    )
    from .workspace import setup

    setup(app)
    from .routes import main

    app.register_blueprint(main)

    @app.after_request
    def harden(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    return app
