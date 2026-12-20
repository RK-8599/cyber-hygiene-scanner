"""Loopback-only WSGI entry point for the private workspace."""

import os

from waitress import serve

from . import create_app


def main():
    app = create_app()
    if not app.config["USERS"]:
        raise SystemExit(
            "Configure HYGIENE_USERS before starting the workspace service"
        )
    serve(
        app,
        host="127.0.0.1",
        port=int(os.getenv("HYGIENE_PORT", "8766")),
        threads=4,
        connection_limit=32,
        max_request_body_size=8192,
        channel_timeout=30,
        clear_untrusted_proxy_headers=True,
    )
