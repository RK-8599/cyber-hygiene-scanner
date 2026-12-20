"""Exercise delivery over loopback TLS without using provider accounts."""

import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult
from app.worker import notify
from app.cli import demo


class Delivery(unittest.TestCase):
    def test_loopback_delivery(self):
        messages = []
        events = []

        class Mail:
            async def handle_DATA(self, server, session, envelope):
                messages.append(envelope.content)
                return "250 accepted"

        class Webhook(BaseHTTPRequestHandler):
            def do_POST(self):
                events.append(
                    json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                )
                self.send_response(204)
                self.end_headers()

        with (
            tempfile.TemporaryDirectory() as tmp,
            HTTPServer(("127.0.0.1", 0), Webhook) as web,
        ):
            cert, key = Path(tmp) / "test.crt", Path(tmp) / "test.key"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                ],
                check=True,
                capture_output=True,
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            web.socket = ctx.wrap_socket(web.socket, server_side=True)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            smtp = Controller(
                Mail(),
                hostname="127.0.0.1",
                port=port,
                ssl_context=ctx,
                auth_required=True,
                auth_require_tls=False,  # Controller wraps every connection in implicit TLS.
                authenticator=lambda *a: AuthResult(success=a[-1].password == b"dummy"),
            )
            smtp.start()
            thread = threading.Thread(target=web.serve_forever, daemon=True)
            thread.start()
            try:
                with patch.dict(
                    os.environ,
                    {
                        "SSL_CERT_FILE": str(cert),
                        "HYGIENE_WEBHOOK": f"https://127.0.0.1:{web.server_port}/event",
                        "HYGIENE_SMTP_HOST": "127.0.0.1",
                        "HYGIENE_SMTP_PORT": str(port),
                        "HYGIENE_SMTP_USER": "test",
                        "HYGIENE_SMTP_PASSWORD": "dummy",
                        "HYGIENE_FROM": "test@example.invalid",
                        "HYGIENE_TO": "test@example.invalid",
                    },
                    clear=True,
                ):
                    notify(7, demo())
            finally:
                smtp.stop()
                web.shutdown()
                thread.join()
            self.assertEqual(events, [{"id": 7, "score": 68, "reviews": 3}])
            self.assertEqual(len(messages), 1)
            self.assertNotIn(b"demo.example", messages[0])
            self.assertIn(b'"score": 68', messages[0])
