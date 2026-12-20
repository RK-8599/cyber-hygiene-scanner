import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding
from werkzeug.security import generate_password_hash

from app import create_app, worker
from app.cli import demo
from app.evidence import assess, priorities
from app.history import History
from app.scanner import ScanError
from app.workspace import verify_control

SITE = "https://demo.example"
SAMPLE = Path("examples/snapshot.json")


class Team(unittest.TestCase):
    def setUp(self):
        users = {
            r: {
                "hash": generate_password_hash("test", method="scrypt:1024:8:1"),
                "role": r,
            }
            for r in ["viewer", "operator", "admin"]
        }
        self.app = create_app(
            {
                "TESTING": True,
                "USERS": users,
                "DATABASE": "sqlite://",
                "ALLOWED_ORIGINS": SITE,
                "PROOFS": {SITE: "a" * 32},
            }
        )
        self.client = self.app.test_client()

    def login(self, role):
        self.auth = (role, "test")
        self.assertEqual(self.client.get("/", auth=self.auth).status_code, 200)
        with self.client.session_transaction() as session:
            self.csrf = session["token"]

    def send(self, path, **data):
        return self.client.post(
            path, data=dict(token=self.csrf, **data), auth=self.auth
        )

    def test_roles(self):
        self.assertEqual(self.client.get("/api/v1/history").status_code, 401)
        self.assertEqual(self.client.get("/", auth=("admin", "bad")).status_code, 401)
        self.login("operator")
        for _ in range(2):
            self.assertEqual(self.send("/demo").status_code, 200)
        self.assertEqual(self.send("/history/1", state="resolved").status_code, 303)
        self.assertEqual(self.send("/history/1", state="delete").status_code, 403)
        self.assertEqual(self.send("/history/1", state="bad").status_code, 400)
        self.login("viewer")
        self.assertEqual(self.send("/demo").status_code, 403)
        self.assertEqual(self.send("/history/1", state="open").status_code, 403)
        for path in ["/history", "/history/1/evidence", "/api/v1/history/1"]:
            self.assertEqual(self.client.get(path, auth=self.auth).status_code, 200)
        rows = self.client.get("/api/v1/history", auth=self.auth).json["results"]
        self.assertEqual(rows[0]["delta"], 0)
        self.assertEqual(rows[1]["state"], "resolved")
        self.login("admin")
        self.assertEqual(self.send("/history/1", state="delete").status_code, 303)
        self.assertEqual(
            self.client.get("/api/v1/history/1", auth=self.auth).status_code, 404
        )

    @patch("app.workspace.dns.resolver.resolve")
    def test_proof(self, resolve):
        with self.app.app_context():
            with self.assertRaises(ScanError):
                verify_control("https://other.example")
            resolve.return_value = []
            with self.assertRaises(ScanError):
                verify_control(SITE)
            resolve.return_value = [Mock(strings=[b"a" * 32])]
            verify_control(SITE)

    def test_private_default(self):
        with self.assertRaises(ValueError):
            create_app({"DATABASE": "sqlite://", "USERS": {}})
        self.assertEqual(
            create_app().test_client().get("/api/v1/history").status_code, 404
        )


class Evidence(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(SAMPLE.read_text())

    def test_snapshot(self):
        report = assess(self.data, {SITE})
        self.assertIn("DMARC", [x["check"] for x in priorities(report)])
        self.assertNotIn("headers", report)
        with self.assertRaises(ValueError):
            assess(self.data, set())
        with self.assertRaises(ValueError):
            assess(dict(self.data, headers={"Cookie": "private"}), {SITE})
        with self.assertRaises(ValueError):
            assess(dict(self.data, password="dummy"), {SITE})

    def test_certificate(self):
        key = ed25519.Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "demo.example")])
        now = datetime.now(UTC)
        for days, status in [(5, "review"), (60, "pass")]:
            cert = (
                x509.CertificateBuilder()
                .subject_name(name)
                .issuer_name(name)
                .public_key(key.public_key())
                .serial_number(1)
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=days))
                .sign(key, None)
            )
            self.data["certificate"] = cert.public_bytes(Encoding.PEM).decode()
            self.assertEqual(assess(self.data, {SITE})["findings"][7]["status"], status)

    def test_worker(self):
        with tempfile.TemporaryDirectory() as root:
            url = "sqlite:///" + root + "/test.db"
            with (
                patch.dict(
                    os.environ,
                    {"HYGIENE_DATABASE": url, "CYBERHYGIENE_ALLOWED_ORIGINS": SITE},
                    clear=True,
                ),
                redirect_stdout(io.StringIO()),
            ):
                worker.main([str(SAMPLE), "--save"])
            self.assertEqual(History(url).recent()[0]["actor"], "worker")

    def test_model_loopback(self):
        messages = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                messages.append(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"choices":[{"message":{"content":"test draft"}}]}')

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch.dict(
                    os.environ,
                    {
                        "HYGIENE_MODEL_URL": "http://127.0.0.1:{}/local".format(
                            server.server_port
                        ),
                        "HYGIENE_MODEL": "test",
                    },
                    clear=True,
                ):
                    self.assertEqual(worker.explain(demo()), "test draft")
            finally:
                server.shutdown()
                thread.join()
        self.assertNotIn(b"demo.example", messages[0])
        with self.assertRaises(ValueError):
            worker.post("http://example.com", {})

    @patch("app.worker.smtplib.SMTP_SSL")
    @patch("app.worker.post")
    def test_notifications(self, post, smtp):
        with patch.dict(
            os.environ,
            {
                "HYGIENE_" + k: "test"
                for k in [
                    "WEBHOOK",
                    "SMTP_HOST",
                    "FROM",
                    "TO",
                    "SMTP_USER",
                    "SMTP_PASSWORD",
                ]
            },
            clear=True,
        ):
            worker.notify(1, demo())
        self.assertNotIn("origin", post.call_args.args[1])
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()

    @patch("app.worker.entry_points")
    def test_formatter(self, plugins):
        formatter = Mock()
        formatter.load.return_value = lambda r: r["mode"]
        plugins.return_value = [formatter]
        with (
            patch.dict(os.environ, {"CYBERHYGIENE_ALLOWED_ORIGINS": SITE}, clear=True),
            redirect_stdout(io.StringIO()) as out,
        ):
            worker.main([str(SAMPLE), "--formatter", "plain"])
        self.assertEqual(out.getvalue().strip(), "snapshot")

    def test_changed_rules(self):
        db = History("sqlite://")
        db.save(assess(self.data, {SITE}), "test")
        del self.data["spf"]
        db.save(assess(self.data, {SITE}), "test")
        self.assertIsNone(db.recent()[0]["delta"])
