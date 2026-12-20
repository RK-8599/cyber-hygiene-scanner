import os
import unittest
from unittest.mock import patch
from app import server, worker
from app.cli import demo


class ReleaseTests(unittest.TestCase):
    @patch.dict(os.environ, {}, clear=True)
    def test_service_requires_login(self):
        with self.assertRaises(SystemExit):
            server.main()

    @patch.dict(os.environ, {}, clear=True)
    def test_missing_channels(self):
        with self.assertRaises(ValueError):
            worker.notify(1, demo())

    @patch.dict(
        os.environ,
        {"HYGIENE_MODEL": "test", "HYGIENE_MODEL_URL": "https://demo.example"},
    )
    @patch("app.worker.post", return_value=b'{"choices":[{"message":{"content":""}}]}')
    def test_empty_model_output(self, post):
        with self.assertRaises(ValueError):
            worker.explain(demo())
