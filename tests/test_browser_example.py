"""Keep the offline browser walkthrough aligned with the CLI fixture."""
import json
import re
import unittest
from pathlib import Path


class BrowserExampleTests(unittest.TestCase):
    def test_fixture_matches_published_sample(self):
        root = Path(__file__).resolve().parents[1]
        page = (root / "examples/demo.html").read_text()
        match = re.search(r'<script id="fixture" type="application/json">(.*?)</script>', page, re.S)
        self.assertIsNotNone(match)
        fixture = json.loads(match.group(1))
        self.assertEqual(fixture, json.loads((root / "examples/demo.json").read_text()))
        self.assertEqual(fixture["score"], 68)
        self.assertEqual(sum(f["status"] == "review" for f in fixture["findings"]), 3)

    def test_page_has_no_remote_scripts_or_live_input(self):
        root = Path(__file__).resolve().parents[1]
        page = (root / "examples/demo.html").read_text()
        self.assertNotRegex(page, r"<script[^>]+src=")
        self.assertNotRegex(page, r"<form\b|\bfetch\(|XMLHttpRequest|WebSocket")
        self.assertIn("Simulation only", page)
        self.assertIn("default-src 'none'", page)
