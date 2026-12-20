"""Fail CI on tracked local artifacts and common credential patterns."""
import re
import subprocess
from pathlib import Path

secret = re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{36,}|AKIA[A-Z0-9]{16}")
blocked = {".pdf", ".pem", ".key", ".p12", ".db", ".sqlite", ".sqlite3", ".pyc"}


def forbidden(path):
    name = path.name.lower()
    return (path.suffix.lower() in blocked or name == ".env" or
            (name.startswith(".env.") and name != ".env.example") or
            any(part.lower() in {"reports", "uploads"} for part in path.parts) or
            (name.endswith(".json") and name.startswith(("report.", "scan-result"))))


if __name__ == "__main__":
    paths = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
    for name in filter(None, paths):
        path = Path(name)
        if path.is_symlink() or forbidden(path) or secret.search(path.read_bytes()):
            raise SystemExit("Tracked local artifact, symlink or potential credential detected. Review the index privately.")
