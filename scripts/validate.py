"""Validate locally generated reports without echoing their contents."""
import json
import os
from pathlib import Path

from jsonschema import Draft202012Validator, ValidationError

SCHEMA = Path(__file__).resolve().parents[1] / "app" / "report-v1.json"


def validate(report, minimum, allow_demo=False):
    Draft202012Validator(json.loads(SCHEMA.read_text())).validate(report)
    if not 0 <= minimum <= 100:
        raise ValueError("Invalid threshold")
    if report["mode"] == "demo" and not allow_demo:
        raise ValueError("Synthetic report")
    findings = report["findings"]
    total = sum(item["weight"] for item in findings)
    passed = sum(item["weight"] for item in findings if item["status"] == "pass")
    if report["score"] != round(100 * passed / total):
        raise ValueError("Inconsistent score")
    return report["score"] >= minimum


if __name__ == "__main__":
    try:
        document = json.loads(Path(os.environ["REPORT"]).read_text())
        ok = validate(document, int(os.environ["MINIMUM"]), os.getenv("ALLOW_DEMO") == "true")
    except (OSError, ValueError, ValidationError, KeyError):
        raise SystemExit("Invalid report, disallowed demo or invalid minimum.") from None
    if not ok:
        raise SystemExit("Report is below the minimum score.")
    print("Report passed.")
