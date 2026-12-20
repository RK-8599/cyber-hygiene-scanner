"""CLI for authorized assessments and automation."""
import argparse
import json
import os
import sys
from pathlib import Path

from .scanner import ScanError, normalize_origin, scan


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("origin", help="Explicit HTTP(S) origin")
    parser.add_argument("--authorized", action="store_true", help="Confirm authorization")
    parser.add_argument("--pdf", type=Path, help="Optional local PDF path; existing files are not overwritten")
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error("--authorized is required")
    try:
        scope = {normalize_origin(item.strip()) for item in os.environ.get("CYBERHYGIENE_ALLOWED_ORIGINS", "").split(",") if item.strip()}
        result = scan(args.origin, scope)
        if args.pdf:
            from .report import pdf_report
            with args.pdf.open("xb") as output:
                output.write(pdf_report(result))
        print(json.dumps(result, indent=2))
    except (ScanError, OSError) as exc:
        print(f"Assessment failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
