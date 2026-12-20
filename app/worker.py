"""One bounded local evidence job per invocation. Schedule with cron or systemd."""

import argparse
import json
import os
import smtplib
import ssl
from email.message import EmailMessage
from importlib.metadata import entry_points
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from .evidence import assess, priorities
from .history import History
from .scanner import normalize_origin


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def post(url, payload, key=None, local=False):
    parsed = urlsplit(url)
    if (
        parsed.username
        or parsed.password
        or not parsed.hostname
        or not (
            parsed.scheme == "https"
            or (
                local
                and parsed.scheme == "http"
                and parsed.hostname in ("localhost", "127.0.0.1", "::1")
            )
        )
    ):
        raise ValueError("Use HTTPS or an explicitly configured loopback model")
    req = Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    if key:
        req.add_header("Authorization", "Bearer " + key)
    with build_opener(ProxyHandler({}), NoRedirect()).open(
        req, timeout=240 if local else 15
    ) as response:
        return response.read(65536)


def explain(report):
    # Send only fixed rule names, never raw headers, certificates or asset names.
    rules = [f["check"] for f in priorities(report)]
    if not rules:
        return "No review items."
    prompt = (
        "Draft a remediation checklist under 100 words in this order. Include manual checks for false positives. Do not assert compliance. Rules: "
        + ", ".join(rules)
    )
    result = post(
        os.environ["HYGIENE_MODEL_URL"],
        {
            "model": os.environ["HYGIENE_MODEL"],
            "max_tokens": 512,
            "messages": [{"role": "user", "content": prompt}],
        },
        os.getenv("HYGIENE_MODEL_KEY"),
        True,
    )
    content = json.loads(result)["choices"][0]["message"]["content"]
    if not isinstance(content, str) or not content.strip():
        raise ValueError("The model returned no draft")
    return content[:4000]


def notify(number, report):
    event = {"id": number, "score": report["score"], "reviews": len(priorities(report))}
    if not (os.getenv("HYGIENE_WEBHOOK") or os.getenv("HYGIENE_SMTP_HOST")):
        raise ValueError("No notification channel configured")
    if os.getenv("HYGIENE_WEBHOOK"):
        post(os.environ["HYGIENE_WEBHOOK"], event, os.getenv("HYGIENE_WEBHOOK_TOKEN"))
    if os.getenv("HYGIENE_SMTP_HOST"):
        msg = EmailMessage()
        msg["From"] = os.environ["HYGIENE_FROM"]
        msg["To"] = os.environ["HYGIENE_TO"]
        msg["Subject"] = "Hygiene assessment complete"
        msg.set_content(json.dumps(event))
        with smtplib.SMTP_SSL(
            os.environ["HYGIENE_SMTP_HOST"],
            int(os.getenv("HYGIENE_SMTP_PORT", "465")),
            timeout=15,
            context=ssl.create_default_context(),
        ) as client:
            client.login(
                os.environ["HYGIENE_SMTP_USER"], os.environ["HYGIENE_SMTP_PASSWORD"]
            )
            client.send_message(msg)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--notify", action="store_true")
    parser.add_argument("--explain", action="store_true")
    parser.add_argument(
        "--formatter", help="Trusted installed hygiene.formatters entry point"
    )
    args = parser.parse_args(argv)
    if args.notify and not args.save:
        parser.error("--notify requires --save")
    scope = {
        normalize_origin(v.strip())
        for v in os.getenv("CYBERHYGIENE_ALLOWED_ORIGINS", "").split(",")
        if v.strip()
    }
    with args.snapshot.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        parser.error("Snapshot exceeds 64 KiB")
    report = assess(json.loads(raw), scope)
    if args.save:
        number = History(os.environ["HYGIENE_DATABASE"]).save(report, "worker")
        if args.notify:
            notify(number, report)
    if args.explain:
        report["unverified_ai_draft"] = explain(report)
    if args.formatter:
        matches = list(entry_points(group="hygiene.formatters", name=args.formatter))
        if len(matches) != 1:
            parser.error("A unique installed formatter is required")
        print(matches[0].load()(report))
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
