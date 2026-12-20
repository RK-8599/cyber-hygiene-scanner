"""Evaluate approved, sanitized local evidence. Never fetch URLs or accept credentials."""

import re
from datetime import UTC, datetime, timedelta

from cryptography import x509

from .scanner import inspect_headers, normalize_origin, score

HEADERS = {
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
}


def assess(data, scope):
    if not isinstance(data, dict) or data.keys() - {
        "origin",
        "label",
        "headers",
        "certificate",
        "spf",
        "dmarc",
        "mx",
        "caa",
        "tls_verified",
    }:
        raise ValueError("Unexpected snapshot fields")
    origin = normalize_origin(data.get("origin"))
    label = data.get("label", "root")
    if (
        origin not in scope
        or not isinstance(label, str)
        or not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", label)
    ):
        raise ValueError("Invalid scope or label")
    headers = data.get("headers")
    if not isinstance(headers, dict) or any(
        k.lower() not in HEADERS or not isinstance(v, str) or len(v) > 4096
        for k, v in headers.items()
    ):
        raise ValueError("Use only supported configuration headers")
    if any(
        not isinstance(data[k], str)
        for k in ("certificate", "spf", "dmarc", "mx", "caa")
        if k in data
    ):
        raise ValueError("Expected text configuration values")
    checks = inspect_headers(origin, list(headers.items()))
    if data.get("tls_verified") is not True:
        checks[0].update(
            status="review",
            recommendation="Confirm TLS verification in the source environment.",
        )

    def add(name, ok, tip, weight=5):
        checks.append(
            {
                "check": name,
                "status": "pass" if ok else "review",
                "recommendation": tip,
                "weight": weight,
            }
        )

    if "certificate" in data:
        cert = x509.load_pem_x509_certificate(data["certificate"].encode("ascii"))
        now = datetime.now(UTC)
        add(
            "Certificate validity window",
            cert.not_valid_before_utc <= now
            and cert.not_valid_after_utc > now + timedelta(days=30),
            "Check renewal before "
            + cert.not_valid_after_utc.date().isoformat()
            + " UTC. Identity and trust are not checked here.",
            15,
        )
    for key, pattern, tip in [
        (
            "spf",
            r"v=spf1(?:\s+\S+)*\s+[-~]all",
            "Review the SPF sender list and final policy.",
        ),
        (
            "dmarc",
            r"v=DMARC1;\s*p=(?:quarantine|reject)\s*(?:;.*)?",
            "Review enforcement after validating sender alignment.",
        ),
        ("mx", r"\d+\s+[\w.-]+", "Check mail routing or document a null MX."),
        ("caa", r'\d+\s+issue\s+"[^"]+"', "Review authorized certificate issuers."),
    ]:
        if key in data:
            add(
                key.upper(),
                bool(re.fullmatch(pattern, data[key].strip(), re.IGNORECASE)),
                tip,
            )
    return {
        "mode": "snapshot",
        "origin": origin,
        "label": label,
        "score": score(checks),
        "findings": checks,
        "http_status": "offline",
        "limitations": "Operator-supplied snapshot. Only supplied DNS and certificate fields are evaluated. Scores depend on included checks.",
    }


def priorities(report):
    return sorted(
        (f for f in report["findings"] if f["status"] == "review"),
        key=lambda f: -f["weight"],
    )
