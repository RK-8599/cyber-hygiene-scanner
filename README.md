# Cyber Hygiene Scanner

A self-hosted, defensive website configuration assessment tool for developers, small businesses, and authorized security teams. Version 0.2.0 focuses on reproducible, read-only HTTP checks with clear remediation advice rather than exploit testing.

> Authorization required. Assess only sites you own or have explicit permission to assess. This project is a baseline hygiene checker, **not** an OWASP certification, penetration test, or proof of security.

## Install

Use a Python 3.11 or 3.12 virtual environment. From the [release page](https://github.com/yahya-n/cyber-hygiene-scanner/releases/tag/v0.2.0), download the wheel and run

```sh
python -m pip install cyber_hygiene_scanner-0.2.0-py3-none-any.whl
cyber-hygiene --demo
```

## Local team workspace

[Set up shared history, role-based access and scheduled offline reviews](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/WORKSPACE.md). Use the snapshot worker to review supplied configuration evidence from multiple pages, including protected pages, without sharing credentials. Compare scores, track remediation, print evidence sheets and read results through the local API.

## Features

- Single-read HTTP HEAD request to explicitly authorized public origins.
- HTTPS certificate verification and destination IP pinning; no automatic redirects.
- Checks for HTTPS, HSTS, Content Security Policy, clickjacking controls, MIME sniffing, Referrer Policy and Permissions Policy.
- Weighted, transparent header-hygiene score and remediation guidance.
- Local Flask dashboard, command-line JSON reports and optional PDF export.
- Session-bound, expiring dashboard reports, no public report directory.
- Automated tests using mocks; no live scans in CI.

## Try it offline

[![CI](https://github.com/yahya-n/cyber-hygiene-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/yahya-n/cyber-hygiene-scanner/actions/workflows/ci.yml)

From a checkout in a Python 3.11 or 3.12 virtual environment, run

```sh
python -m pip install .
cyber-hygiene --demo
```

The synthetic response scores **68/100** (65 of 95 applicable points, rounded). It includes HTTPS, HSTS, clickjacking protection and MIME protection. The remaining 30 points cover CSP, Referrer Policy and Permissions Policy. No DNS or HTTP calls are made in demo mode. [View the full example](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/examples/demo.json) or [inspect the v1 schema](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/app/report-v1.json).

For a disposable CLI container, build once with network access and run the demo offline.

```sh
docker build -t hygiene .
docker run --rm --network none hygiene --demo
```

## Quick start

Requires Python 3.11 or 3.12. Clone the repository and install:

```sh
git clone https://github.com/yahya-n/cyber-hygiene-scanner.git
cd cyber-hygiene-scanner
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`. Set your authorized origins in the environment before starting the app. The following is a placeholder; replace it with a domain you control.

```sh
export CYBERHYGIENE_ALLOWED_ORIGINS="https://your-owned-domain.example"
python run.py
```

Open `http://127.0.0.1:5000`. On PowerShell, set the variable with `$env:CYBERHYGIENE_ALLOWED_ORIGINS = "https://your-owned-domain.example"`. Multiple comma-separated origins are supported. No scan is possible with an empty scope.

**Keep the dashboard on loopback.** The default mode is single-operator. Optional accounts share one local workspace. Do not publish the Flask development server or put it behind a reverse proxy.

## Command line

The CLI uses the exact same allowlist, validates authorization and prints JSON. The PDF output path is optional; existing files are not overwritten.

```sh
python -m app.cli https://your-owned-domain.example --authorized
python -m app.cli https://your-owned-domain.example --authorized --pdf ./report.pdf
```

## Check reports in GitHub Actions

After checking out this repository, use the local action on a trusted runner. For other projects replace `./` with `yahya-n/cyber-hygiene-scanner@<reviewed-commit-sha>`. The action installs its validator, then reads a local file without contacting the target.

```yaml
- uses: ./
  with:
    report: examples/demo.json
    minimum: "68"
    allow-demo: "true"
```

For real reports, omit `allow-demo` and pass a private, freshly generated file. The action validates the schema, recomputes the weighted score and checks the threshold. It cannot authenticate the report or prove a site is safe. Never commit live reports.

## Scope and interpretation

| Check | Weight | Meaning |
|---|---:|---|
| HTTPS | 25 | Transport uses HTTPS with TLS validation |
| HSTS (HTTPS responses only) | 15 | Positive max-age present |
| CSP | 20 | Policy header exists; effectiveness not assessed |
| Clickjacking | 15 | Supported header or frame-ancestors directive present |
| MIME sniffing | 10 | nosniff present |
| Referrer policy | 5 | Header present |
| Permissions policy | 5 | Header present |

The score is the passing weight divided by the applicable total, multiplied by 100. Headers can differ by URL, HTTP method and status. A proxy or CDN may alter the result. Redirect responses are evaluated as received, and a failed DNS/TLS/network check does not produce a score.

### Safety and privacy

* Explicit exact-origin scope is enforced before resolving DNS.
* Only standard HTTP(S) ports; no credentials, paths, query strings or private/reserved/non-unicast addresses.
* DNS answers are checked and one address is pinned to reduce rebinding risk. Standard TLS verification uses the original hostname.
* The server sends a HEAD request to the root, never follows redirects, submits forms, uploads files or invokes network scanning tools.
* The web UI binds to 127.0.0.1, validates local Host headers, requires a session CSRF token and confirmation, limits scan concurrency and keeps PDF downloads briefly in memory. Opt-in history retains results until deletion.
* Operate only in authorized environments. DNS and network activity can be logged by the target. The per-socket timeout is not an overall execution deadline.
* No reports or credentials should be checked into git. See [SECURITY.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/SECURITY.md).

## Development

```sh
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python -m compileall -q app run.py
```

See [CONTRIBUTING.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/CONTRIBUTING.md), [ROADMAP.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/ROADMAP.md) and [CHANGELOG.md](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/CHANGELOG.md).

## License

Released under the [MIT license](https://github.com/yahya-n/cyber-hygiene-scanner/blob/v0.2.0/LICENSE). Dependencies retain their own licenses.
