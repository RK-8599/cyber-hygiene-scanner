# Local team workspace

Use Python 3.11 or 3.12 in a virtual environment. Run from the checkout. Keep the dashboard on loopback. Basic authentication is for trusted users on this machine only. All accounts share one history. The CLI and worker are local programs and rely on OS permissions.

## Try a snapshot

```sh
python -m pip install .
export CYBERHYGIENE_ALLOWED_ORIGINS=https://demo.example
hygiene-worker examples/snapshot.json
```

The [example](examples/snapshot.json) represents one page. Export only the six supported configuration headers from your own environment. Use a separate label for each page or authenticated API response. No paths, cookies, authorization headers, bodies or logins are needed. The worker rejects unknown fields. Use a sanitized file of at most 64 KiB outside Git.

The optional certificate field accepts a public leaf certificate in PEM format. The worker checks its validity dates with a 30-day renewal threshold. It trusts the operator's tls_verified boolean. The optional spf, dmarc, mx and caa fields each accept one record as text. Checks are limited to simple policy patterns. They do not resolve domains or verify delivery, chain trust or hostname matches. Unprovided optional fields carry no weight. Snapshot reports use a separate format from v1 live and demo reports.

## Enable shared history

In a private shell, set a strong password when prompted. Keep the database outside the repository.

```sh
umask 077
mkdir -p "$HOME/.local/share/hygiene"
export HYGIENE_DATABASE="sqlite:///$HOME/.local/share/hygiene/history.sqlite"
export HYGIENE_USERS="$(python -c 'import getpass,json; from werkzeug.security import generate_password_hash; print(json.dumps({"owner":{"role":"admin","hash":generate_password_hash(getpass.getpass("Owner password: "))}}))')"
hygiene-worker examples/snapshot.json --save
hygiene-dashboard
```

Open http://127.0.0.1:8766 and sign in as owner. History shows the last 100 matching results. Select an asset for its timeline. Score changes require matching modes, origins, labels and check weights. Reports remain until deleted. The last editor replaces the original actor when status changes. Retain separate audit logs if required. Evidence sheets are printable prompts for human review. They do not certify compliance.

Add entries to HYGIENE_USERS with unique usernames and Werkzeug scrypt hashes. Viewers can read history, operators can also run checks and update remediation, and admins can delete records. Restart after account changes. Close the browser profile to clear cached Basic credentials. Keep the database, backups and configuration private. To use PostgreSQL, install `python -m pip install '.[postgres]'` and use a dedicated empty database with a `postgresql+psycopg://` connection URL. Configure verified TLS for remote databases.

Read-only endpoints use the same accounts. GET /api/v1/history accepts an optional asset filter. GET /api/v1/history/1 returns one record. Unconfigured history returns 404.

For team dashboard live checks, generate a new random challenge per approved hostname with `python -c 'import secrets; print(secrets.token_urlsafe(32))'`. Publish its value as a TXT record at _hygiene under the hostname. Set HYGIENE_PROOFS to a JSON object mapping the exact normalized origin to that value. The operator must still explicitly authorize each check. The proof is a DNS control check, not a guarantee of legal authorization. The local CLI keeps the original allowlist and confirmation model.

## Schedule local rechecks

The included Linux user timer reevaluates one local file daily at 08:00. Update the snapshot from an authorized source before each run. The timer does not refresh evidence or contact the site. Its default network restrictions support local SQLite only.

```sh
umask 077
mkdir -p ~/.config/hygiene ~/.config/systemd/user
python -m venv ~/.local/share/hygiene/venv
~/.local/share/hygiene/venv/bin/pip install .
cp -n examples/snapshot.json ~/.config/hygiene/snapshot.json
printf 'CYBERHYGIENE_ALLOWED_ORIGINS=%s\nHYGIENE_DATABASE=%s\n' "$CYBERHYGIENE_ALLOWED_ORIGINS" "$HYGIENE_DATABASE" > ~/.config/hygiene/worker.env
cp deploy/hygiene.{timer,service} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now hygiene.timer
```

Stop using `systemctl --user disable --now hygiene.timer`. The user manager must be running. Avoid overlapping manual runs. Each successful save adds a record.

## Optional integrations

- Add --explain to the worker to request a draft from an OpenAI-compatible chat completions endpoint. Set HYGIENE_MODEL_URL to the full HTTPS endpoint or loopback HTTP endpoint, HYGIENE_MODEL to the model ID and optionally HYGIENE_MODEL_KEY. Only review rule names enter the prompt. Review generated guidance manually. Drafts appear in stdout only and cannot affect the score.
- Use --save --notify for an HTTPS HYGIENE_WEBHOOK with optional HYGIENE_WEBHOOK_TOKEN or authenticated SMTP over TLS on port 465 (override with HYGIENE_SMTP_PORT) with HYGIENE_SMTP_HOST, HYGIENE_SMTP_USER, HYGIENE_SMTP_PASSWORD, HYGIENE_FROM and HYGIENE_TO. Only record ID, score and review count are sent. A delivery failure occurs after persistence. Do not retry blindly. No notifications run by default.
- For a custom output format, register a trusted Python package entry point under hygiene.formatters. The callable receives a report dict and returns printable text. Select it with --formatter NAME. Installed plugins execute with the worker's privileges.
- CI inventories the build environment using pip inspect. Dependabot configuration takes effect on the default branch. Enable GitHub dependency alerts separately. The tracked-file check covers common local artifacts and a few credential formats only.

The workspace has no public deployment, job queue, tenant isolation, comprehensive vulnerability tests, automated crawling or malware uploads. Keep sensitive evidence outside Git. Arrange independent review before any production use.
