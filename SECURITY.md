# Security policy

This project is a local, defensive security configuration checker. The maintained target is the current main branch once the release candidate is accepted.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting (Security tab → Report a vulnerability) when enabled. If it is unavailable, contact the repository owner privately through their GitHub profile. Do not post secrets, live targets, exploit details, or security reports in public issues. Include the affected commit, reproduction using synthetic data or a local fixture, impact and suggested mitigation.

The maintainer will review reports as capacity permits. No response-time SLA or bounty is promised.

## Safe operation

- Assess only assets you own or have permission to assess.
- Use the local operator UI on loopback and an exact allowlist; do not expose it as a public service.
- Do not commit assessment outputs, credentials or environment files.
- Never weaken TLS validation to hide certificate problems.
- Treat incomplete checks and scores as indicators, not certifications.
- Legacy active scans and third-party file submission are not exposed in this version. They require separate scope, consent and threat-model reviews before any future opt-in reintroduction.
