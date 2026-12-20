# Changelog

## Unreleased — 0.2.0 candidate

### Added
- Optional local team accounts, DNS ownership checks for team web assessments, three concurrent assessment slots, shared history, remediation status and evidence exports.
- Offline snapshot worker with a user timer, certificate dates, DNS policy hints, optional model drafts and notification adapters.
- Installable CLI, synthetic offline example, v1 report schema, Docker CLI and local report validation action.
- Coverage checks, distribution builds and tracked artifact checks in CI.
- Explicit origin scope, public DNS checks and pinned validated network destinations.
- Read-only checks with transparent weights, JSON CLI and in-memory PDF reporting.
- Local dashboard hardening, CSRF validation, short-lived session-bound reports and basic request limits.
- Automated tests, CI, MIT license proposal, security and contribution documentation.

### Changed
- Security scores describe observed header hygiene, not comprehensive vulnerability assessment.
- Default server is loopback-only with debug disabled.
- Runtime dependency set reduced to Flask and ReportLab.

### Removed
- Generated reports and compiled bytecode from the proposed current git tree.
- Legacy active form tests, Nmap and VirusTotal submissions from this release candidate. Prior commits still exist and may contain sensitive reports; history remediation is a separate maintainer decision.
