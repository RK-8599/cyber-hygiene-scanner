# Roadmap

## Available in 0.2.0

See [the workspace guide](WORKSPACE.md) for local snapshot review, optional shared history, accounts, integrations and limitations. The existing live assessment remains a single authorized root HEAD request.

## Follow-up work

- Keep historical reports out of distributions. Earlier Git commits retain these files.
- Verify operator documentation with independent testers and collect genuine feedback.
- Validate provider integrations in dedicated test accounts.

## Before production

- Obtain an independent architecture review and formal control mapping.
- Design retention, audited access, job isolation, stronger authentication and recovery procedures.
- Evaluate multi-tenant deployment separately. Keep the current dashboard on loopback.
