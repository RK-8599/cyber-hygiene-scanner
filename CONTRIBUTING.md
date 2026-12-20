# Contributing

Thanks for helping improve Cyber Hygiene Scanner.

- Open an issue to discuss a bug, safe defensive check or documentation change.
- Fork the repository and create a topic branch.
- Keep changes focused and add tests with mocked networking or synthetic fixtures.
- Install `python -m pip install -r requirements-dev.txt` in a virtual environment.
- Run `python scripts/check_tree.py` after staging changes. Review the diff for private data as patterns cannot detect all secrets.
- Run `python -m unittest discover -s tests -v` locally.
- Submit a pull request describing the problem, behavior change, tests and security/privacy implications.
- Never include live targets, secrets, reports, unauthorized scanning, or real user data in submissions.

Contributions must be yours to license under the project's MIT license. Keep discussions respectful and constructive. Security vulnerabilities should follow [SECURITY.md](SECURITY.md).
