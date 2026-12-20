# Your first contribution

You can help without access to a website. Try the [offline demo](README.md#try-the-offline-demo) and [tell us what was unclear](https://github.com/yahya-n/cyber-hygiene-scanner/issues/new?template=feedback.yml).

## Choose a task

Check the [open starter issues](https://github.com/yahya-n/cyber-hygiene-scanner/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22). Comment with your approach so others can coordinate. If you have a different idea, open an issue first.

| Area | Start here | Check your work |
| --- | --- | --- |
| CLI | `app/cli.py` | `tests/test_distribution.py` |
| Dashboard | `app/templates/`, `app/routes.py` | `tests/test_scanner.py`, `tests/test_workspace.py` |
| Documentation | `README.md`, `WORKSPACE.md` | Run the documented commands and mention your OS and Python version |

## Work locally

Fork the repository and clone your fork. From the project directory with Python 3.11 or 3.12, run

```sh
git switch -c my-first-change
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m app.cli --demo
python -m unittest discover -s tests -v
```

On PowerShell, activate with `.venv\Scripts\Activate.ps1`. The delivery test uses the OpenSSL executable and local loopback servers. No external accounts or live targets are needed.

## Submit a pull request

Keep changes focused. Add a regression test for behavior changes. Use synthetic fixtures or mocks. Stage only your intended files, run `python scripts/check_tree.py`, and inspect `git diff --cached` for private data. Never include credentials, real targets, generated reports or personal information.

Push your branch to your fork. Open a pull request against main, link the issue and explain the change, validation and any privacy implications. Documentation fixes are welcome.

Contributions must be yours to license under the MIT license. Keep discussions respectful. Follow [SECURITY.md](SECURITY.md) for private vulnerability reporting.
