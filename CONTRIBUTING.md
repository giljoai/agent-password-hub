# Contributing

Thanks for helping improve Giljo Agent Password HUB. This is a free,
open-source utility (MIT) for private LANs, and these conventions keep it:
self-hosted, single-owner, honest about limits, and free of real secrets
anywhere in the repository.

All kinds of help are welcome: bug fixes, tests, docs, support for more agent
tools, and ideas that make the hub harder to misuse. The hub is a simple base.
Each developer who runs it decides how far to harden it, and a good hardening
step that others can turn on is a welcome pull request.

## Project layout

```
src/password_hub/     the package: core vault, owner API, MCP server,
                      website, operations engines, prompt catalogs
src/password_hub/data/      packaged data (entry types, offline Help body)
src/password_hub/migrations/  versioned SQL migrations
src/password_hub/static/    bundled CSS, JS, fonts and icons (no CDNs)
src/password_hub/templates/ server-rendered Jinja2 templates
tests/                pytest suite, including Playwright website tests
docs/                 owner and developer documentation
packaging/            container entrypoint
scripts/              acceptance smoke and local test fixtures
Dockerfile, docker-compose.yml, compose.test.yml   single-container packaging
```

## Development setup

For a disposable Docker test from source or an offline image, see the
[isolated installation rehearsal](docs/rehearsal.md).

Requirements: Python 3.11 or newer (CI uses 3.13) and, for the website tests,
the Playwright Chromium browser.

```bash
python -m venv .venv
.venv/bin/pip install -c packaging/constraints.txt -e '.[dev]'
.venv/bin/playwright install chromium   # only needed for website tests
```

## Gates

Run all of these before proposing a change; CI runs the same set on Python 3.13.

```bash
.venv/bin/ruff check .
.venv/bin/mypy src tests
.venv/bin/pytest --cov=password_hub --cov-fail-under=80
```

Required checks:

- `ruff check .` passes.
- Strict `mypy src tests` must pass with **zero errors**. The release check
  runs mypy directly; there is no accepted-error baseline.
- The pytest suite passes with coverage above the 80% floor. Tests use
  synthetic data only, including a canary value asserted absent from metadata,
  search results, previews, activity, errors, logs and backup files.

## Test conventions

- **Synthetic data only.** No real credentials, tokens, passwords, hostnames or
  entry values in tests, fixtures, screenshots or docs. Fixtures use values
  like `synthetic-token` and loopback addresses.
- **Canary hygiene.** The suite asserts a planted canary value never appears in
  MCP results, owner responses, activity rows, logs or backup bytes. If your
  change adds an output path, extend those assertions.
- **Browser tests** use Playwright headless Chromium against the in-process
  ASGI app on loopback. Keep them free of network access beyond loopback.
- **No live deployments in tests.** Container behavior is covered by
  `scripts/acceptance_smoke.py` with synthetic values; tests never start the
  production compose stack.

## Documentation conventions

- Update the doc in the same change as the code it describes. A behavior
  change without its doc change is an incomplete change.
- State the security limits plainly and every time: the hub prevents
  accidental disclosure in chats, transcripts and logs; it does not protect
  against a malicious agent with shell access or a compromised endpoint. Never
  soften or omit them.
- Keep the product description exact: a self-hosted, single-owner credential
  service for private LANs. Never describe it as commercial, SaaS or publicly
  hosted. Publishing the source does not make the running hub a hosted service.
- Write sentence case, direct you/we, concrete behavior. No hype, no
  unproven security claims, no emoji.
- Example values are always synthetic. Never paste a real credential, token,
  password or recovery key into any file, including issues and pull requests.
- Prompt text lives in the code-owned catalogs
  (`src/password_hub/setup_prompts.py`, `src/password_hub/maintenance_prompts.py`)
  and the packaged Help body (`src/password_hub/data/help.md`). Documentation
  references those catalogs instead of duplicating their bodies.

## Submitting changes

1. Branch from the current main; keep one intent per change.
2. Add or extend tests for any behavior change, following the conventions
   above.
3. Run the gates and include the observed output in your proposal.
4. Open a pull request with a short description of what changed and why. Keep
   diffs minimal; strip abandoned approaches before proposing.
5. Changes to `SECURITY.md`, the security limits in any doc, or anything under
   the crypto, token, fetch-link, deposit or migration paths get a careful
   review before merge; expect questions and keep the stated limits intact.

## Reporting security problems

Do not open a public issue for a security problem. See
[SECURITY.md](SECURITY.md) for the private reporting channel and the report
format.
