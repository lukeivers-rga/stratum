# Contributing to Stratum

Thank you for contributing to Stratum (`stratum-harness`). The codebase is built to stay small, auditable, fast, and zero-dependency at its core (`Python 3.11+` stdlib with `dependencies = []`; `google-genai >= 3.5.0` is an optional extra under `pip install "stratum-harness[gemini]"`).

All contributors and maintainers are expected to uphold our [Code of Conduct](CODE_OF_CONDUCT.md).

## Local Setup

```bash
git clone https://github.com/lukeivers/stratum.git
cd stratum
uv venv .venv
uv pip install -e ".[dev,gemini]"
```

## Development Workflow

1. Read [PRODUCT.md](PRODUCT.md) (Zone A) and [ARCHITECTURE.md](ARCHITECTURE.md) (Zone B) before multi-file changes so code, contracts, and tests stay aligned.
2. Branch off `main` (`git checkout -b feat/your-change`) and keep pull requests focused and subtractive (prune obsolete helpers or superseded tests in the same PR).
3. Run all offline verification gates below (`$0.00` live API spend) before opening a pull request.
4. When fixing a non-obvious security, concurrency, or context-physics bug, add a permanent regression test and append a row to [docs/milestone-scars.md](docs/milestone-scars.md).

## Offline-First Verification Gates (`$0.00` API Spend)

All unit tests and mechanical gates run 100% offline with zero live LLM calls:

1. **Test suite:**
   ```bash
   .venv/bin/pytest -q tests
   ```
2. **Self-hosting Python & JS Architecture Gate (must score `100/100`, `0` violations, `0` import cycles):**
   ```bash
   .venv/bin/python -m stratum audit-code stratum
   ```
3. **Skills lint & Web Studio JS Syntax / State-Machine Tests:**
   ```bash
   .venv/bin/python -m stratum skills lint
   for f in stratum/web/js/*.js; do node --check "$f"; done
   node --test tests/test_ui_machines.mjs
   ```
4. **Isolated Wheel Smoke Check:**
   ```bash
   uv build --wheel --out-dir /tmp/stratum_dist
   ```
   Verify packaged assets (`stratum/assets/{packs,prompts,skills}` and `stratum/web/*`) load cleanly from outside the repo checkout with zero third-party dependencies installed.

## Architectural & Hygiene Standards

- **Zero new core runtime dependencies** (`pyproject.toml` `dependencies = []` stays zero-dependency).
- **Zero PII, secrets, or personal home paths** (macOS, Linux, or Windows user home directories) in tracked files, tests, or docs.
- **Zero Unicode em dashes (`U+2014`)** across code, prompts, skills, UI, and documentation. Use ASCII hyphens, colons, parentheses, or short sentences.
- **Keep modules deep and cohesive:** acyclic imports across `stratum/` and `stratum/web/js/`, zero silent `except` swallows, zero cross-object private access (`cross_object_private_access`), and atomic `0o600` writes via `stratum/fs_atomic.py`.
- **Never commit runtime state:** `budget_ledger.json`, `.thread_state/`, `scars.jsonl`, and local config files are gitignored.

## Adding Craft Packs, Personas, or Skills

- Default Craft Packs live in `stratum/assets/packs/*.json`.
- Default Identity Stack & Personas live in `stratum/assets/prompts/`.
- Default Skill micro-packs live in `stratum/assets/skills/*.json` and must pass `python -m stratum skills lint`.

## License

By contributing, you agree that your contributions will be licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)).
