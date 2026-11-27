# Contributing to Stratum

Thank you for contributing to Stratum (`stratum-ai`). The codebase is built to stay small, auditable, fast, and zero-dependency at its core (`Python 3.11+` stdlib + `google-genai >= 3.5.0`).

## Local Setup

```bash
uv venv .venv
uv pip install -e ".[dev]"
```

## Offline-First Verification Gates (`$0.00` API Spend)

All unit tests and mechanical gates run 100% offline with zero live LLM calls:

1. **Test suite:**
   ```bash
   .venv/bin/pytest -q tests
   ```
2. **Self-hosting Python AST Architecture Gate (must score `100/100`, `0` violations, `0` import cycles):**
   ```bash
   .venv/bin/python -m stratum audit-code stratum
   ```
3. **Web Studio UI Gate & JS Syntax (must score `100/100` standalone + combined CSS):**
   ```bash
   for f in stratum/web/js/*.js; do node --check "$f"; done
   node --test tests/test_ui_machines.mjs
   .venv/bin/python -m stratum audit-ui stratum/web/index.html
   ```
4. **Isolated Wheel Smoke Check:**
   ```bash
   uv build --wheel --out-dir /tmp/stratum_dist
   ```
   Verify packaged assets (`stratum/assets/{packs,prompts,skills}` and `stratum/web/*`) load cleanly from outside the repo checkout.

## Architectural & Hygiene Standards

- **Zero new core runtime dependencies** without a prior architectural discussion.
- **Zero PII, secrets, or personal home paths** (macOS, Linux, or Windows user home directories) in tracked files, tests, or demo scorecards.
- **Zero Unicode em dashes (`U+2014`)** across code, prompts, skills, UI, and documentation. Use ASCII hyphens, colons, parentheses, or short sentences.
- **Keep functions cohesive and flat:** under 90 lines, nesting depth `<= 5`, no silent `except` swallows, acyclic imports across `stratum/`.
- **Never commit runtime state:** `budget_ledger.json`, `.thread_state/`, `scars.jsonl`, and local config files are gitignored.

## Adding Craft Packs, Personas, or Skills

- Default Craft Packs live in `stratum/assets/packs/*.json`.
- Default Identity Stack & Personas live in `stratum/assets/prompts/`.
- Default Skill micro-packs live in `stratum/assets/skills/*.json` and must pass `python -m stratum skills lint`.

## License

By contributing, you agree that your contributions will be licensed under the Apache License, Version 2.0 (see `LICENSE`).
