## Summary

- What changed and why?
- Link any related issues (`Closes #...`).

## Verification (`$0.00` Offline Gates)

- [ ] `pytest -q tests` passes with 0 failures
- [ ] `python -m stratum audit-code stratum` scores `100/100` (`0` violations, `0` cycles)
- [ ] `python -m stratum skills lint` passes (`0` errors, `0` warnings)
- [ ] `for f in stratum/web/js/*.js; do node --check "$f"; done` and `node --test tests/test_ui_machines.mjs` pass
- [ ] Zero Unicode em dashes (`U+2014`), zero personal home paths, and zero secrets/PII in diff
- [ ] `PRODUCT.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, and `docs/milestone-scars.md` updated if applicable
