## What does this change?

<!-- The attack it catches, the false positive it fixes, or the client it adds. -->

## Checklist

- [ ] Tests added (a failing case first), and `pytest -q` passes
- [ ] `tests/fixtures/clean-project` still has zero findings
- [ ] No new runtime dependencies
- [ ] New regexes are bounded (no unbounded `.*` / `[^x]*` on scanned text)
- [ ] `docs/rules.md` regenerated if rule text changed (`python scripts/gen_rules_doc.py`)
- [ ] Any new threat-intel entry links to a public advisory
