# Contributing to Haris

Thanks for helping make AI agents safer. The most valuable contributions are:

- **New attack patterns** you have seen in the wild (with a public write-up if one exists).
- **False positives**: real, harmless configs or skills that Haris flags.
- **New client locations**: where another AI tool keeps its MCP config, skills or rules.
- **Advisories**: malicious MCP packages or CVEs, each with a public source link.

## Setup

```bash
git clone https://github.com/waleedolabs/haris && cd haris
python -m pip install -e . pytest
pytest -q
```

Haris has **no runtime dependencies** and must stay that way. Python 3.9+ standard library only.

## Adding or changing a rule

1. Add a failing test first. Malicious samples go in `tests/fixtures/` (keep them inert: no live URLs you
   control, no working payloads) or inline in `tests/test_haris.py`.
2. Add or change the rule in `haris/rules.py` and the check in `haris/checks/`.
3. Keep `tests/fixtures/clean-project` at **zero findings**. A new rule that fires on normal configs, Arabic or
   Persian text, emoji, or ordinary skill wording is not ready.
4. Every regex must be bounded (no unbounded `.*` or `[^x]*` on attacker-controlled text). Run the suite; it
   includes a hostile-input timing test.
5. Regenerate `docs/rules.md` if you changed a rule's text:
   `python scripts/gen_rules_doc.py`

## Adding to the threat intelligence

`haris/intel.py` must stay factual. Every malicious package or vulnerable range needs a public advisory link
(OSV, NVD, GHSA or the vendor). Do not add packages based on suspicion alone.

## Pull requests

- One topic per PR, with tests.
- Describe what attack or false positive it addresses.
- By contributing you agree your work is released under the MIT License.

## Reporting a vulnerability in Haris itself

Please don't open a public issue. See [SECURITY.md](SECURITY.md).
