# Contributing to chain-guard

Thanks for helping! chain-guard has two hard rules: **zero runtime
dependencies** and **every rule ships with tests**.

## Development setup

```console
$ git clone https://github.com/DevJosueflores/chain-guard.git
$ cd chain-guard
$ pip install -e .
$ PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Adding a rule

1. Pick the next free id (`CG-SC-###` for Scrypto, `CG-MV-###` for Move,
   `CG-GN-###` for generic).
2. In `src/chain_guard/rules.py`, write a matcher function that takes a
   `FileContext` and yields `(line_number, excerpt)` hits. Keep it a simple,
   documented heuristic — state its blind spots in the docstring.
3. Append one `Rule(...)` entry to `RULES` with severity, a message that
   explains the **risk**, and a suggestion that explains the **fix**.
4. Add a positive and a negative case for the rule in
   `tests/test_chain_guard.py` (`RuleFiresTests.CASES`).
5. Add the rule to the table in `README.md`.
6. Run the full test suite and a scan of `examples/` before opening the PR.

## Pull requests

- One rule (or one fix) per PR, with a short description of the risk it
  catches and any known false positives/negatives.
- Make sure `python3 -m unittest discover -s tests` passes and
  `chain-guard scan examples/` still produces the documented summary.
