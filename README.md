# chain-guard

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-%3E%3D3.10-blue.svg)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](pyproject.toml)
[![CI](https://img.shields.io/github/actions/workflow/status/DevJosueflores/chain-guard/ci.yml?branch=main)](https://github.com/DevJosueflores/chain-guard/actions/workflows/ci.yml)

**A zero-dependency CLI that statically scans Scrypto (Radix) and Move (Supra/Aptos) smart contracts for common security pitfalls — and tells you how to fix each one.**

chain-guard is a fast, heuristic linter you can run locally or in CI before a
review or audit. Every finding comes with a rule id, a severity, the exact
file and line, an explanation of the risk, and a concrete fix suggestion.

> ⚠️ chain-guard is a heuristic, pattern-based linter — **not** a parser and
> **not** a security audit. See [Limitations](#limitations).

## Features

- 🔍 12 rules: 6 for Scrypto/Rust, 4 for Move, 2 generic (secrets, TODOs)
- 🧾 Actionable findings: risk explanation **and** a fix suggestion per hit
- 📦 Zero runtime dependencies — pure Python ≥ 3.10 standard library
- 🤖 CI-friendly: JSON output and severity-based exit codes (`--fail-on`)
- 🎯 Deterministic output: findings always sorted by path, line, rule id
- 🚫 No network, no telemetry, no config files required

## Installation

From source, with [pipx](https://pipx.pypa.io/) (recommended):

```console
$ git clone https://github.com/DevJosueflores/chain-guard.git
$ cd chain-guard
$ pipx install .
```

…or with pip, ideally in a virtual environment:

```console
$ python3 -m venv .venv && source .venv/bin/activate
$ pip install .
```

For development (editable install + tests):

```console
$ pip install -e .
$ PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Demo

Try it in 30 seconds — install straight from GitHub and scan the bundled
examples:

```console
$ pip install git+https://github.com/DevJosueflores/chain-guard
$ git clone https://github.com/DevJosueflores/chain-guard && cd chain-guard
$ chain-guard scan examples/
```

The examples are intentionally vulnerable, so you will see real findings
(15 on the bundled samples, 5 of them high severity). Then point it at your
own contracts: `chain-guard scan path/to/contracts/`.

## Quick start

```console
$ chain-guard scan path/to/contracts/
$ chain-guard scan contracts/ --format json
$ chain-guard scan contracts/ --fail-on medium   # fail CI on medium+ findings
$ chain-guard scan contracts/ --exclude '*/legacy/*'
```

Real output, scanning this repo's intentionally vulnerable
[`examples/`](examples/):

```console
$ chain-guard scan examples/

examples/vulnerable_move.move
  line 13    [HIGH  ] CG-MV-001  entry fun without &signer: An entry function with no &signer parameter performs state changes without knowing who the caller is: anyone can invoke it as anyone.
           fix: Take the caller as the first parameter (account: &signer) and check signer::address_of(account) against the expected authority.
  line 17    [MEDIUM] CG-MV-002  Asset-moving public function without assertions: A public function that moves assets (transfer/withdraw/deposit/mint/burn in its name) contains no assert! at all: no balance, ownership or authorization check is visible in the function.
           fix: Add explicit assert! checks for caller authority, balances and amounts before moving any assets, with named error constants.
  ...

examples/vulnerable_scrypto.rs
  line 14    [HIGH  ] CG-SC-001  Public method without any authorization mechanism: Public blueprint method in a file with no authorization mechanism (no enable_method_auth!, authorize, AccessRule or require): anyone can call this method, including privileged operations.
           fix: Protect the method with enable_method_auth! / AccessRule, or gate it with an explicit require() on a proof/badge before doing privileged work.
  line 29    [HIGH  ] CG-SC-004  unsafe block in contract code: unsafe Rust bypasses the compiler checks Scrypto relies on; memory or aliasing bugs here can corrupt component state.
           fix: Remove the unsafe block and use safe Scrypto APIs; if it is truly unavoidable, isolate it, document the invariant, and audit it.
  ...

Summary: 15 finding(s): 5 high, 6 medium, 2 low, 2 info
```

The clean example produces no findings at all:

```console
$ chain-guard scan examples/clean_scrypto.rs
chain-guard: no findings. Your contracts look clean to a heuristic linter.
```

### JSON output

```console
$ chain-guard scan examples/vulnerable_move.move --format json
```

```json
{
  "tool": "chain-guard",
  "version": "0.1.0",
  "findings": [
    {
      "rule_id": "CG-MV-001",
      "severity": "high",
      "path": "vulnerable_move.move",
      "line": 13,
      "message": "entry fun without &signer: An entry function with no &signer parameter performs state changes without knowing who the caller is: anyone can invoke it as anyone.",
      "suggestion": "Take the caller as the first parameter (account: &signer) and check signer::address_of(account) against the expected authority."
    }
  ],
  "summary": { "high": 1, "medium": 2, "low": 1, "info": 1 }
}
```

### Exit codes

| Code | Meaning |
|-----:|---------|
| 0 | No findings at or above the `--fail-on` threshold |
| 1 | At least one finding at or above the `--fail-on` threshold (default: `high`) |
| 2 | Usage error (bad arguments) |

`--fail-on` accepts `high`, `medium`, `low` and `never`.

## Rules

| ID | Severity | Language | What it checks | Fix |
|----|----------|----------|----------------|-----|
| CG-SC-001 | high | Scrypto | `pub fn` methods in a file with no authorization mechanism anywhere (`enable_method_auth`, `authorize`, `AccessRule`, `require`) | Add method auth / AccessRule, or gate with `require()` on a proof |
| CG-SC-002 | medium | Scrypto | `.unwrap()` — panics and aborts the transaction | Handle errors explicitly or validate before unwrapping |
| CG-SC-003 | low | Scrypto | `panic!(` outside tests | Return typed application errors |
| CG-SC-004 | high | Scrypto | `unsafe` blocks | Use safe Scrypto APIs; isolate and audit if unavoidable |
| CG-SC-005 | medium | Scrypto | `f32`/`f64` floating point | Use `Decimal` / `PreciseDecimal` |
| CG-SC-006 | medium | Scrypto | Hardcoded Radix address literals (bech32m-style strings, long `from_hex` literals) | Pass addresses as arguments or per-network config |
| CG-MV-001 | high | Move | `entry fun` without a `&signer` parameter | Take `&signer` first and verify the caller's address |
| CG-MV-002 | medium | Move | Public transfer/withdraw/deposit/mint/burn function with no `assert!` in its body | Add explicit authority/balance/amount assertions |
| CG-MV-003 | low | Move | `assert!` with a bare numeric error code | Use named error constants |
| CG-MV-004 | medium | Move | Hardcoded long hex address literals | Use arguments, config resources, or named addresses |
| CG-GN-001 | info | Generic | `TODO`/`FIXME`/`XXX` markers in contract code | Resolve before deployment or track in an issue |
| CG-GN-002 | high | Generic | `private_key`/`secret_key`/`mnemonic` assigned a string literal | Remove, rotate, and load secrets from env/key manager |

## Limitations

Honesty first: chain-guard matches **line and regex patterns**, it does not
parse Rust or Move.

- It cannot follow control flow, types, macros that generate code, or
  cross-file structure. CG-SC-001, for example, treats one authorization
  marker *anywhere* in a file as covering the whole file.
- Before pattern matching, comments and string/char literals are blanked
  (a lexer-lite pass, not a parser), so patterns inside them do not fire;
  rules that look *for* literals (CG-SC-006, CG-GN-002) scan
  comment-stripped text instead.
- CG-SC-006 deliberately checks address **literals** instead of trying to
  guess whether a `Bucket.take` call is guarded — that judgement needs real
  dataflow analysis.
- Findings are leads for a human reviewer, not verdicts. A clean scan does
  **not** mean a contract is safe, and chain-guard is **not** a substitute
  for a professional security audit.

## Project structure

```
chain-guard/
├── pyproject.toml
├── src/chain_guard/
│   ├── __init__.py     # version
│   ├── __main__.py     # python -m chain_guard
│   ├── cli.py          # argparse CLI and exit codes
│   ├── model.py        # Finding dataclass, severity ranks
│   ├── rules.py        # rule registry: metadata + matchers
│   ├── scanner.py      # file walking, deterministic ordering
│   └── report.py       # text and JSON renderers
├── examples/           # intentionally vulnerable + clean samples
└── tests/              # stdlib unittest suite
```

## Roadmap

- [ ] Suppression comments (`// chain-guard: ignore CG-SC-002`)
- [ ] SARIF output for GitHub code scanning
- [ ] More rules: unchecked `Decimal` division, Move `public(friend)` misuse
- [ ] Optional real parsing via tree-sitter for fewer false positives

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). The
short version: rules are data + a matcher function in `rules.py`, every rule
needs a positive and a negative test, and the suite must stay green with
zero new dependencies.

## License

[MIT](LICENSE) © DevJosueflores
