# Changelog

All notable changes to chain-guard are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-07

### Added

- Initial release of the `chain-guard` CLI (`scan` command) with text and
  JSON output, `--fail-on` severity thresholds and `--exclude` globs.
- 12 heuristic rules: CG-SC-001…006 for Scrypto/Rust, CG-MV-001…004 for
  Move, and CG-GN-001…002 generic rules (secrets in source, TODO markers).
- Deterministic, sorted findings with per-severity summary and CI-friendly
  exit codes (0/1/2).
- Intentionally vulnerable and clean example contracts under `examples/`.
- stdlib-only unittest suite covering every rule, scanner determinism,
  JSON output shape and CLI exit codes.
