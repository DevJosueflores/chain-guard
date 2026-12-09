# Changelog

All notable changes to chain-guard are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-09

First stable release. The 0.1.0 fixes are promoted to a stable release:
comment/string false positives removed, test-directory skip fixed relative
to the scan root, invalid scan paths now fail loudly, and the version has a
single source of truth in `pyproject.toml`.

### Changed

- `__version__` is now derived from package metadata (single source of
  truth in `pyproject.toml`, with a source-tree fallback), so a release
  bump can no longer drift between the two places.

### Fixed

- Scanning a nonexistent path (or a single file with an unsupported
  extension) now exits with code 2 and an error message instead of
  silently reporting "no findings" — a typo'd path can no longer pass CI.
- Directory skipping (`target/`, `build/`, …) now applies only below the
  scan root, so scanning a directory that is itself named `build` (or
  lives under one) no longer skips every file.
- CG-GN-002 now catches secrets assigned with a type annotation
  (`let secret_key: String = "..."`, `const mnemonic: &str = "..."`).
- Text output no longer starts with a stray blank line.
- Pattern rules no longer fire inside comments or string/char literals:
  a small offset-preserving sanitizer blanks `//`/`/* */` comments
  (nested in Rust), `"..."` strings, Rust raw strings (`r#"..."#`) and
  char literals before matching, so e.g. a trailing `// never use
  .unwrap()` comment or a string mentioning `unsafe` stays silent.
  Literal-seeking rules (CG-SC-006, CG-GN-002) scan comment-stripped
  text instead, keeping their behavior. Regression tests included.
- CG-SC-003's test-directory skip now keys off the path relative to the
  scan root: scanning a project that lives under a `tests/` ancestor no
  longer disables panic checks for the whole project.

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
