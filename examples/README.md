# Examples

- `vulnerable_scrypto.rs` and `vulnerable_move.move` are **intentionally
  vulnerable** sample contracts. They exist so you can see chain-guard's
  findings and so the test-suite has realistic material. **Never deploy code
  like this.**
- `clean_scrypto.rs` follows the practices chain-guard checks for and is
  expected to produce **zero** findings.

Try it:

```console
$ chain-guard scan examples/
```
