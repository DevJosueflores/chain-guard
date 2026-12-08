---
name: Bug report
about: Something chain-guard got wrong — a crash, a wrong finding, or a missed one
title: "[bug] "
labels: bug
assignees: ""
---

## What happened

<!-- Describe the problem in one or two sentences. -->

## Language

- [ ] Scrypto (Rust, `.rs`)
- [ ] Move (`.move`)
- [ ] Generic / CLI behaviour

## Minimal code sample

<!-- The smallest snippet that reproduces the problem. Please strip any real
     secrets or production addresses before pasting. -->

```rust
// or ```move
```

## What chain-guard reported

<!-- Paste the finding (rule id, severity, line), or note that nothing was
     reported. -->

```
$ chain-guard scan <path>
```

## What you expected

<!-- The finding you expected (rule id / severity), or that no finding
     should have been reported, and why. -->

## Environment

- chain-guard version (`chain-guard --version`):
- Python version:
- OS:
