---
name: Feature request / new rule suggestion
about: Suggest a new rule, a language improvement, or another feature
title: "[feature] "
labels: enhancement
assignees: ""
---

## What are you proposing?

<!-- A new rule? Better detection for an existing rule? A CLI feature?
     Describe it in a few sentences. -->

## Language

- [ ] Scrypto (Rust, `.rs`)
- [ ] Move (`.move`)
- [ ] Generic / CLI

## Code sample

<!-- For a rule suggestion, show the risky pattern chain-guard should catch.
     Please strip any real secrets or production addresses before pasting. -->

```rust
// or ```move
```

## Expected finding

<!-- If this is a rule suggestion, describe what chain-guard should report:
     the risk it represents, and the severity you would expect
     (high / medium / low / info) and why. -->

## Why does it matter?

<!-- What goes wrong in production when this pattern ships? Links to docs,
     post-mortems or real contracts are very welcome. -->

## Additional context

<!-- Anything else: false-positive risks you foresee, related rules
     (e.g. CG-SC-001), prior art in other linters, etc. -->
