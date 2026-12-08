"""Security rules for chain-guard.

Rules are data plus a matcher function, so adding a rule means appending one
``Rule`` entry to ``RULES`` (see CONTRIBUTING.md). Every matcher receives a
:class:`FileContext` and yields ``(line_number, excerpt)`` hits; the scanner
turns hits into :class:`~chain_guard.model.Finding` objects using the rule's
metadata, which keeps messages and fix suggestions in exactly one place.

All matchers are deliberately simple line/regex heuristics — chain-guard is a
linter, not a parser. Each rule's docstring states what it can and cannot see.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Iterator, List, Tuple

Hit = Tuple[int, str]  # (1-based line number, source excerpt)


@dataclass(frozen=True)
class FileContext:
    """Everything a matcher needs about one source file."""

    path: Path
    display_path: str
    language: str  # "scrypto" | "move"
    text: str
    lines: List[str]

    def code_lines(self) -> Iterator[Tuple[int, str]]:
        """Yield (line_no, line) skipping full-line ``//`` comments."""
        for idx, raw in enumerate(self.lines, start=1):
            if raw.lstrip().startswith("//"):
                continue
            yield idx, raw

    def line_at(self, offset: int) -> int:
        """1-based line number for a character offset into ``text``."""
        return self.text.count("\n", 0, offset) + 1


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    language: str  # "scrypto" | "move" | "generic"
    title: str
    message: str
    suggestion: str
    matcher: Callable[[FileContext], Iterable[Hit]]


# --------------------------------------------------------------------------
# Scrypto / Rust rules
# --------------------------------------------------------------------------

_AUTH_PATTERNS = ("enable_method_auth", "authorize", "AccessRule", "require(")
_PUB_FN_RE = re.compile(r"\bpub\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)")


def _sc_no_auth(ctx: FileContext) -> Iterable[Hit]:
    """CG-SC-001: public methods with no authorization mechanism in the file.

    Heuristic: if none of the common Scrypto authorization markers appears
    anywhere in the file, every ``pub fn`` is flagged. A blueprint that splits
    authorization across files can false-positive; one marker anywhere in the
    file silences the rule for the whole file.
    """
    if any(marker in ctx.text for marker in _AUTH_PATTERNS):
        return
    in_test = False
    for idx, raw in enumerate(ctx.lines, start=1):
        if "#[cfg(test)]" in raw:
            in_test = True
        if in_test or raw.lstrip().startswith("//"):
            continue
        m = _PUB_FN_RE.search(raw)
        if m:
            yield idx, m.group(0)


def _line_pattern(pattern: str) -> Callable[[FileContext], Iterable[Hit]]:
    rx = re.compile(pattern)

    def matcher(ctx: FileContext) -> Iterable[Hit]:
        for idx, raw in ctx.code_lines():
            if rx.search(raw):
                yield idx, raw.strip()

    return matcher


def _sc_panic(ctx: FileContext) -> Iterable[Hit]:
    """CG-SC-003: ``panic!`` outside tests.

    Skips files under a ``tests/`` directory and any code after a
    ``#[cfg(test)]`` attribute in the same file.
    """
    if "tests" in ctx.path.parts:
        return
    in_test = False
    for idx, raw in enumerate(ctx.lines, start=1):
        if "#[cfg(test)]" in raw:
            in_test = True
        if in_test or raw.lstrip().startswith("//"):
            continue
        if "panic!(" in raw:
            yield idx, raw.strip()


_RADIX_ADDRESS_RE = re.compile(
    r'"(?:account|resource|component|package)_[a-z0-9]{20,}"'  # bech32m-style literal
    r'|from_hex\(\s*"[0-9a-fA-F]{40,}"\s*\)'  # raw hex decoded into an address
)


def _sc_hardcoded_address(ctx: FileContext) -> Iterable[Hit]:
    """CG-SC-006: hardcoded Radix address literals.

    Chosen over a "take without guard" heuristic: whether a ``Bucket.take``
    call is guarded depends on control flow a line-based linter cannot see
    reliably, while address literals embedded in source are unambiguous.
    """
    for idx, raw in ctx.code_lines():
        if _RADIX_ADDRESS_RE.search(raw):
            yield idx, raw.strip()


# --------------------------------------------------------------------------
# Move rules
# --------------------------------------------------------------------------

_ENTRY_FUN_RE = re.compile(r"\bentry\s+fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\((.*?)\)", re.S)
_ASSET_VERBS = ("transfer", "withdraw", "deposit", "mint", "burn")
_PUB_FUN_RE = re.compile(r"\bpublic\s+(?:entry\s+)?fun\s+([A-Za-z_][A-Za-z0-9_]*)")


def _mv_entry_no_signer(ctx: FileContext) -> Iterable[Hit]:
    """CG-MV-001: ``entry fun`` without a ``&signer`` parameter."""
    for m in _ENTRY_FUN_RE.finditer(ctx.text):
        if "&signer" not in m.group(2):
            yield ctx.line_at(m.start()), m.group(0).split("(")[0].strip()


def _function_body(text: str, start: int) -> str:
    """Naive brace-matched body starting the search at offset ``start``."""
    open_idx = text.find("{", start)
    if open_idx == -1:
        return ""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx : i + 1]
    return text[open_idx:]


def _mv_asset_no_assert(ctx: FileContext) -> Iterable[Hit]:
    """CG-MV-002: public asset-moving function with no ``assert!`` in its body.

    The body is extracted with naive brace counting, so braces inside string
    literals or comments can confuse the boundary; the check itself is only
    "does the body mention assert! at all".
    """
    for m in _PUB_FUN_RE.finditer(ctx.text):
        name = m.group(1)
        if not any(verb in name.lower() for verb in _ASSET_VERBS):
            continue
        if "assert!" not in _function_body(ctx.text, m.end()):
            yield ctx.line_at(m.start()), m.group(0)


_MOVE_ADDRESS_RE = re.compile(r"@0x[0-9a-fA-F]{6,}|\b0x[0-9a-fA-F]{32,}\b")


def _mv_hardcoded_address(ctx: FileContext) -> Iterable[Hit]:
    """CG-MV-004: long hardcoded hex address literals in Move code."""
    for idx, raw in ctx.code_lines():
        if _MOVE_ADDRESS_RE.search(raw):
            yield idx, raw.strip()


# --------------------------------------------------------------------------
# Generic rules
# --------------------------------------------------------------------------

_SECRET_RE = re.compile(
    r'\b(private_key|secret_key|mnemonic)\b\s*[:=]\s*"[^"]+"', re.IGNORECASE
)


def _gn_secret(ctx: FileContext) -> Iterable[Hit]:
    for idx, raw in ctx.code_lines():
        if _SECRET_RE.search(raw):
            yield idx, raw.strip()


_TODO_RE = re.compile(r"\b(?:TODO|FIXME|XXX)\b")


def _gn_todo(ctx: FileContext) -> Iterable[Hit]:
    """CG-GN-001: markers live in comments, so this scans ALL lines,
    including the full-line comments other rules skip."""
    for idx, raw in enumerate(ctx.lines, start=1):
        if _TODO_RE.search(raw):
            yield idx, raw.strip()


# --------------------------------------------------------------------------
# Rule registry
# --------------------------------------------------------------------------

RULES: Tuple[Rule, ...] = (
    Rule(
        id="CG-SC-001",
        severity="high",
        language="scrypto",
        title="Public method without any authorization mechanism",
        message=(
            "Public blueprint method in a file with no authorization mechanism "
            "(no enable_method_auth!, authorize, AccessRule or require): anyone "
            "can call this method, including privileged operations."
        ),
        suggestion=(
            "Protect the method with enable_method_auth! / AccessRule, or gate it "
            "with an explicit require() on a proof/badge before doing privileged work."
        ),
        matcher=_sc_no_auth,
    ),
    Rule(
        id="CG-SC-002",
        severity="medium",
        language="scrypto",
        title="unwrap() can panic",
        message=(
            ".unwrap() panics on None/Err; in a transaction that aborts the whole "
            "call and can be triggered by callers to grief or break flows."
        ),
        suggestion=(
            "Handle the error explicitly: use expect() with a contract error, "
            "propagate a typed error, or validate inputs before unwrapping."
        ),
        matcher=_line_pattern(r"\.unwrap\(\)"),
    ),
    Rule(
        id="CG-SC-003",
        severity="low",
        language="scrypto",
        title="panic! in contract code",
        message=(
            "panic! aborts the transaction with an opaque error and gives callers "
            "no structured way to handle the failure."
        ),
        suggestion=(
            "Return a typed application error instead of panicking; reserve "
            "panic! for truly unreachable states."
        ),
        matcher=_sc_panic,
    ),
    Rule(
        id="CG-SC-004",
        severity="high",
        language="scrypto",
        title="unsafe block in contract code",
        message=(
            "unsafe Rust bypasses the compiler checks Scrypto relies on; memory "
            "or aliasing bugs here can corrupt component state."
        ),
        suggestion=(
            "Remove the unsafe block and use safe Scrypto APIs; if it is truly "
            "unavoidable, isolate it, document the invariant, and audit it."
        ),
        matcher=_line_pattern(r"\bunsafe\b"),
    ),
    Rule(
        id="CG-SC-005",
        severity="medium",
        language="scrypto",
        title="Floating point in contract code",
        message=(
            "f32/f64 arithmetic is non-deterministic across platforms and loses "
            "precision on token amounts."
        ),
        suggestion="Use scrypto's Decimal (or PreciseDecimal) for all amounts and prices.",
        matcher=_line_pattern(r"\b(?:f32|f64)\b"),
    ),
    Rule(
        id="CG-SC-006",
        severity="medium",
        language="scrypto",
        title="Hardcoded Radix address literal",
        message=(
            "A hardcoded component/resource/account address in source breaks on "
            "other networks (Stokenet vs Mainnet) and cannot be rotated."
        ),
        suggestion=(
            "Pass addresses as method arguments, store them in component state "
            "set at instantiation, or load them from configuration per network."
        ),
        matcher=_sc_hardcoded_address,
    ),
    Rule(
        id="CG-MV-001",
        severity="high",
        language="move",
        title="entry fun without &signer",
        message=(
            "An entry function with no &signer parameter performs state changes "
            "without knowing who the caller is: anyone can invoke it as anyone."
        ),
        suggestion=(
            "Take the caller as the first parameter (account: &signer) and check "
            "signer::address_of(account) against the expected authority."
        ),
        matcher=_mv_entry_no_signer,
    ),
    Rule(
        id="CG-MV-002",
        severity="medium",
        language="move",
        title="Asset-moving public function without assertions",
        message=(
            "A public function that moves assets (transfer/withdraw/deposit/mint/"
            "burn in its name) contains no assert! at all: no balance, ownership "
            "or authorization check is visible in the function."
        ),
        suggestion=(
            "Add explicit assert! checks for caller authority, balances and "
            "amounts before moving any assets, with named error constants."
        ),
        matcher=_mv_asset_no_assert,
    ),
    Rule(
        id="CG-MV-003",
        severity="low",
        language="move",
        title="assert! with bare numeric error code",
        message=(
            "A bare numeric literal as an assert! error code is unreadable in "
            "failures and collides easily with other codes."
        ),
        suggestion=(
            "Define a named constant (const E_NOT_AUTHORIZED: u64 = 1;) and use "
            "it in the assert!."
        ),
        matcher=_line_pattern(r"assert!\([^;]*,\s*\d+\s*\)"),
    ),
    Rule(
        id="CG-MV-004",
        severity="medium",
        language="move",
        title="Hardcoded address literal",
        message=(
            "A long hardcoded address literal in code is network-specific, "
            "unrotatable, and a common source of funds sent to the wrong account."
        ),
        suggestion=(
            "Pass addresses as arguments, read them from a config resource, or "
            "use named addresses declared in Move.toml per network."
        ),
        matcher=_mv_hardcoded_address,
    ),
    Rule(
        id="CG-GN-001",
        severity="info",
        language="generic",
        title="TODO/FIXME marker left in contract code",
        message=(
            "An unfinished-work marker (TODO/FIXME/XXX) shipped in contract code "
            "often marks a check or feature that was never completed."
        ),
        suggestion="Resolve the marker before deployment, or track it in an issue and remove it.",
        matcher=_gn_todo,
    ),
    Rule(
        id="CG-GN-002",
        severity="high",
        language="generic",
        title="Secret material assigned in source code",
        message=(
            "A variable named like a private key / secret / mnemonic is assigned "
            "a string literal: secrets in source leak with the repo and cannot "
            "be rotated safely."
        ),
        suggestion=(
            "Remove the secret from source immediately, rotate it, and load "
            "secrets from environment or a key manager at runtime."
        ),
        matcher=_gn_secret,
    ),
)

RULES_BY_ID = {rule.id: rule for rule in RULES}


def rules_for(language: str) -> List[Rule]:
    """Rules that apply to a file language: its own rules plus generic ones."""
    return [r for r in RULES if r.language in (language, "generic")]
