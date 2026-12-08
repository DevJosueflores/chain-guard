"""Filesystem walking and rule application."""

from __future__ import annotations

import fnmatch
from pathlib import Path
from typing import Iterable, List, Sequence

from chain_guard.model import Finding
from chain_guard.rules import FileContext, rules_for

EXTENSION_LANGUAGES = {".rs": "scrypto", ".move": "move"}
SKIP_DIRS = {".git", ".hg", "__pycache__", "target", "node_modules", "build"}


def iter_source_files(root: Path, excludes: Sequence[str] = ()) -> Iterable[Path]:
    """Yield scannable source files under ``root`` in deterministic order."""
    candidates: List[Path] = []
    if root.is_file():
        candidates = [root]
    elif root.is_dir():
        for path in root.rglob("*"):
            # Skip noise directories *below* the scan root only: the root's
            # own name (or an ancestor's) must not disqualify every file,
            # e.g. `chain-guard scan build/` should still scan.
            if any(part in SKIP_DIRS for part in path.relative_to(root).parts[:-1]):
                continue
            if path.is_file():
                candidates.append(path)
    for path in sorted(candidates):
        if path.suffix not in EXTENSION_LANGUAGES:
            continue
        if any(fnmatch.fnmatch(str(path), glob) or fnmatch.fnmatch(path.name, glob)
               for glob in excludes):
            continue
        yield path


def scan_file(
    path: Path,
    display_path: str | None = None,
    scan_root: Path | None = None,
) -> List[Finding]:
    language = EXTENSION_LANGUAGES[path.suffix]
    text = path.read_text(encoding="utf-8", errors="replace")
    relative_path: Path | None = None
    if scan_root is not None:
        try:
            relative_path = path.relative_to(scan_root)
        except ValueError:
            relative_path = Path(path.name)
    ctx = FileContext(
        path=path,
        display_path=display_path or str(path),
        language=language,
        text=text,
        lines=text.splitlines(),
        relative_path=relative_path,
    )
    findings: List[Finding] = []
    for rule in rules_for(language):
        for line_no, _excerpt in rule.matcher(ctx):
            findings.append(
                Finding(
                    rule_id=rule.id,
                    severity=rule.severity,
                    path=ctx.display_path,
                    line=line_no,
                    message=f"{rule.title}: {rule.message}",
                    suggestion=rule.suggestion,
                )
            )
    return findings


def scan_path(root: str | Path, excludes: Sequence[str] = ()) -> List[Finding]:
    """Scan a file or directory; results sorted by (path, line, rule_id).

    Raises FileNotFoundError for a path that does not exist and ValueError
    for a single file whose extension chain-guard cannot scan, so a typo'd
    path can never masquerade as a clean scan.
    """
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"path does not exist: {root}")
    if root.is_file() and root.suffix not in EXTENSION_LANGUAGES:
        raise ValueError(
            f"unsupported file type {root.suffix or '(none)'!r}: "
            "expected a .rs or .move file, or a directory"
        )
    findings: List[Finding] = []
    base = root if root.is_dir() else root.parent
    for path in iter_source_files(root, excludes):
        try:
            display = str(path.relative_to(base.parent)) if root.is_dir() else path.name
        except ValueError:
            display = str(path)
        findings.extend(scan_file(path, display_path=display, scan_root=base))
    findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return findings
