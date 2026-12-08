"""Text and JSON rendering of findings."""

from __future__ import annotations

import json
from collections import Counter
from typing import Dict, List

from chain_guard import __version__
from chain_guard.model import SEVERITY_ORDER, Finding


def summarize(findings: List[Finding]) -> Dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {sev: counts.get(sev, 0) for sev in SEVERITY_ORDER}


def render_json(findings: List[Finding]) -> str:
    payload = {
        "tool": "chain-guard",
        "version": __version__,
        "findings": [f.to_dict() for f in findings],
        "summary": summarize(findings),
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_text(findings: List[Finding]) -> str:
    if not findings:
        return "chain-guard: no findings. Your contracts look clean to a heuristic linter.\n"
    lines: List[str] = []
    current_path = None
    for f in findings:
        if f.path != current_path:
            if current_path is not None:
                lines.append("")
            current_path = f.path
            lines.append(current_path)
        lines.append(f"  line {f.line:<5} [{f.severity.upper():<6}] {f.rule_id}  {f.message}")
        lines.append(f"           fix: {f.suggestion}")
    summary = summarize(findings)
    parts = ", ".join(f"{summary[s]} {s}" for s in SEVERITY_ORDER if summary[s])
    lines.append("")
    lines.append(f"Summary: {len(findings)} finding(s): {parts}")
    return "\n".join(lines) + "\n"
