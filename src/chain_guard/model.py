"""Core data model for chain-guard findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass

# Ordered from most to least severe. The numeric rank drives --fail-on.
SEVERITY_ORDER = ("high", "medium", "low", "info")
SEVERITY_RANK = {name: len(SEVERITY_ORDER) - idx for idx, name in enumerate(SEVERITY_ORDER)}


@dataclass(frozen=True)
class Finding:
    """A single rule hit in a source file."""

    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    suggestion: str

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity: {self.severity!r}")
        if self.line < 1:
            raise ValueError("line numbers are 1-based")

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    def to_dict(self) -> dict:
        return asdict(self)
