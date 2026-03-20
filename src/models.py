"""
Normalized record schema used between Collector, Deduplication, and STIX engine.
"""
from dataclasses import dataclass, field
from typing import Any, Optional

# Observable types aligned with STIX 2.1 cyber observables
OBSERVABLE_TYPES = (
    "ipv4-addr",
    "ipv6-addr",
    "domain-name",
    "url",
    "file",
    "email-addr",
)


@dataclass
class NormalizedRecord:
    """Single record from a source before deduplication."""
    type: str  # one of OBSERVABLE_TYPES
    value: str
    source: str  # e.g. "urlhaus" | "malwarebazaar" | "threatfox" | ...
    source_id: str
    first_seen: str
    last_seen: str
    tags: list[str] = field(default_factory=list)
    description: Optional[str] = None
    raw: dict = field(default_factory=dict)

    def __post_init__(self):
        self.type = self.type.lower().strip()
        if self.type not in OBSERVABLE_TYPES:
            raise ValueError(f"type must be one of {OBSERVABLE_TYPES}")
        if self.description is not None and not isinstance(self.description, str):
            self.description = str(self.description)


@dataclass
class DeduplicatedRecord:
    """One record after deduplication with confidence."""
    type: str
    value: str
    sources: list[str]
    first_seen: str
    last_seen: str
    tags: list[str]
    description: Optional[str]
    confidence: float  # 0-100
    merged_count: int
    raw_refs: list[dict] = field(default_factory=list)  # optional refs to source IDs
