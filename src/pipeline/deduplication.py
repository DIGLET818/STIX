"""
Deduplicate normalized records by observable key and assign confidence score.
"""
import logging
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from typing import List

from src.models import NormalizedRecord, DeduplicatedRecord

logger = logging.getLogger(__name__)


def _canonical_key(rec: NormalizedRecord) -> str:
    """Produce a unique key for grouping (type + normalized value)."""
    if rec.type in ("domain-name", "url", "email-addr"):
        return f"{rec.type}|{rec.value.lower().strip()}"
    return f"{rec.type}|{rec.value.strip()}"


def _parse_iso(s: str) -> datetime | None:
    try:
        if s.endswith("Z"):
            s = s.replace("Z", "+00:00")
        return datetime.fromisoformat(s.replace(" ", "T"))
    except Exception:
        return None


def deduplicate(
    records: List[NormalizedRecord],
    per_source_points: int = 25,
    recency_days: int = 30,
    recency_bonus: int = 10,
) -> List[DeduplicatedRecord]:
    """
    Merge records by (type, canonical value). Compute confidence 0–100.
    """
    groups: dict[str, List[NormalizedRecord]] = defaultdict(list)
    for r in records:
        key = _canonical_key(r)
        groups[key].append(r)

    result: List[DeduplicatedRecord] = []
    now = datetime.now(timezone.utc)
    recency_cutoff = now - timedelta(days=recency_days)

    for key, group in groups.items():
        obs_type = group[0].type
        value = group[0].value
        if obs_type in ("domain-name", "url", "email-addr"):
            value = value.lower().strip()
        else:
            value = value.strip()

        sources = list({r.source for r in group})
        first_seen = min(
            (_parse_iso(r.first_seen) or now for r in group),
            default=now,
        ).isoformat()
        last_seen = max(
            (_parse_iso(r.last_seen) or now for r in group),
            default=now,
        ).isoformat()
        tags = list({t for r in group for t in (r.tags or []) if t})
        descriptions = [r.description for r in group if r.description]
        description = " | ".join(descriptions[:3]) if descriptions else None
        if description and len(description) > 500:
            description = description[:497] + "..."

        # Confidence: per source + recency bonus
        confidence = min(100.0, len(sources) * per_source_points)
        last_dt = _parse_iso(last_seen)
        if last_dt and last_dt >= recency_cutoff:
            confidence = min(100.0, confidence + recency_bonus)

        raw_refs = [{"source": r.source, "source_id": r.source_id} for r in group]

        result.append(
            DeduplicatedRecord(
                type=obs_type,
                value=value,
                sources=sources,
                first_seen=first_seen,
                last_seen=last_seen,
                tags=tags,
                description=description,
                confidence=round(confidence, 1),
                merged_count=len(group),
                raw_refs=raw_refs,
            )
        )

    logger.info("Deduplication: %d raw -> %d unique observables", len(records), len(result))
    return result
