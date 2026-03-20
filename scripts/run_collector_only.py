#!/usr/bin/env python3
"""
Run only the Threat Collector and print (or save) normalized records.
Use this to build/test the collector first, before dedup or STIX.

  From project root:  PYTHONPATH=. python scripts/run_collector_only.py
  Optional:           PYTHONPATH=. python scripts/run_collector_only.py --out raw_records.json
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
load_dotenv(ROOT / ".env")

from src.pipeline.collector import run_collectors


def main():
    import argparse
    p = argparse.ArgumentParser(description="Run Threat Collector only (no dedup/STIX/TAXII)")
    p.add_argument("--out", type=Path, help="Write normalized records as JSON to this file")
    p.add_argument("--limit", type=int, default=5, help="Max records to print (0 = all)")
    args = p.parse_args()

    records = run_collectors()
    print(f"Collected {len(records)} normalized records")

    if args.out:
        data = [
            {
                "type": r.type,
                "value": r.value,
                "source": r.source,
                "source_id": r.source_id,
                "first_seen": r.first_seen,
                "last_seen": r.last_seen,
                "tags": r.tags,
                "description": r.description,
            }
            for r in records
        ]
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out, "w") as f:
            json.dump(data, f, indent=2)
        print(f"Wrote {len(data)} records to {args.out}")

    n = len(records) if args.limit == 0 else min(args.limit, len(records))
    for i, r in enumerate(records[:n]):
        print(f"  [{i+1}] {r.type} | {r.value[:60]}... | source={r.source}" if len(r.value) > 60 else f"  [{i+1}] {r.type} | {r.value} | source={r.source}")


if __name__ == "__main__":
    main()
