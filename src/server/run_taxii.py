"""
Run the full pipeline (collect -> dedup -> STIX) and optionally start a TAXII server
with the resulting STIX data. For a standalone TAXII server with pre-loaded data,
we export a bundle and load it into medallion's memory backend.
"""
import json
import logging
import os
import sys
from pathlib import Path

# Ensure project root is on path
_project_root = Path(__file__).resolve().parent.parent.parent
if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

import yaml
from dotenv import load_dotenv

load_dotenv(_project_root / ".env")

from src.pipeline.collector import run_collectors
from src.pipeline.deduplication import deduplicate
from src.pipeline.stix_engine import build_stix_bundle, build_memory_store

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger(__name__)


def load_config():
    cfg_path = _project_root / "config" / "config.yaml"
    if not cfg_path.exists():
        return {}
    with open(cfg_path) as f:
        return yaml.safe_load(f) or {}


def run_pipeline_and_export_bundle(output_path: Path | None = None) -> list:
    """
    Run collect -> dedup -> STIX and return list of STIX objects.
    If output_path is set, also write a JSON bundle file for medallion to load.
    """
    config = load_config()
    dedup_cfg = config.get("deduplication", {}).get("confidence", {})
    records = run_collectors(config)
    if not records:
        logger.warning("No records collected; check API keys and source config.")
        return []
    deduped = deduplicate(
        records,
        per_source_points=dedup_cfg.get("per_source", 25),
        recency_days=dedup_cfg.get("recency_days", 30),
        recency_bonus=dedup_cfg.get("recency_bonus", 10),
    )
    objs = build_stix_bundle(
        deduped,
        identity_name=config.get("stix", {}).get("identity_name", "Threat Intel Pipeline"),
        identity_description=config.get("stix", {}).get("identity_description", ""),
        valid_until_days=config.get("stix", {}).get("indicator_valid_until_days"),
    )
    if output_path:
        # Serialize to JSON bundle (STIX bundle format)
        bundle = {"type": "bundle", "id": "bundle--pipeline-run", "objects": [o.serialize() for o in objs]}
        with open(output_path, "w") as f:
            json.dump(bundle, f, indent=2)
        logger.info("Wrote STIX bundle to %s", output_path)
    return objs


def main():
    import argparse
    p = argparse.ArgumentParser(description="Run pipeline and optionally start TAXII server")
    p.add_argument("--export", type=Path, help="Export STIX bundle to this JSON file")
    p.add_argument("--serve", action="store_true", help="After export, start medallion TAXII server")
    p.add_argument("--port", type=int, default=5000, help="TAXII server port (default 5000)")
    args = p.parse_args()

    out = args.export or _project_root / "data" / "stix_bundle.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    run_pipeline_and_export_bundle(output_path=out)

    if args.serve:
        taxii_config = _project_root / "config" / "taxii_config.json"
        if not taxii_config.exists():
            logger.error("config/taxii_config.json not found")
            sys.exit(1)
        # Medallion memory backend can load from file: set "filename" in config to out
        config_data = json.loads(taxii_config.read_text())
        config_data["backend"]["filename"] = str(out.resolve())
        import tempfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tf:
            json.dump(config_data, tf, indent=2)
            temp_config = tf.name
        try:
            import medallion
            from medallion import create_app
            app = create_app(config_path=temp_config)
            logger.info("Starting TAXII server on port %s", args.port)
            app.run(host="0.0.0.0", port=args.port, debug=False)
        finally:
            os.unlink(temp_config)


if __name__ == "__main__":
    main()
