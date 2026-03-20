"""
CLI entrypoint: run pipeline only, or run pipeline + TAXII server.
Usage from project root:
  python -m src.cli collect [--export path]
  python -m src.cli serve [--port 5000]
  python -m src.cli run [--export path] [--serve] [--port 5000]
"""
import argparse
import json
import logging
import sys
from pathlib import Path

# Project root
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv
load_dotenv(ROOT / ".env")

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
log = logging.getLogger("cli")


def cmd_collect(args):
    """Run collectors -> dedup -> STIX and optionally export bundle."""
    import yaml
    from src.pipeline.collector import run_collectors
    from src.pipeline.deduplication import deduplicate
    from src.pipeline.stix_engine import build_stix_bundle

    config_path = ROOT / "config" / "config.yaml"
    config = {}
    if config_path.exists():
        with open(config_path) as f:
            config = yaml.safe_load(f) or {}

    records = run_collectors(config)
    if not records:
        log.warning("No records collected.")
        return 0
    dedup_cfg = config.get("deduplication", {}).get("confidence", {})
    deduped = deduplicate(
        records,
        per_source_points=dedup_cfg.get("per_source", 25),
        recency_days=dedup_cfg.get("recency_days", 30),
        recency_bonus=dedup_cfg.get("recency_bonus", 10),
    )
    stix_cfg = config.get("stix", {})
    objs = build_stix_bundle(
        deduped,
        identity_name=stix_cfg.get("identity_name", "Threat Intel Pipeline"),
        identity_description=stix_cfg.get("identity_description", ""),
        valid_until_days=stix_cfg.get("indicator_valid_until_days"),
    )
    log.info("Pipeline produced %d STIX objects", len(objs))

    out = getattr(args, "export", None)
    if out:
        out = Path(out)
        out.parent.mkdir(parents=True, exist_ok=True)
        bundle = {"type": "bundle", "id": "bundle--pipeline", "objects": [o.serialize() for o in objs]}
        with open(out, "w") as f:
            json.dump(bundle, f, indent=2)
        log.info("Exported bundle to %s", out)
    return 0


def cmd_serve(args):
    """Start TAXII server. Expects data/stix_bundle.json or --data path."""
    data_path = Path(getattr(args, "data", None) or ROOT / "data" / "stix_bundle.json")
    if not data_path.exists():
        log.error("Bundle file not found: %s. Run 'collect --export %s' first.", data_path, data_path)
        return 1
    port = getattr(args, "port", 5000)
    config_path = ROOT / "config" / "taxii_config.json"
    if not config_path.exists():
        log.error("Config not found: %s", config_path)
        return 1
    config_data = json.loads(config_path.read_text())
    config_data["backend"]["filename"] = str(data_path.resolve())
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as tf:
        json.dump(config_data, tf, indent=2)
        temp_config = tf.name
    try:
        from medallion import create_app
        app = create_app(config_path=temp_config)
        log.info("TAXII server on http://0.0.0.0:%s", port)
        app.run(host="0.0.0.0", port=port, debug=False)
    finally:
        import os
        os.unlink(temp_config)
    return 0


def cmd_run(args):
    """Run pipeline then (optionally) start TAXII server."""
    export_path = getattr(args, "export", None) or ROOT / "data" / "stix_bundle.json"
    export_path = Path(export_path)
    export_path.parent.mkdir(parents=True, exist_ok=True)
    # Run collect with export
    args_export = argparse.Namespace(export=export_path)
    if cmd_collect(args_export) != 0:
        return 1
    if getattr(args, "serve", False):
        args_serve = argparse.Namespace(data=export_path, port=getattr(args, "port", 5000))
        return cmd_serve(args_serve)
    return 0


def main():
    ap = argparse.ArgumentParser(prog="python -m src.cli", description="Threat Intel Pipeline CLI")
    sub = ap.add_subparsers(dest="command", required=True)

    c = sub.add_parser("collect", help="Run collectors, dedup, build STIX")
    c.add_argument("--export", type=Path, help="Write STIX bundle JSON here")
    c.set_defaults(func=cmd_collect)

    s = sub.add_parser("serve", help="Start TAXII server")
    s.add_argument("--data", type=Path, help="Path to stix_bundle.json (default: data/stix_bundle.json)")
    s.add_argument("--port", type=int, default=5000)
    s.set_defaults(func=cmd_serve)

    r = sub.add_parser("run", help="Run pipeline then optionally serve")
    r.add_argument("--export", type=Path, default=ROOT / "data" / "stix_bundle.json", help="Bundle output path")
    r.add_argument("--serve", action="store_true", help="Start TAXII after pipeline")
    r.add_argument("--port", type=int, default=5000)
    r.set_defaults(func=cmd_run)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
