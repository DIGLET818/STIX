#!/usr/bin/env python3
"""
Diagnose why the Threat Collector returns 0 records.
Run from project root:  PYTHONPATH=. python scripts/check_sources.py

Shows for each source: key set? API reachable? record count or error.
"""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Load .env before any collector imports
from dotenv import load_dotenv
load_dotenv(ROOT / ".env")

def main():
    print("=" * 60)
    print("Threat Collector – source check")
    print("=" * 60)

    env_file = ROOT / ".env"
    if not env_file.exists():
        print("\n[!] No .env file found. Copy config/.env.example to .env and add your keys.")
    else:
        print(f"\n[OK] Found .env at {env_file}")

    abuse_key = os.getenv("ABUSE_CH_AUTH_KEY", "").strip()

    print("\n--- API keys (values hidden) ---")
    print(f"  ABUSE_CH_AUTH_KEY:   {'set (' + str(len(abuse_key)) + ' chars)' if abuse_key else 'NOT SET'}")

    print("\n--- Testing each source ---\n")

    # Spamhaus DROP
    print("1. Spamhaus DROP")
    try:
        from src.collectors.spamhaus_drop_adapter import SpamhausDropAdapter
        adapter = SpamhausDropAdapter()
        recs = adapter.fetch(limit=50)
        print(f"   -> OK: {len(recs)} records")
        if recs:
            print(f"      Example: {recs[0].value}")
    except Exception as e:
        print(f"   -> Error: {e}")

    # URLhaus
    print("\n2. Abuse.ch URLhaus")
    if not abuse_key:
        print("   -> Skipped: ABUSE_CH_AUTH_KEY not set. Get a key at https://auth.abuse.ch/")
    else:
        try:
            from src.collectors.urlhaus_adapter import URLhausAdapter
            adapter = URLhausAdapter(auth_key=abuse_key)
            recs = adapter.fetch(limit=10)
            print(f"   -> OK: {len(recs)} records")
            if recs:
                print(f"      Example: {recs[0].value[:60]}...")
        except Exception as e:
            print(f"   -> Error: {e}")

    # MalwareBazaar
    print("\n3. Abuse.ch MalwareBazaar")
    if not abuse_key:
        print("   -> Skipped: ABUSE_CH_AUTH_KEY not set (same key as URLhaus)")
    else:
        try:
            from src.collectors.malwarebazaar_adapter import MalwareBazaarAdapter
            adapter = MalwareBazaarAdapter(auth_key=abuse_key)
            recs = adapter.fetch(limit=10)
            print(f"   -> OK: {len(recs)} records")
            if recs:
                print(f"      Example: file SHA-256 = {recs[0].value[:40]}...")
        except Exception as e:
            print(f"   -> Error: {e}")

    print("\n" + "=" * 60)
    print("Summary: Set ABUSE_CH_AUTH_KEY for URLhaus/MalwareBazaar/ThreatFox. Spamhaus DROP, DShield, StopForumSpam, GreenSnow, Emerging Threats, FireHOL, OpenPhish, PhishDestroy, Blocklist.de, SSLBL, Binary Defense need no key.")
    print("=" * 60)


if __name__ == "__main__":
    main()
