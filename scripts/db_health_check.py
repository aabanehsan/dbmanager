#!/usr/bin/env python3
"""
db_health_check.py — Automated database health monitoring script
Checks connectivity, size, slow queries, and security posture
Usage: python3 db_health_check.py [--site-id SITE_ID] [--alert-on-failure]
"""

import argparse
import json
import sys
import time
import requests
from datetime import datetime

API_BASE = "http://localhost:5001/api"

RED    = "\033[0;31m"
GREEN  = "\033[0;32m"
YELLOW = "\033[1;33m"
CYAN   = "\033[0;36m"
NC     = "\033[0m"

def log(msg):     print(f"{CYAN}[{datetime.now().strftime('%H:%M:%S')}]{NC} {msg}")
def success(msg): print(f"{GREEN}[✓]{NC} {msg}")
def warn(msg):    print(f"{YELLOW}[!]{NC} {msg}")
def error(msg):   print(f"{RED}[✗]{NC} {msg}")

def get_databases(site_id=None):
    params = {}
    if site_id:
        params["site_id"] = site_id
    try:
        resp = requests.get(f"{API_BASE}/databases/", params=params, timeout=8)
        return resp.json()
    except Exception as e:
        error(f"Failed to fetch databases: {e}")
        return []

def test_connection(db_id):
    try:
        resp = requests.post(f"{API_BASE}/databases/{db_id}/test", timeout=10)
        return resp.json()
    except Exception as e:
        return {"status": "error", "error": str(e)}

def check_database(db):
    results = {
        "id": db["id"],
        "name": db["name"],
        "type": db["type"],
        "site_id": db.get("site_id"),
        "checks": [],
        "passed": 0,
        "failed": 0,
        "warnings": 0,
    }

    # Connection test
    log(f"  Testing connection to {db['name']} ({db['type']})...")
    conn = test_connection(db["id"])
    if conn.get("status") == "connected":
        results["checks"].append({
            "name": "Connection",
            "status": "passed",
            "detail": f"Connected — latency {conn.get('latency_ms', '?')}ms"
        })
        results["passed"] += 1
        success(f"  Connection OK — {conn.get('latency_ms', '?')}ms")
    else:
        results["checks"].append({
            "name": "Connection",
            "status": "failed",
            "detail": conn.get("error", "Connection failed")
        })
        results["failed"] += 1
        error(f"  Connection FAILED — {conn.get('error', 'unknown error')}")

    # SSL check
    if not db.get("ssl_enabled", False):
        results["checks"].append({
            "name": "SSL/TLS",
            "status": "warning",
            "detail": "SSL not enabled — data in transit is unencrypted"
        })
        results["warnings"] += 1
        warn("  SSL not enabled")
    else:
        results["checks"].append({"name": "SSL/TLS", "status": "passed", "detail": "SSL enabled"})
        results["passed"] += 1
        success("  SSL enabled")

    # Backup check
    last_backup = db.get("last_backup")
    if not last_backup:
        results["checks"].append({
            "name": "Backup",
            "status": "warning",
            "detail": "No backup on record"
        })
        results["warnings"] += 1
        warn("  No backup recorded")
    else:
        results["checks"].append({
            "name": "Backup",
            "status": "passed",
            "detail": f"Last backup: {last_backup}"
        })
        results["passed"] += 1
        success(f"  Last backup: {last_backup}")

    # Size check
    size_mb = db.get("size_mb", 0)
    if size_mb > 10000:
        results["checks"].append({
            "name": "Size",
            "status": "warning",
            "detail": f"Database size {size_mb}MB — consider archiving old data"
        })
        results["warnings"] += 1
        warn(f"  Large database: {size_mb}MB")
    else:
        results["checks"].append({
            "name": "Size",
            "status": "passed",
            "detail": f"{size_mb}MB"
        })
        results["passed"] += 1

    return results

def main():
    parser = argparse.ArgumentParser(description="Database health check tool")
    parser.add_argument("--site-id", help="Filter by site ID")
    parser.add_argument("--alert-on-failure", action="store_true",
                        help="Exit with code 1 if any DB fails")
    parser.add_argument("--output", help="Save results to JSON file")
    args = parser.parse_args()

    print("\n" + "═" * 50)
    print("  DB HEALTH CHECK — DBManager")
    print("═" * 50)

    databases = get_databases(args.site_id)
    if not databases:
        warn("No databases found.")
        sys.exit(0)

    log(f"Checking {len(databases)} database(s)...")
    all_results = []
    total_failed = 0

    for db in databases:
        print(f"\n── {db['name']} ({db['type'].upper()}) ──")
        result = check_database(db)
        all_results.append(result)
        total_failed += result["failed"]

    # Summary
    print("\n" + "═" * 50)
    print("  SUMMARY")
    print("═" * 50)
    for r in all_results:
        status = "✓" if r["failed"] == 0 else "✗"
        color = GREEN if r["failed"] == 0 else RED
        print(f"  {color}{status}{NC} {r['name']} — "
              f"{r['passed']} passed, {r['failed']} failed, {r['warnings']} warnings")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({
                "timestamp": datetime.utcnow().isoformat(),
                "databases": all_results,
                "total_failed": total_failed,
            }, f, indent=2)
        success(f"Results saved to {args.output}")

    if args.alert_on_failure and total_failed > 0:
        error(f"{total_failed} database(s) failed health check!")
        sys.exit(1)

    success("Health check complete.")

if __name__ == "__main__":
    main()
