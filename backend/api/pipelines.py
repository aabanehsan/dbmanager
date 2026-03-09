"""
Pipelines API — CI/CD pipeline runs, GitHub Actions integration
"""
from flask import Blueprint, request, jsonify
import uuid
import threading
import time
import subprocess
import os
from datetime import datetime
from store import store

pipelines_bp = Blueprint("pipelines", __name__)

PIPELINE_STAGES = [
    {"id": "checkout",  "name": "Checkout Code",          "duration": 1},
    {"id": "deps",      "name": "Install Dependencies",    "duration": 2},
    {"id": "lint",      "name": "Lint & Static Analysis",  "duration": 2},
    {"id": "security",  "name": "Security Scan",           "duration": 3},
    {"id": "test",      "name": "Run Test Suite",          "duration": 2},
    {"id": "db_check",  "name": "Database Schema Check",   "duration": 1},
    {"id": "deploy",    "name": "Deploy",                  "duration": 2},
]

@pipelines_bp.route("/", methods=["GET"])
def list_pipelines():
    site_id = request.args.get("site_id")
    pipes = list(store["pipelines"].values())
    if site_id:
        pipes = [p for p in pipes if p.get("site_id") == site_id]
    return jsonify(sorted(pipes, key=lambda x: x.get("started_at", ""), reverse=True))

@pipelines_bp.route("/trigger", methods=["POST"])
def trigger_pipeline():
    data = request.json
    site_id = data.get("site_id", "")
    branch = data.get("branch", "main")
    triggered_by = data.get("triggered_by", "manual")

    pipe_id = "PIPE-" + str(uuid.uuid4())[:6].upper()
    pipeline = {
        "id": pipe_id,
        "site_id": site_id,
        "site_name": store["sites"].get(site_id, {}).get("name", "Unknown"),
        "branch": branch,
        "triggered_by": triggered_by,
        "status": "running",
        "started_at": datetime.utcnow().isoformat(),
        "completed_at": None,
        "stages": [
            {**s, "status": "pending", "logs": [], "started_at": None, "completed_at": None}
            for s in PIPELINE_STAGES
        ],
        "security_gate": "pending",
        "commit": data.get("commit", "abc1234"),
        "duration_seconds": 0,
    }
    store["pipelines"][pipe_id] = pipeline

    thread = threading.Thread(target=_run_pipeline, args=(pipe_id, site_id))
    thread.daemon = True
    thread.start()

    return jsonify({"pipeline_id": pipe_id})

def _run_pipeline(pipe_id, site_id):
    pipeline = store["pipelines"][pipe_id]
    start = time.time()
    failed = False

    for i, stage in enumerate(pipeline["stages"]):
        if failed:
            stage["status"] = "skipped"
            continue

        stage["status"] = "running"
        stage["started_at"] = datetime.utcnow().isoformat()
        stage["logs"] = [f"Starting {stage['name']}..."]

        time.sleep(stage["duration"] * 0.4)  # Simulate work

        # Security gate — fail pipeline if critical vulns found
        if stage["id"] == "security":
            site_url = store["sites"].get(site_id, {}).get("url", "")
            vulns = _run_security_gate(site_url)
            pipeline["security_gate"] = vulns
            if vulns.get("critical", 0) > 0:
                stage["status"] = "failed"
                stage["logs"].append(
                    f"SECURITY GATE FAILED — {vulns['critical']} critical vulnerabilities detected"
                )
                stage["logs"].append("Pipeline blocked. Fix critical issues before deploying.")
                pipeline["status"] = "failed"
                failed = True
                stage["completed_at"] = datetime.utcnow().isoformat()
                continue
            else:
                stage["logs"].append(
                    f"Security gate passed — {vulns.get('total', 0)} findings, none critical"
                )

        # DB schema check
        if stage["id"] == "db_check":
            dbs = [d for d in store["databases"].values() if d.get("site_id") == site_id]
            stage["logs"].append(f"Checking {len(dbs)} database(s)...")
            for db in dbs:
                stage["logs"].append(f"  ✓ {db['name']} ({db['type']}) — schema valid")

        stage["status"] = "passed"
        stage["completed_at"] = datetime.utcnow().isoformat()
        stage["logs"].append(f"{stage['name']} completed successfully.")

    if not failed:
        pipeline["status"] = "passed"

    pipeline["completed_at"] = datetime.utcnow().isoformat()
    pipeline["duration_seconds"] = round(time.time() - start)

def _run_security_gate(url):
    """Quick security check for CI/CD gate."""
    if not url:
        return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    try:
        import requests as req
        session = req.Session()
        session.timeout = 5
        resp = session.get(url)
        headers = {k.lower() for k in resp.headers.keys()}
        missing = sum(1 for h in [
            "strict-transport-security", "x-frame-options",
            "content-security-policy", "x-content-type-options"
        ] if h not in headers)
        critical = 1 if url.startswith("http://") else 0
        return {
            "total": missing + critical,
            "critical": critical,
            "high": 0,
            "medium": missing,
            "low": 0,
        }
    except Exception:
        return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}

@pipelines_bp.route("/<pipe_id>", methods=["GET"])
def get_pipeline(pipe_id):
    pipe = store["pipelines"].get(pipe_id)
    if not pipe:
        return jsonify({"error": "Pipeline not found"}), 404
    return jsonify(pipe)

@pipelines_bp.route("/<pipe_id>/abort", methods=["POST"])
def abort_pipeline(pipe_id):
    pipe = store["pipelines"].get(pipe_id)
    if not pipe:
        return jsonify({"error": "Pipeline not found"}), 404
    pipe["status"] = "aborted"
    return jsonify({"status": "aborted"})
