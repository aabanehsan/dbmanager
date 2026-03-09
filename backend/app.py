"""
Multi-Site Database Manager — Main Flask Application
CI/CD integrated, security-first database management across multiple sites
"""

from flask import Flask, request, jsonify, Response
from flask_cors import CORS
import uuid
import json
import threading
from datetime import datetime

from api.sites import sites_bp
from api.databases import databases_bp
from api.security import security_bp
from api.pipelines import pipelines_bp

app = Flask(__name__)
CORS(app)

# Register blueprints
app.register_blueprint(sites_bp,      url_prefix="/api/sites")
app.register_blueprint(databases_bp,  url_prefix="/api/databases")
app.register_blueprint(security_bp,   url_prefix="/api/security")
app.register_blueprint(pipelines_bp,  url_prefix="/api/pipelines")

# In-memory store (replace with SQLite/Postgres for production)
from store import store

@app.route("/api/health")
def health():
    return jsonify({
        "status": "online",
        "version": "1.0.0",
        "sites": len(store["sites"]),
        "timestamp": datetime.utcnow().isoformat()
    })

@app.route("/api/dashboard")
def dashboard():
    """Aggregate stats for the dashboard."""
    sites = store["sites"]
    dbs = store["databases"]
    scans = store["scans"]

    total_vulns = sum(len(s.get("findings", [])) for s in scans.values())
    critical = sum(
        sum(1 for f in s.get("findings", []) if f.get("severity") == "critical")
        for s in scans.values()
    )
    pipelines = store["pipelines"]
    passed = sum(1 for p in pipelines.values() if p.get("status") == "passed")
    failed = sum(1 for p in pipelines.values() if p.get("status") == "failed")

    return jsonify({
        "total_sites": len(sites),
        "total_databases": len(dbs),
        "total_scans": len(scans),
        "total_vulnerabilities": total_vulns,
        "critical_vulnerabilities": critical,
        "pipelines_passed": passed,
        "pipelines_failed": failed,
        "recent_activity": _get_recent_activity(),
    })

def _get_recent_activity():
    activity = []
    for scan_id, scan in list(store["scans"].items())[-5:]:
        activity.append({
            "type": "scan",
            "id": scan_id,
            "site": scan.get("target", ""),
            "status": scan.get("status", ""),
            "time": scan.get("completed_at", scan.get("started_at", "")),
            "findings": len(scan.get("findings", [])),
        })
    for pipe_id, pipe in list(store["pipelines"].items())[-5:]:
        activity.append({
            "type": "pipeline",
            "id": pipe_id,
            "site": pipe.get("site", ""),
            "status": pipe.get("status", ""),
            "time": pipe.get("completed_at", pipe.get("started_at", "")),
        })
    return sorted(activity, key=lambda x: x.get("time", ""), reverse=True)[:10]

if __name__ == "__main__":
    app.run(debug=True, port=5001)
