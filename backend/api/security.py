"""
Security API — trigger scans, get results, integrate with CI/CD
"""
from flask import Blueprint, request, jsonify, Response
import uuid
import threading
import time
import json
import requests as req
from datetime import datetime
from store import store

security_bp = Blueprint("security", __name__)

# ── Security check modules ──────────────────────────────────────────────────

SECURITY_CHECKS = {
    "headers": _check_headers,
    "ssl":     _check_ssl,
    "sqli":    _check_sqli_basic,
    "xss":     _check_xss_basic,
    "cms":     _check_cms_exposure,
}

def _check_headers(url, session):
    findings = []
    try:
        resp = session.get(url, timeout=8)
        headers = {k.lower(): v for k, v in resp.headers.items()}

        checks = {
            "Strict-Transport-Security": ("medium", "6.8", "Add HSTS header with max-age=31536000"),
            "X-Frame-Options":           ("medium", "6.1", "Add X-Frame-Options: DENY"),
            "Content-Security-Policy":   ("medium", "6.1", "Implement strict CSP"),
            "X-Content-Type-Options":    ("medium", "4.6", "Add X-Content-Type-Options: nosniff"),
            "Referrer-Policy":           ("low",    "3.1", "Add Referrer-Policy: strict-origin-when-cross-origin"),
        }
        for header, (sev, cvss, rem) in checks.items():
            if header.lower() not in headers:
                findings.append({
                    "type": f"Missing Header: {header}",
                    "severity": sev, "cvss": cvss,
                    "endpoint": url, "remediation": rem
                })

        server = resp.headers.get("Server", "")
        if any(c.isdigit() for c in server):
            findings.append({
                "type": "Server Version Disclosure",
                "severity": "low", "cvss": "2.0",
                "endpoint": url,
                "remediation": "Remove version info from Server header"
            })
    except Exception:
        pass
    return findings

def _check_ssl(url, session):
    findings = []
    if url.startswith("http://"):
        findings.append({
            "type": "No HTTPS / Plaintext HTTP",
            "severity": "high", "cvss": "7.5",
            "endpoint": url,
            "remediation": "Force HTTPS. Obtain TLS certificate (Let's Encrypt is free)."
        })
    return findings

def _check_sqli_basic(url, session):
    findings = []
    payloads = ["'", "' OR '1'='1", "\" OR \"1\"=\"1"]
    error_sigs = ["sql syntax", "mysql_fetch", "ora-", "sqlite_",
                  "you have an error in your sql", "warning: mysql"]
    try:
        resp = session.get(url, timeout=8)
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(url)
        params = list(parse_qs(parsed.query).keys())
        for param in params[:3]:
            for payload in payloads:
                try:
                    r = session.get(url, params={param: payload}, timeout=8)
                    if any(sig in r.text.lower() for sig in error_sigs):
                        findings.append({
                            "type": "SQL Injection (Error-Based)",
                            "severity": "critical", "cvss": "9.8",
                            "endpoint": f"{url}?{param}=",
                            "remediation": "Use parameterized queries exclusively."
                        })
                        break
                except Exception:
                    pass
    except Exception:
        pass
    return findings

def _check_xss_basic(url, session):
    findings = []
    payloads = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"]
    try:
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(url)
        params = list(parse_qs(parsed.query).keys())
        for param in params[:3]:
            for payload in payloads:
                try:
                    r = session.get(url, params={param: payload}, timeout=8)
                    if payload in r.text:
                        findings.append({
                            "type": "Reflected XSS",
                            "severity": "medium", "cvss": "6.1",
                            "endpoint": f"{url}?{param}=",
                            "remediation": "Output-encode all user input. Implement CSP."
                        })
                        break
                except Exception:
                    pass
    except Exception:
        pass
    return findings

def _check_cms_exposure(url, session):
    findings = []
    wp_paths = ["/wp-admin/", "/wp-login.php", "/wp-json/wp/v2/users",
                "/xmlrpc.php", "/.env", "/config.php", "/backup.sql"]
    try:
        for path in wp_paths:
            r = session.get(url + path, timeout=6)
            if r.status_code == 200:
                label = "WordPress Admin Exposed" if "wp-admin" in path else \
                        "Sensitive File Exposed"
                findings.append({
                    "type": label,
                    "severity": "high" if r.status_code == 200 else "low",
                    "cvss": "7.5" if "admin" in path else "5.3",
                    "endpoint": url + path,
                    "remediation": f"Restrict access to {path} via server config or firewall."
                })
    except Exception:
        pass
    return findings

# ── Routes ───────────────────────────────────────────────────────────────────

@security_bp.route("/scan", methods=["POST"])
def start_scan():
    data = request.json
    site_id = data.get("site_id")
    url = data.get("url", "").strip()
    modules = data.get("modules", ["headers", "ssl", "sqli", "xss", "cms"])

    if not url:
        if site_id and site_id in store["sites"]:
            url = store["sites"][site_id]["url"]
        else:
            return jsonify({"error": "URL or valid site_id required"}), 400

    scan_id = "SC-" + str(uuid.uuid4())[:8].upper()
    store["scans"][scan_id] = {
        "id": scan_id,
        "site_id": site_id,
        "target": url,
        "modules": modules,
        "status": "running",
        "started_at": datetime.utcnow().isoformat(),
        "findings": [],
        "logs": [],
        "progress": 0,
    }

    thread = threading.Thread(target=_run_scan, args=(scan_id, url, modules))
    thread.daemon = True
    thread.start()

    return jsonify({"scan_id": scan_id})

def _run_scan(scan_id, url, modules):
    scan = store["scans"][scan_id]
    session = req.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (DBManager Security)"})

    check_fns = {
        "headers": _check_headers,
        "ssl":     _check_ssl,
        "sqli":    _check_sqli_basic,
        "xss":     _check_xss_basic,
        "cms":     _check_cms_exposure,
    }

    total = len(modules)
    for i, mod in enumerate(modules):
        if scan["status"] == "aborted":
            return
        scan["logs"].append({"time": _now(), "type": "info", "msg": f"Running {mod} checks..."})
        fn = check_fns.get(mod)
        if fn:
            findings = fn(url, session)
            scan["findings"].extend(findings)
            for f in findings:
                log_type = "err" if f["severity"] in ("critical", "high") else "warn"
                scan["logs"].append({
                    "time": _now(), "type": log_type,
                    "msg": f"[{f['severity'].upper()}] {f['type']} — {f['endpoint']}"
                })
        scan["progress"] = int(((i + 1) / total) * 100)
        time.sleep(0.3)

    scan["status"] = "complete"
    scan["completed_at"] = _now()
    scan["progress"] = 100

    # Update site security score
    if scan.get("site_id") and scan["site_id"] in store["sites"]:
        findings = scan["findings"]
        score = _calculate_score(findings)
        store["sites"][scan["site_id"]]["security_score"] = score
        store["sites"][scan["site_id"]]["last_scanned"] = _now()

    total_f = len(scan["findings"])
    crits = sum(1 for f in scan["findings"] if f["severity"] == "critical")
    scan["logs"].append({
        "time": _now(), "type": "ok",
        "msg": f"Scan complete — {total_f} findings ({crits} critical)"
    })

def _calculate_score(findings):
    """Calculate 0-100 security score based on findings."""
    deductions = {"critical": 25, "high": 15, "medium": 8, "low": 3}
    score = 100
    for f in findings:
        score -= deductions.get(f.get("severity", "low"), 0)
    return max(0, score)

@security_bp.route("/scan/<scan_id>", methods=["GET"])
def get_scan(scan_id):
    scan = store["scans"].get(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(scan)

@security_bp.route("/scans", methods=["GET"])
def list_scans():
    site_id = request.args.get("site_id")
    scans = list(store["scans"].values())
    if site_id:
        scans = [s for s in scans if s.get("site_id") == site_id]
    return jsonify(scans)

@security_bp.route("/scan/<scan_id>/stream", methods=["GET"])
def stream_scan(scan_id):
    def event_stream():
        last_idx = 0
        while True:
            scan = store["scans"].get(scan_id)
            if not scan:
                break
            logs = scan["logs"]
            if len(logs) > last_idx:
                for log in logs[last_idx:]:
                    yield f"data: {json.dumps(log)}\n\n"
                last_idx = len(logs)
            if scan["status"] in ("complete", "aborted", "error"):
                yield f"data: {json.dumps({'type': 'done'})}\n\n"
                break
            time.sleep(0.5)
    return Response(event_stream(), mimetype="text/event-stream")

def _now():
    return datetime.utcnow().strftime("%H:%M:%S")
