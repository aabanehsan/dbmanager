# DBManager — Multi-Site Database Manager

![Python](https://img.shields.io/badge/Python-3.11-blue) ![Flask](https://img.shields.io/badge/Flask-3.0-green) ![CI/CD](https://img.shields.io/badge/CI%2FCD-GitHub%20Actions-purple) ![Security](https://img.shields.io/badge/Security-DevSecOps-red)

> Multi-site database management platform with integrated CI/CD pipelines, automated security scanning, and real-time vulnerability detection embedded directly into build stages.

## Features
- **Multi-site dashboard** — manage WordPress, generic web apps, and databases across multiple sites
- **CI/CD pipeline integration** — GitHub Actions workflow with security gate that blocks deploys on critical findings
- **Automated security scanning** — headers, SSL, SQLi, XSS, and CMS exposure checks
- **Database health monitoring** — connectivity, SSL, backup status, and size checks
- **Bash/Python automation scripts** — `security_scan.sh` and `db_health_check.py` for build stage integration

## Stack
Python · Flask · Bash · GitHub Actions · DevSecOps · SQL

## Quick Start

**Backend:**
```bash
cd backend
python -m venv venv
venv\Scripts\activate       # Windows
pip install -r requirements.txt
python app.py
# → Running on http://localhost:5001
```

**Frontend:**
```bash
cd frontend
python -m http.server 8080
# → Open http://localhost:8080
```

## CI/CD Pipeline Stages
1. **Lint** — flake8 + Bandit security linter + dependency vulnerability check
2. **Security Scan** — automated scan with critical vuln gate (blocks deploy if critical found)
3. **DB Health** — connectivity and config checks across all databases
4. **Deploy** — only runs if all gates pass

## Automation Scripts

```bash
# Security scan with CI/CD gate
./scripts/security_scan.sh https://yoursite.com --fail-on-critical

# Database health check
python3 scripts/db_health_check.py --alert-on-failure --output reports/health.json
```
