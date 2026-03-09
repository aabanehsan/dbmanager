#!/bin/bash
# ============================================================
# security_scan.sh — Automated security scan script
# Integrates with CI/CD pipelines as a build stage
# Usage: ./security_scan.sh <target_url> [--fail-on-critical]
# ============================================================

set -e

TARGET_URL="${1:-}"
FAIL_ON_CRITICAL="${2:-}"
API_BASE="http://localhost:5001/api"
REPORT_DIR="./reports"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log()     { echo -e "${CYAN}[$(date +%H:%M:%S)]${NC} $1"; }
success() { echo -e "${GREEN}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[✗]${NC} $1"; }

if [ -z "$TARGET_URL" ]; then
    error "Usage: $0 <target_url> [--fail-on-critical]"
    exit 1
fi

log "Starting security scan against: $TARGET_URL"
mkdir -p "$REPORT_DIR"

# ── Trigger scan via API ──────────────────────────────────────────────────
log "Triggering scan via DBManager API..."
SCAN_RESPONSE=$(curl -s -X POST "$API_BASE/security/scan" \
    -H "Content-Type: application/json" \
    -d "{\"url\": \"$TARGET_URL\", \"modules\": [\"headers\", \"ssl\", \"sqli\", \"xss\", \"cms\"]}")

SCAN_ID=$(echo "$SCAN_RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin)['scan_id'])" 2>/dev/null)

if [ -z "$SCAN_ID" ]; then
    error "Failed to start scan. Is the backend running?"
    exit 1
fi

success "Scan started — ID: $SCAN_ID"

# ── Poll for completion ───────────────────────────────────────────────────
log "Waiting for scan to complete..."
for i in $(seq 1 30); do
    sleep 2
    STATUS=$(curl -s "$API_BASE/security/scan/$SCAN_ID" | \
        python3 -c "import sys,json; d=json.load(sys.stdin); print(d['status'])" 2>/dev/null)
    PROGRESS=$(curl -s "$API_BASE/security/scan/$SCAN_ID" | \
        python3 -c "import sys,json; d=json.load(sys.stdin); print(d['progress'])" 2>/dev/null)
    echo -ne "\r  Progress: ${PROGRESS}%   "
    if [ "$STATUS" = "complete" ]; then
        echo ""
        success "Scan complete!"
        break
    fi
done

# ── Parse results ─────────────────────────────────────────────────────────
RESULTS=$(curl -s "$API_BASE/security/scan/$SCAN_ID")
TOTAL=$(echo "$RESULTS"   | python3 -c "import sys,json; d=json.load(sys.stdin); print(len(d['findings']))")
CRITICAL=$(echo "$RESULTS" | python3 -c "import sys,json; d=json.load(sys.stdin); print(sum(1 for f in d['findings'] if f['severity']=='critical'))")
HIGH=$(echo "$RESULTS"    | python3 -c "import sys,json; d=json.load(sys.stdin); print(sum(1 for f in d['findings'] if f['severity']=='high'))")
MEDIUM=$(echo "$RESULTS"  | python3 -c "import sys,json; d=json.load(sys.stdin); print(sum(1 for f in d['findings'] if f['severity']=='medium'))")
LOW=$(echo "$RESULTS"     | python3 -c "import sys,json; d=json.load(sys.stdin); print(sum(1 for f in d['findings'] if f['severity']=='low'))")

echo ""
echo "════════════════════════════════════════"
echo "  SECURITY SCAN RESULTS"
echo "════════════════════════════════════════"
echo "  Target:   $TARGET_URL"
echo "  Scan ID:  $SCAN_ID"
echo "  Total:    $TOTAL findings"
echo "  Critical: $CRITICAL"
echo "  High:     $HIGH"
echo "  Medium:   $MEDIUM"
echo "  Low:      $LOW"
echo "════════════════════════════════════════"

# ── Save report ───────────────────────────────────────────────────────────
REPORT_FILE="$REPORT_DIR/scan_${SCAN_ID}_${TIMESTAMP}.json"
echo "$RESULTS" > "$REPORT_FILE"
success "Report saved: $REPORT_FILE"

# ── CI/CD gate ────────────────────────────────────────────────────────────
if [ "$FAIL_ON_CRITICAL" = "--fail-on-critical" ] && [ "$CRITICAL" -gt 0 ]; then
    error "SECURITY GATE FAILED — $CRITICAL critical vulnerabilities detected!"
    error "Pipeline blocked. Remediate critical issues before deploying."
    exit 1
fi

success "Security gate passed."
exit 0
