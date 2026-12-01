#!/bin/bash

set -u

PROJECT_DIR="/mnt/c/ContainerGuard"
REPORT_DIR="$PROJECT_DIR/trivy/reports/build-gate"

mkdir -p "$REPORT_DIR"

echo "======================================"
echo " ContainerGuard - Trivy Build Gate"
echo "======================================"

if ! command -v trivy >/dev/null 2>&1; then
    echo "[ERROR] Trivy is not installed."
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "[ERROR] jq is not installed."
    exit 1
fi

cd "$PROJECT_DIR" || exit 1

echo "[1] Building custom images..."

if ! docker compose build web worker; then
    echo "[ERROR] Docker build failed."
    exit 1
fi

IMAGES=("cg-web:latest" "cg-worker:latest" "cg-postgres:16-alpine-hardened" "kalilinux/kali-rolling:latest")

GATE_FAILED=0

echo
echo "[2] Scanning images..."

for IMAGE in "${IMAGES[@]}"; do

    SAFE_NAME=$(echo "$IMAGE" | tr '/:' '__')
    REPORT="$REPORT_DIR/${SAFE_NAME}.json"

    echo
    echo "Scanning: $IMAGE"

    if ! trivy image \
        --scanners vuln,secret \
        --format json \
        --output "$REPORT" \
        "$IMAGE"; then

        echo "[ERROR] Scan failed: $IMAGE"
        GATE_FAILED=1
        continue
    fi

    CRITICAL=$(jq \
        '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL")] | length' \
        "$REPORT")

    SECRETS=$(jq \
        '[.Results[]?.Secrets[]?] | length' \
        "$REPORT")

    echo "Critical vulnerabilities: $CRITICAL"
    echo "Secret findings: $SECRETS"

    if [ "$CRITICAL" -gt 0 ]; then
        echo "[FAIL] CRITICAL vulnerabilities detected."
        GATE_FAILED=1
    else
        echo "[PASS] No CRITICAL vulnerabilities detected."
    fi

    if [ "$SECRETS" -gt 0 ]; then
        echo "[FAIL] Secret findings detected."
        GATE_FAILED=1
    else
        echo "[PASS] No secret findings detected."
    fi

done

echo
echo "======================================"

if [ "$GATE_FAILED" -eq 1 ]; then
    echo "BUILD GATE: FAILED"
    echo "Review reports in: $REPORT_DIR"
    exit 1
else
    echo "BUILD GATE: PASSED"
    exit 0
fi
