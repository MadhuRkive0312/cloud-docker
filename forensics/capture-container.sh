#!/bin/bash
set -u

CONTAINER="${1:-}"
PROJECT_DIR="/mnt/c/ContainerGuard"
EVIDENCE_DIR="$PROJECT_DIR/forensics/evidence"
TIMESTAMP=$(date -u +"%Y%m%dT%H%M%SZ")

if [ -z "$CONTAINER" ]; then
    echo "Usage: $0 <container_name>"
    exit 1
fi

if ! docker inspect "$CONTAINER" >/dev/null 2>&1; then
    echo "[ERROR] Container not found: $CONTAINER"
    exit 1
fi

mkdir -p "$EVIDENCE_DIR"
SAFE_NAME=$(echo "$CONTAINER" | tr '/:' '__')
CASE_DIR="$EVIDENCE_DIR/${SAFE_NAME}_${TIMESTAMP}"
mkdir -p "$CASE_DIR"

echo "[1] Capturing container metadata..."
docker inspect "$CONTAINER" > "$CASE_DIR/container-inspect.json"

IMAGE_ID=$(docker inspect -f '{{.Image}}' "$CONTAINER")
IMAGE_REF=$(docker inspect -f '{{.Config.Image}}' "$CONTAINER")

if docker image inspect "$IMAGE_ID" > "$CASE_DIR/image-inspect.json" 2>"$CASE_DIR/image-inspect-error.txt"; then
    IMAGE_STATUS="Captured by image ID"
elif docker image inspect "$IMAGE_REF" > "$CASE_DIR/image-inspect.json" 2>"$CASE_DIR/image-inspect-error.txt"; then
    IMAGE_STATUS="Captured by image reference"
else
    IMAGE_STATUS="UNAVAILABLE - image not present locally"
    echo "[WARNING] Image metadata unavailable: $IMAGE_REF"
fi

echo "[2] Capturing process information..."
docker exec "$CONTAINER" sh -c '
if command -v ps >/dev/null 2>&1; then
    ps -ef
else
    for p in /proc/[0-9]*; do
        [ -r "$p/cmdline" ] && tr "\\0" " " < "$p/cmdline" && echo
    done
fi
' > "$CASE_DIR/container-processes.txt" 2>&1 || true

docker top "$CONTAINER" -eo pid,ppid,user,args \
    > "$CASE_DIR/process-tree.txt" 2>&1 || true

echo "[3] Capturing container logs..."
docker logs --timestamps "$CONTAINER" \
    > "$CASE_DIR/container-logs.txt" 2>&1 || true

echo "[4] Capturing filesystem changes..."
docker diff "$CONTAINER" \
    > "$CASE_DIR/filesystem-diff.txt" 2>&1 || true

echo "[5] Capturing network state..."
docker inspect -f '{{json .NetworkSettings.Networks}}' "$CONTAINER" \
    | jq . > "$CASE_DIR/network-state.json"

docker stats --no-stream "$CONTAINER" \
    > "$CASE_DIR/container-stats.txt" 2>&1 || true

docker exec "$CONTAINER" sh -c '
for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
    echo "===== $f ====="
    cat "$f" 2>/dev/null
done
' > "$CASE_DIR/network-connections.txt" 2>&1 || true


echo "[6] Recording timestamps and identifiers..."
{
    echo "Case: $SAFE_NAME"
    echo "Container: $CONTAINER"
    echo "Container ID: $(docker inspect -f '{{.Id}}' "$CONTAINER")"
    echo "Image ID: $IMAGE_ID"
    echo "Image Reference: $IMAGE_REF"
    echo "Image Inspection Status: $IMAGE_STATUS"
    echo "Image ID Match: $(docker image inspect -f '{{.Id}}' "$IMAGE_REF" 2>/dev/null || echo unavailable)"
    echo "Image Repo Digests:"
    if [ "$IMAGE_STATUS" = "Captured by image ID" ]; then
        docker image inspect -f '{{json .RepoDigests}}' "$IMAGE_ID"
    elif [ "$IMAGE_STATUS" = "Captured by image reference" ]; then
        docker image inspect -f '{{json .RepoDigests}}' "$IMAGE_REF"
    else
        echo "Unavailable - original image is not present locally"
    fi
    echo "Capture started/completed (UTC): $TIMESTAMP"
    echo "Capture completed: $(date -u +"%Y-%m-%dT%H:%M:%SZ")"
} > "$CASE_DIR/case-metadata.txt"

echo "[7] Generating SHA-256 manifest..."
(
    cd "$CASE_DIR"
    find . -type f ! -name SHA256SUMS -print0 |
        sort -z |
        xargs -0 -r sha256sum > SHA256SUMS
)

echo "[8] Creating evidence archive..."
ARCHIVE="$EVIDENCE_DIR/${SAFE_NAME}_${TIMESTAMP}.tar.gz"
tar -czf "$ARCHIVE" -C "$EVIDENCE_DIR" "$(basename "$CASE_DIR")"

ARCHIVE_HASH=$(sha256sum "$ARCHIVE" | awk '{print $1}')

echo "$TIMESTAMP | $CONTAINER | $ARCHIVE_HASH | $ARCHIVE" \
    >> "$EVIDENCE_DIR/chain-of-custody.txt"

echo
echo "===== FORENSIC CAPTURE COMPLETE ====="
echo "Evidence folder: $CASE_DIR"
echo "Archive: $ARCHIVE"
echo "SHA-256: $ARCHIVE_HASH"
