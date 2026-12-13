#!/bin/sh
# minio-entrypoint.sh — runs inside the one-shot minio_setup container
# (cgr.dev/chainguard/minio-client:latest-dev) to provision the Object Lock WORM
# bucket with mandatory COMPLIANCE retention and create the scoped API user.
# Fails non-zero on any error so fastapi_engine does not start unprovisioned.
set -eu

MINIO_ENDPOINT_URL="${MINIO_ENDPOINT_URL:-http://minio-worm:9000}"

echo "[minio-setup] Waiting for MinIO API at ${MINIO_ENDPOINT_URL}..."
ATTEMPTS=0
MAX_ATTEMPTS=60
until mc alias set local "${MINIO_ENDPOINT_URL}" "${MINIO_ROOT_USER}" "${MINIO_ROOT_PASSWORD}" >/dev/null 2>&1 \
  && mc ready local >/dev/null 2>&1; do
  ATTEMPTS=$((ATTEMPTS + 1))
  if [ "${ATTEMPTS}" -ge "${MAX_ATTEMPTS}" ]; then
    echo "[minio-setup] ERROR: Timed out waiting for MinIO API at ${MINIO_ENDPOINT_URL}." >&2
    exit 1
  fi
  sleep 1
done
echo "[minio-setup] MinIO is ready."

# Create WORM bucket idempotently (Object Lock must be enabled at bucket creation).
echo "[minio-setup] Ensuring Object Lock bucket: ${MINIO_EVIDENCE_BUCKET}"
if ! mc ls "local/${MINIO_EVIDENCE_BUCKET}" >/dev/null 2>&1; then
  mc mb --with-lock "local/${MINIO_EVIDENCE_BUCKET}"
else
  echo "[minio-setup] Bucket already exists; verifying Object Lock retention."
fi

echo "[minio-setup] Enforcing COMPLIANCE default retention: 3650d"
mc retention set --default COMPLIANCE 3650d "local/${MINIO_EVIDENCE_BUCKET}"

RETENTION_INFO=$(mc retention info --default "local/${MINIO_EVIDENCE_BUCKET}")
echo "[minio-setup] Verified default retention: ${RETENTION_INFO}"
case "${RETENTION_INFO}" in
  *COMPLIANCE*) ;;
  *)
    echo "[minio-setup] ERROR: Bucket lacks active COMPLIANCE retention." >&2
    exit 1
    ;;
esac

echo "[minio-setup] Ensuring API user: ${MINIO_API_USER}"
if ! mc admin user info local "${MINIO_API_USER}" >/dev/null 2>&1; then
  mc admin user add local "${MINIO_API_USER}" "${MINIO_API_PASSWORD}"
fi

echo "[minio-setup] Attaching readwrite policy to: ${MINIO_API_USER}"
mc admin policy attach local readwrite --user "${MINIO_API_USER}"

echo "[minio-setup] WORM provisioning complete."
