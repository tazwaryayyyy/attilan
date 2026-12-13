import hashlib
from typing import Optional
import uuid

from blake3 import blake3
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from minio.error import S3Error

from backend.app.database import db_manager
from backend.app.auth import AuthenticatedUser, require_clearance
from backend.app.services.cert_builder import DigestManifestGenerator, RawDigestManifest
from backend.app.services.storage import storage_service

router = APIRouter(prefix="/export", tags=["Raw Digest Manifest Export"])


def _parse_s3_uri(storage_uri: str, expected_bucket: str) -> str:
    if not storage_uri or not storage_uri.startswith("s3://"):
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail="INVALID STORAGE URI: Expected 's3://<bucket>/<object_key>'.",
        )
    bucket_and_key = storage_uri[len("s3://"):]
    bucket, sep, object_key = bucket_and_key.partition("/")
    if not bucket or sep != "/" or not object_key or object_key.startswith("/"):
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail="INVALID STORAGE URI: Missing bucket or object key.",
        )
    if not expected_bucket or bucket != expected_bucket:
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail="STORAGE BUCKET MISMATCH: Object URI bucket does not match configured evidence bucket.",
        )
    return object_key


def _close_stream(stream_obj: object) -> None:
    close_fn = getattr(stream_obj, "close", None)
    if callable(close_fn):
        close_fn()
    release_fn = getattr(stream_obj, "release_conn", None)
    if callable(release_fn):
        release_fn()


@router.get("/certificate/{source_id}", response_model=RawDigestManifest)
async def generate_raw_digest_manifest(
    source_id: uuid.UUID,
    request: Request,
    format: Optional[str] = Query(default="json", description="'json' or 'markdown'"),
    current_user: AuthenticatedUser = Depends(require_clearance("evidence:export")),
):
    """
    Returns an unsigned raw-digest manifest (SHA-256 and BLAKE3).
    Legacy route path retained for API compatibility; output is not an X.509
    certificate and carries no CA or hardware-HSM signature.
    """
    client_ip = request.client.host if request.client else "127.0.0.1"

    requested_format = str(format or "json").strip().lower()
    if requested_format not in {"json", "markdown"}:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Unsupported export format. Use 'json' or 'markdown'.",
        )

    async with db_manager.connection(
        actor_user_id=current_user.user_id,
        actor_clearances=current_user.clearances,
        client_ip=client_ip,
    ) as conn:
        # 1. Fetch document from source_registry
        source_row = await conn.fetchrow(
            """
            SELECT source_id, source_type, document_reference, issuing_authority,
                   publication_date, ingestion_timestamp, storage_uri, sha256_hash,
                   blake3_hash, uploaded_by_user_id, upload_status
            FROM source_registry
            WHERE source_id = $1;
            """,
            source_id,
        )

        if not source_row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Source record with ID '{source_id}' was not found in source_registry.",
            )

        upload_status = source_row.get("upload_status")
        if upload_status and upload_status not in ("STORED_COMPLIANCE_LOCK", "UPLOAD_PENDING"):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="DATA UNAVAILABLE: Incomplete payload durability status.",
            )

        # 1b. Fail-closed stream verification: require valid S3 URI, retrieve blob,
        # and recalculate BOTH SHA-256 and BLAKE3 before emitting manifest.
        storage_uri = str(source_row.get("storage_uri") or "")
        object_key = _parse_s3_uri(storage_uri, storage_service.bucket_name)

        try:
            stream_obj = storage_service.get_object(object_key)
        except S3Error as exc:
            if exc.code in ("NoSuchKey", "NoSuchBucket", "NoSuchObject"):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="OBJECT MISSING: Evidence payload not found in object storage.",
                ) from exc
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"STORAGE ERROR: Failed to retrieve evidence object ({exc.code}).",
            ) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="STORAGE UNAVAILABLE: Unable to verify evidence object bytes.",
            ) from exc

        if stream_obj is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="OBJECT MISSING: Storage returned an empty object handle.",
            )

        recalc_sha = hashlib.sha256()
        recalc_blake3 = blake3()
        try:
            while chunk := stream_obj.read(65536):
                recalc_sha.update(chunk)
                recalc_blake3.update(chunk)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="STORAGE READ FAILURE: Stream interrupted while verifying object digests.",
            ) from exc
        finally:
            _close_stream(stream_obj)

        computed_sha256 = recalc_sha.hexdigest().lower()
        computed_blake3 = recalc_blake3.hexdigest().lower()
        recorded_sha256 = str(source_row.get("sha256_hash") or "").strip().lower()
        recorded_blake3 = str(source_row.get("blake3_hash") or "").strip().lower()

        if not recorded_sha256 or not recorded_blake3:
            raise HTTPException(
                status_code=status.HTTP_412_PRECONDITION_FAILED,
                detail="DIGEST METADATA MISSING: Registry row lacks SHA-256 or BLAKE3 digest.",
            )

        if computed_sha256 != recorded_sha256 or computed_blake3 != recorded_blake3:
            raise HTTPException(
                status_code=status.HTTP_412_PRECONDITION_FAILED,
                detail="DIGEST VERIFICATION FAILED: Retrieved object SHA-256 or BLAKE3 does not match registry.",
            )

        # 2. Fetch corresponding sequential hash-chain ledger entry.
        ledger_row = await conn.fetchrow(
            """
            SELECT leaf_index, timestamp, current_leaf_hash, preceding_leaf_hash
            FROM audit_merkle_ledger
            WHERE target_uuid = $1
            ORDER BY leaf_index ASC
            LIMIT 1;
            """,
            source_id,
        )

        # 3. Mandatory audit logging: write SENSITIVE_EXPORT event to sequential audit ledger.
        try:
            await conn.execute(
                "SELECT log_sensitive_export_audit('source_registry', $1, $2)",
                source_id,
                requested_format,
            )
        except Exception as audit_err:
            raise HTTPException(
                status_code=status.HTTP_412_PRECONDITION_FAILED,
                detail=f"EXPORT BLOCKED: Mandatory audit trail insertion failed. Export cannot proceed without durable audit record. Error: {audit_err}",
            )

        manifest = DigestManifestGenerator.generate_manifest(
            source_record=dict(source_row),
            ledger_record=dict(ledger_row) if ledger_row else None,
            requested_by=current_user.user_id,
        )

        if requested_format == "markdown":
            return PlainTextResponse(content=manifest.markdown_representation, media_type="text/markdown")

        return manifest
