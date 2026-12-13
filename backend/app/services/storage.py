from datetime import datetime, timedelta, timezone
from typing import BinaryIO, Optional
from minio import Minio
from minio.error import S3Error
from minio.retention import Retention
from minio.commonconfig import COMPLIANCE

from backend.app.config import settings


class MinioWORMStorage:
    """Manages S3 Object Lock (WORM - Write Once, Read Many) compliance storage."""

    @staticmethod
    def _normalize_object_name(object_name: str) -> str:
        normalized = str(object_name).replace("\\", "/").strip()
        parts = [part for part in normalized.split("/") if part and part not in {".", ".."}]
        if not parts:
            raise ValueError("Object name must include at least one non-empty path segment.")
        sanitized = "/".join(parts)
        if sanitized.startswith("/"):
            sanitized = sanitized.lstrip("/")
        return sanitized

    def __init__(self) -> None:
        self.client = Minio(
            endpoint=settings.MINIO_ENDPOINT,
            access_key=settings.MINIO_ACCESS_KEY,
            secret_key=settings.MINIO_SECRET_KEY,
            secure=settings.MINIO_SECURE,
        )
        self.bucket_name = settings.MINIO_EVIDENCE_BUCKET
        self.retention_years = settings.MINIO_RETENTION_YEARS

    def ensure_bucket_exists(self) -> None:
        """
        Ensures the WORM bucket exists with Object Locking enabled.
        Note: Object Lock must be configured at bucket creation time.
        """
        if not self.bucket_name:
            raise RuntimeError("MINIO_EVIDENCE_BUCKET is not configured.")
        try:
            if not self.client.bucket_exists(self.bucket_name):
                self.client.make_bucket(
                    bucket_name=self.bucket_name,
                    object_lock=True,
                )
        except S3Error as exc:
            if exc.code in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                return
            raise

    def verify_worm_compliance(self) -> dict[str, object]:
        """Verify bucket existence, Object Lock configuration, and active COMPLIANCE retention."""
        if not self.bucket_name:
            raise RuntimeError("MINIO_EVIDENCE_BUCKET is not configured.")
        if not self.client.bucket_exists(self.bucket_name):
            raise RuntimeError(f"MinIO bucket '{self.bucket_name}' not found")

        lock_config = self.client.get_object_lock_config(self.bucket_name)
        if lock_config is None:
            raise RuntimeError(f"Object Lock configuration missing on bucket '{self.bucket_name}'")

        mode = getattr(lock_config, "mode", None)
        if mode != COMPLIANCE:
            raise RuntimeError(
                f"Bucket '{self.bucket_name}' lacks active COMPLIANCE default retention (mode={mode!r})"
            )

        return {
            "object_lock_enabled": True,
            "retention_mode": mode,
            "duration": getattr(lock_config, "duration", None),
            "duration_unit": getattr(lock_config, "duration_unit", None),
        }

    def upload_evidence(
        self,
        object_name: str,
        data_stream: BinaryIO,
        length: int,
        content_type: str,
        metadata: Optional[dict] = None,
    ) -> str:
        """
        Uploads evidence blob into S3 bucket with COMPLIANCE retention lock.
        Once locked in COMPLIANCE mode, no user (including root) can overwrite
        or delete the object until the retention period expires.
        """
        safe_object_name = self._normalize_object_name(object_name)
        self.ensure_bucket_exists()

        retain_until = datetime.now(timezone.utc) + timedelta(days=365 * self.retention_years)
        retention = Retention(
            mode=COMPLIANCE,
            retain_until_date=retain_until,
        )

        data_stream.seek(0)
        self.client.put_object(
            bucket_name=self.bucket_name,
            object_name=safe_object_name,
            data=data_stream,
            length=length,
            content_type=content_type,
            metadata=metadata or {},
            retention=retention,
        )

        return f"s3://{self.bucket_name}/{safe_object_name}"

    def get_object(self, object_name: str) -> BinaryIO:
        """Retrieves read stream for a stored evidence object."""
        safe_object_name = self._normalize_object_name(object_name)
        response = self.client.get_object(self.bucket_name, safe_object_name)
        return response

    def attempt_delete_object(self, object_name: str) -> bool:
        """
        Attempts to delete an object. Under WORM compliance mode,
        this will raise an S3Error indicating ObjectLockConfiguration or AccessDenied.
        """
        safe_object_name = self._normalize_object_name(object_name)
        self.client.remove_object(self.bucket_name, safe_object_name)
        return True


storage_service = MinioWORMStorage()
