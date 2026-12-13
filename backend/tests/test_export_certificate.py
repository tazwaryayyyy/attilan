from contextlib import asynccontextmanager
from datetime import date, datetime
import hashlib
import io
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

from blake3 import blake3
from httpx import ASGITransport, AsyncClient
from minio.error import S3Error
import pytest

from backend.app.main import app
from backend.tests.conftest import auth_headers


def _make_stream(data: bytes) -> MagicMock:
    buf = io.BytesIO(data)
    stream = MagicMock()
    stream.read.side_effect = buf.read
    stream.close = MagicMock()
    stream.release_conn = MagicMock()
    return stream


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _blake3_hex(data: bytes) -> str:
    return blake3(data).hexdigest()


@pytest.mark.asyncio
class TestRawDigestManifestExport:
    """Verifies raw digest manifest export and fail-closed stream verification."""

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_generate_json_manifest_verifies_sha256_and_blake3(self, mock_db_manager, mock_storage):
        source_id = uuid.uuid4()
        now = datetime.now()
        payload_bytes = b"Certified Court Order Payload Bytes"
        stream = _make_stream(payload_bytes)

        mock_storage.bucket_name = "attilan-evidence-worm"
        mock_storage.get_object.return_value = stream

        mock_conn = AsyncMock()
        mock_conn.fetchrow.side_effect = [
            {
                "source_id": source_id,
                "source_type": "COURT_ORDER",
                "document_reference": "Sessions Case No. 12/2026",
                "issuing_authority": "Sessions Court Khulna",
                "publication_date": date(2026, 4, 15),
                "ingestion_timestamp": now,
                "storage_uri": "s3://attilan-evidence-worm/evidence/2026/test_order.pdf",
                "sha256_hash": _sha256_hex(payload_bytes),
                "blake3_hash": _blake3_hex(payload_bytes),
                "uploaded_by_user_id": uuid.uuid4(),
                "upload_status": "STORED_COMPLIANCE_LOCK",
            },
            {
                "leaf_index": 42,
                "timestamp": now,
                "current_leaf_hash": "c" * 64,
                "preceding_leaf_hash": "0" * 64,
            },
        ]

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 200
            data = resp.json()

            assert data["target_source_id"] == str(source_id)
            assert data["file_sha256"] == _sha256_hex(payload_bytes)
            assert data["file_blake3"] == _blake3_hex(payload_bytes)
            assert data["sequential_hash_chain_index"] == 42
            assert data["sequential_hash_chain_hash"] == "c" * 64
            assert data["certification_status"] == "UNCERTIFIED_RAW_DIGEST_MANIFEST"
            assert data["manifest_sha256"]
            assert "UNSIGNED RAW DIGESTS ONLY" in data["warnings"][0]
            stream.close.assert_called_once()
            stream.release_conn.assert_called_once()

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_generate_markdown_manifest(self, mock_db_manager, mock_storage):
        source_id = uuid.uuid4()
        now = datetime.now()
        payload_bytes = b"Khulna Sadar PS FIR 08/2026 Raw Content"
        stream = _make_stream(payload_bytes)

        mock_storage.bucket_name = "attilan-evidence-worm"
        mock_storage.get_object.return_value = stream

        mock_conn = AsyncMock()
        mock_conn.fetchrow.side_effect = [
            {
                "source_id": source_id,
                "source_type": "POLICE_FIR",
                "document_reference": "Khulna Sadar PS FIR 08/2026",
                "issuing_authority": "KMP Khulna",
                "publication_date": date(2026, 3, 1),
                "ingestion_timestamp": now,
                "storage_uri": "s3://attilan-evidence-worm/evidence/2026/fir_08.pdf",
                "sha256_hash": _sha256_hex(payload_bytes),
                "blake3_hash": _blake3_hex(payload_bytes),
                "uploaded_by_user_id": uuid.uuid4(),
                "upload_status": "STORED_COMPLIANCE_LOCK",
            },
            None,
        ]

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}?format=markdown",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 200
            content = resp.text
            assert "RAW DIGEST MANIFEST — UNCERTIFIED" in content
            assert "UNSIGNED RAW DIGESTS ONLY" in content
            assert "File SHA-256:" in content
            assert _sha256_hex(payload_bytes) in content
            stream.close.assert_called_once()
            stream.release_conn.assert_called_once()

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_export_rejects_missing_object_nosuchkey_and_none(self, mock_db_manager, mock_storage):
        source_id = uuid.uuid4()
        now = datetime.now()
        mock_storage.bucket_name = "attilan-evidence-worm"

        base_row = {
            "source_id": source_id,
            "source_type": "COURT_ORDER",
            "document_reference": "Ref-404",
            "issuing_authority": "Sessions Court",
            "publication_date": date(2026, 4, 15),
            "ingestion_timestamp": now,
            "storage_uri": "s3://attilan-evidence-worm/evidence/2026/missing.pdf",
            "sha256_hash": "a" * 64,
            "blake3_hash": "b" * 64,
            "uploaded_by_user_id": uuid.uuid4(),
            "upload_status": "STORED_COMPLIANCE_LOCK",
        }

        mock_conn = AsyncMock()
        mock_conn.fetchrow.side_effect = [base_row, base_row]

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        # Case A: S3Error NoSuchKey
        mock_storage.get_object.side_effect = S3Error(
            code="NoSuchKey",
            message="The specified key does not exist.",
            resource="attilan-evidence-worm/evidence/2026/missing.pdf",
            request_id="req1",
            host_id="host1",
            response=None,
        )
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 404

            # Case B: get_object returns None
            mock_storage.get_object.side_effect = None
            mock_storage.get_object.return_value = None
            resp_none = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp_none.status_code == 404

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_export_fails_closed_on_storage_connectivity_error(self, mock_db_manager, mock_storage):
        source_id = uuid.uuid4()
        now = datetime.now()
        mock_storage.bucket_name = "attilan-evidence-worm"
        mock_storage.get_object.side_effect = ConnectionError("MinIO unreachable")

        mock_conn = AsyncMock()
        mock_conn.fetchrow.return_value = {
            "source_id": source_id,
            "source_type": "COURT_ORDER",
            "document_reference": "Ref-503",
            "issuing_authority": "Sessions Court",
            "publication_date": date(2026, 4, 15),
            "ingestion_timestamp": now,
            "storage_uri": "s3://attilan-evidence-worm/evidence/2026/order.pdf",
            "sha256_hash": "a" * 64,
            "blake3_hash": "b" * 64,
            "uploaded_by_user_id": uuid.uuid4(),
            "upload_status": "STORED_COMPLIANCE_LOCK",
        }

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 503

    @pytest.mark.parametrize(
        "bad_uri",
        [
            "file:///etc/passwd",
            "s3://attilan-evidence-worm/",
            "s3://attilan-evidence-worm",
            "s3://other-bucket/evidence/2026/order.pdf",
        ],
    )
    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_export_rejects_invalid_storage_uri_or_bucket_mismatch(
        self, mock_db_manager, mock_storage, bad_uri
    ):
        source_id = uuid.uuid4()
        mock_storage.bucket_name = "attilan-evidence-worm"
        mock_conn = AsyncMock()
        mock_conn.fetchrow.return_value = {
            "source_id": source_id,
            "source_type": "COURT_ORDER",
            "document_reference": "Ref-URI",
            "issuing_authority": "Sessions Court",
            "publication_date": date(2026, 4, 15),
            "ingestion_timestamp": datetime.now(),
            "storage_uri": bad_uri,
            "sha256_hash": "a" * 64,
            "blake3_hash": "b" * 64,
            "uploaded_by_user_id": uuid.uuid4(),
            "upload_status": "STORED_COMPLIANCE_LOCK",
        }

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 412

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_export_rejects_sha256_mismatch_and_closes_stream(self, mock_db_manager, mock_storage):
        source_id = uuid.uuid4()
        actual_bytes = b"Tampered evidence bytes"
        stream = _make_stream(actual_bytes)
        mock_storage.bucket_name = "attilan-evidence-worm"
        mock_storage.get_object.return_value = stream

        mock_conn = AsyncMock()
        mock_conn.fetchrow.return_value = {
            "source_id": source_id,
            "source_type": "COURT_ORDER",
            "document_reference": "Ref-SHA",
            "issuing_authority": "Sessions Court",
            "publication_date": date(2026, 4, 15),
            "ingestion_timestamp": datetime.now(),
            "storage_uri": "s3://attilan-evidence-worm/evidence/2026/order.pdf",
            "sha256_hash": "0" * 64,
            "blake3_hash": _blake3_hex(actual_bytes),
            "uploaded_by_user_id": uuid.uuid4(),
            "upload_status": "STORED_COMPLIANCE_LOCK",
        }

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 412
            stream.close.assert_called_once()
            stream.release_conn.assert_called_once()

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_export_rejects_blake3_mismatch_and_closes_stream(self, mock_db_manager, mock_storage):
        source_id = uuid.uuid4()
        actual_bytes = b"Original bytes with mismatched blake3 column"
        stream = _make_stream(actual_bytes)
        mock_storage.bucket_name = "attilan-evidence-worm"
        mock_storage.get_object.return_value = stream

        mock_conn = AsyncMock()
        mock_conn.fetchrow.return_value = {
            "source_id": source_id,
            "source_type": "COURT_ORDER",
            "document_reference": "Ref-B3",
            "issuing_authority": "Sessions Court",
            "publication_date": date(2026, 4, 15),
            "ingestion_timestamp": datetime.now(),
            "storage_uri": "s3://attilan-evidence-worm/evidence/2026/order.pdf",
            "sha256_hash": _sha256_hex(actual_bytes),
            "blake3_hash": "f" * 64,
            "uploaded_by_user_id": uuid.uuid4(),
            "upload_status": "STORED_COMPLIANCE_LOCK",
        }

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 412
            stream.close.assert_called_once()
            stream.release_conn.assert_called_once()

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_export_closes_stream_on_read_exception(self, mock_db_manager, mock_storage):
        source_id = uuid.uuid4()
        stream = MagicMock()
        stream.read.side_effect = OSError("Socket reset mid-stream")
        stream.close = MagicMock()
        stream.release_conn = MagicMock()

        mock_storage.bucket_name = "attilan-evidence-worm"
        mock_storage.get_object.return_value = stream

        mock_conn = AsyncMock()
        mock_conn.fetchrow.return_value = {
            "source_id": source_id,
            "source_type": "COURT_ORDER",
            "document_reference": "Ref-IO",
            "issuing_authority": "Sessions Court",
            "publication_date": date(2026, 4, 15),
            "ingestion_timestamp": datetime.now(),
            "storage_uri": "s3://attilan-evidence-worm/evidence/2026/order.pdf",
            "sha256_hash": "a" * 64,
            "blake3_hash": "b" * 64,
            "uploaded_by_user_id": uuid.uuid4(),
            "upload_status": "STORED_COMPLIANCE_LOCK",
        }

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 503
            stream.close.assert_called_once()
            stream.release_conn.assert_called_once()
