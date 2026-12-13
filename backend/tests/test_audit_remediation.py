from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
import hashlib
import io
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

from blake3 import blake3
from httpx import ASGITransport, AsyncClient
from minio.error import S3Error
import pytest

from backend.app.config import settings
from backend.app.daemons.hash_broadcaster import (
    GENESIS_HASH,
    HashChainVerificationError,
    SequentialHashChainBroadcaster,
)
from backend.app.main import app, lifespan
from backend.app.services.disambiguation import (
    BengaliDisambiguationEvaluator,
    BengaliPhoneticEngine,
)
from backend.app.services.storage import MinioWORMStorage
from backend.tests.conftest import auth_headers, issue_token


def _make_ledger_row(
    leaf_index: int,
    preceding_leaf_hash: str,
    *,
    action_type: str = "INSERT",
    target_table: str = "source_registry",
    ts_str: str = "2026-11-05 12:00:00+00",
    tamper_current_hash: str | None = None,
) -> dict:
    target_uuid = str(uuid.uuid4())
    actor_id = str(uuid.uuid4())
    client_ip = "127.0.0.1"
    data_hash = hashlib.sha256(f"payload-{leaf_index}".encode("utf-8")).hexdigest()
    envelope = (
        f"{leaf_index}{ts_str}{action_type}{target_table}"
        f"{target_uuid}{actor_id}{client_ip}{data_hash}{preceding_leaf_hash}"
    )
    computed_hash = hashlib.sha256(envelope.encode("utf-8")).hexdigest()
    return {
        "leaf_index": leaf_index,
        "timestamp": datetime(2026, 11, 5, 12, 0, 0, tzinfo=timezone.utc),
        "timestamp_raw": ts_str,
        "action_type": action_type,
        "target_table": target_table,
        "target_uuid": target_uuid,
        "actor_user_id": actor_id,
        "client_ip": client_ip,
        "client_ip_raw": client_ip,
        "data_payload_hash": data_hash,
        "preceding_leaf_hash": preceding_leaf_hash,
        "current_leaf_hash": tamper_current_hash or computed_hash,
    }


def _make_stream(data: bytes) -> MagicMock:
    buf = io.BytesIO(data)
    stream = MagicMock()
    stream.read.side_effect = buf.read
    stream.close = MagicMock()
    stream.release_conn = MagicMock()
    return stream


@pytest.mark.asyncio
class TestMission1DurableQuarantine:
    """Evidentiary status control, fail-closed quarantine, and court order verification."""

    async def test_caller_cannot_directly_pass_judicial_status(self):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            headers = auth_headers(uuid.uuid4(), ["criminal:write"])
            payload = {
                "parent_case_number": "Khulna PS Case 101/2026",
                "event_type": "FIR_REGISTRATION",
                "thana_jurisdiction": "Labanchora",
                "district": "Khulna",
                "event_date": "2026-06-01",
                "primary_source_id": str(uuid.uuid4()),
                "procedural_weight": "JUDICIAL_ACQUITTAL",
                "event_summary": "Attempting caller direct judicial acquittal assertion.",
            }
            resp = await client.post("/events/create", json=payload, headers=headers)
            assert resp.status_code == 403
            assert "CALLER_EVIDENTIARY_BYPASS_PROHIBITED" in resp.json()["detail"]

    @patch("backend.app.routers.events.db_manager")
    async def test_quarantine_db_failure_returns_503_fail_closed(self, mock_db_manager):
        @asynccontextmanager
        async def failing_conn_ctx(**kwargs):
            raise OSError("PostgreSQL unavailable")
            yield  # pragma: no cover

        mock_db_manager.connection = failing_conn_ctx

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            payload = {
                "parent_case_number": "Khulna PS Case 202/2026",
                "event_type": "FIR_REGISTRATION",
                "thana_jurisdiction": "Labanchora",
                "district": "Khulna",
                "event_date": "2026-06-01",
                "primary_source_id": str(uuid.uuid4()),
                "procedural_weight": "FIR_COGNIZANCE",
                "event_summary": "Unverified FIR when DB is offline.",
                "judicial_validation_token": None,
            }
            resp = await client.post(
                "/events/create",
                json=payload,
                headers=auth_headers(uuid.uuid4(), ["criminal:write"]),
            )
            assert resp.status_code == 503
            assert "QUARANTINE PERSISTENCE FAILED" in resp.json()["detail"]

    @patch("backend.app.routers.events.db_manager")
    async def test_tombstone_rejects_non_court_order_source(self, mock_db_manager):
        mock_conn = AsyncMock()
        tx_mock = MagicMock()
        tx_mock.__aenter__ = AsyncMock(return_value=None)
        tx_mock.__aexit__ = AsyncMock(return_value=None)
        mock_conn.transaction = MagicMock(return_value=tx_mock)

        mock_conn.fetchrow.side_effect = [
            {
                "event_id": uuid.uuid4(),
                "parent_case_number": "Khulna Case 12",
                "thana_jurisdiction": "Labanchora",
                "district": "Khulna",
                "procedural_weight": "FIR_COGNIZANCE",
                "is_superseded": False,
            },
            None,
        ]

        @asynccontextmanager
        async def mock_conn_ctx(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_conn_ctx

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post(
                f"/events/{uuid.uuid4()}/tombstone_and_supersede",
                json={
                    "legal_justification": "Sessions Court Judgment 45/2026",
                    "court_order_source_id": str(uuid.uuid4()),
                    "new_event_type": "JUDICIAL_VERDICT",
                    "new_procedural_weight": "JUDICIAL_ACQUITTAL",
                    "new_event_summary": "Acquitted",
                    "new_event_date": "2026-07-01",
                },
                headers=auth_headers(uuid.uuid4(), ["criminal:write"]),
            )
            assert resp.status_code == 400
            assert "source_type = 'COURT_ORDER'" in resp.json()["detail"]


@pytest.mark.asyncio
class TestMission2FourEyesEnforcement:
    """SQL layer four-eyes token bindings."""

    @patch("backend.app.routers.entity.db_manager")
    async def test_dual_key_rejects_identical_token_or_user(self, mock_db_manager):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            user_id = uuid.uuid4()
            headers = auth_headers(user_id, ["entity:resolve"])
            headers["X-Dual-Control-Authorization"] = f"Bearer {issue_token(user_id, ['entity:resolve'])}"
            payload = {
                "entity_a_id": str(uuid.uuid4()),
                "entity_b_id": str(uuid.uuid4()),
                "source_document_id": str(uuid.uuid4()),
                "contextual_label": "ATTEMPTED SINGLE USER DUAL KEY",
                "confidence_score": 0.95,
            }
            resp = await client.post("/entity/resolve_conflict", json=payload, headers=headers)
            assert resp.status_code == 403


class TestMission3SequentialAuditLedger:
    """Sequential hash-chain cursor persistence, cross-batch verification, and failure rejection."""

    def test_broadcaster_cursor_persists_index_and_hash(self, tmp_path):
        cursor_file = tmp_path / "broadcaster_cursor.json"
        broadcaster = SequentialHashChainBroadcaster(
            database_url="postgresql://fake@localhost/fake",
            signing_key="test-key",
            cursor_file_path=str(cursor_file),
        )
        expected_hash = "a" * 64
        broadcaster.commit_cursor(10, expected_hash)
        assert broadcaster.get_last_cursor() == (10, expected_hash)

    def test_empty_signing_key_raises_value_error(self, tmp_path):
        with pytest.raises(ValueError, match="signing_key"):
            SequentialHashChainBroadcaster(
                database_url="postgresql://fake@localhost/fake",
                signing_key="",
                cursor_file_path=str(tmp_path / "cursor.json"),
            )

        broadcaster = SequentialHashChainBroadcaster(
            database_url="postgresql://fake@localhost/fake",
            signing_key="valid-key",
            cursor_file_path=str(tmp_path / "cursor.json"),
        )
        broadcaster.signing_key = ""
        with pytest.raises(ValueError, match="signing_key"):
            broadcaster.compute_hmac_signature(b"payload")

    @pytest.mark.asyncio
    async def test_cross_batch_execute_broadcast_cycle_succeeds_and_advances_cursor(self, tmp_path):
        cursor_file = tmp_path / "broadcaster_cursor.json"
        broadcaster = SequentialHashChainBroadcaster(
            database_url="postgresql://fake@localhost/fake",
            signing_key="test-hmac-key",
            remote_webhook_url="https://witness.example.invalid/hook",
            cursor_file_path=str(cursor_file),
        )

        row1 = _make_ledger_row(1, GENESIS_HASH)
        row2 = _make_ledger_row(2, row1["current_leaf_hash"])
        row3 = _make_ledger_row(3, row2["current_leaf_hash"])
        row4 = _make_ledger_row(4, row3["current_leaf_hash"])

        mock_conn = AsyncMock()
        tx_mock = MagicMock()
        tx_mock.__aenter__ = AsyncMock(return_value=None)
        tx_mock.__aexit__ = AsyncMock(return_value=None)
        mock_conn.transaction = MagicMock(return_value=tx_mock)
        mock_conn.fetch.side_effect = [[row1, row2], [row3, row4]]

        pool = MagicMock()
        acquire_ctx = MagicMock()
        acquire_ctx.__aenter__ = AsyncMock(return_value=mock_conn)
        acquire_ctx.__aexit__ = AsyncMock(return_value=None)
        pool.acquire.return_value = acquire_ctx

        http_client = AsyncMock()
        http_client.post.return_value = MagicMock(status_code=200)

        await broadcaster.execute_broadcast_cycle(pool, http_client)
        assert broadcaster.get_last_cursor() == (2, row2["current_leaf_hash"])
        assert http_client.post.call_count == 1

        await broadcaster.execute_broadcast_cycle(pool, http_client)
        assert broadcaster.get_last_cursor() == (4, row4["current_leaf_hash"])
        assert http_client.post.call_count == 2

    @pytest.mark.asyncio
    async def test_cross_batch_preceding_hash_mismatch_rejects_batch2(self, tmp_path):
        cursor_file = tmp_path / "broadcaster_cursor.json"
        broadcaster = SequentialHashChainBroadcaster(
            database_url="postgresql://fake@localhost/fake",
            signing_key="test-hmac-key",
            remote_webhook_url="https://witness.example.invalid/hook",
            cursor_file_path=str(cursor_file),
        )

        row1 = _make_ledger_row(1, GENESIS_HASH)
        row2 = _make_ledger_row(2, row1["current_leaf_hash"])
        # Batch 2 row 3 points to wrong predecessor hash instead of row2["current_leaf_hash"]
        bad_row3 = _make_ledger_row(3, "e" * 64)

        mock_conn = AsyncMock()
        tx_mock = MagicMock()
        tx_mock.__aenter__ = AsyncMock(return_value=None)
        tx_mock.__aexit__ = AsyncMock(return_value=None)
        mock_conn.transaction = MagicMock(return_value=tx_mock)
        mock_conn.fetch.side_effect = [[row1, row2], [bad_row3]]

        pool = MagicMock()
        acquire_ctx = MagicMock()
        acquire_ctx.__aenter__ = AsyncMock(return_value=mock_conn)
        acquire_ctx.__aexit__ = AsyncMock(return_value=None)
        pool.acquire.return_value = acquire_ctx

        http_client = AsyncMock()
        http_client.post.return_value = MagicMock(status_code=200)

        await broadcaster.execute_broadcast_cycle(pool, http_client)
        assert broadcaster.get_last_cursor() == (2, row2["current_leaf_hash"])

        with pytest.raises(HashChainVerificationError, match="Predecessor hash mismatch"):
            await broadcaster.execute_broadcast_cycle(pool, http_client)

        assert http_client.post.call_count == 1
        assert broadcaster.get_last_cursor() == (2, row2["current_leaf_hash"])

    @pytest.mark.asyncio
    async def test_cross_batch_index_gap_rejects_batch2(self, tmp_path):
        cursor_file = tmp_path / "broadcaster_cursor.json"
        broadcaster = SequentialHashChainBroadcaster(
            database_url="postgresql://fake@localhost/fake",
            signing_key="test-hmac-key",
            remote_webhook_url="https://witness.example.invalid/hook",
            cursor_file_path=str(cursor_file),
        )

        row1 = _make_ledger_row(1, GENESIS_HASH)
        row2 = _make_ledger_row(2, row1["current_leaf_hash"])
        gap_row4 = _make_ledger_row(4, row2["current_leaf_hash"])

        mock_conn = AsyncMock()
        tx_mock = MagicMock()
        tx_mock.__aenter__ = AsyncMock(return_value=None)
        tx_mock.__aexit__ = AsyncMock(return_value=None)
        mock_conn.transaction = MagicMock(return_value=tx_mock)
        mock_conn.fetch.side_effect = [[row1, row2], [gap_row4]]

        pool = MagicMock()
        acquire_ctx = MagicMock()
        acquire_ctx.__aenter__ = AsyncMock(return_value=mock_conn)
        acquire_ctx.__aexit__ = AsyncMock(return_value=None)
        pool.acquire.return_value = acquire_ctx

        http_client = AsyncMock()
        http_client.post.return_value = MagicMock(status_code=200)

        await broadcaster.execute_broadcast_cycle(pool, http_client)
        with pytest.raises(HashChainVerificationError, match="Sequence gap"):
            await broadcaster.execute_broadcast_cycle(pool, http_client)

        assert http_client.post.call_count == 1
        assert broadcaster.get_last_cursor() == (2, row2["current_leaf_hash"])

    @pytest.mark.asyncio
    async def test_mid_batch_tampering_rejects_entire_batch_without_prefix_broadcast(self, tmp_path):
        cursor_file = tmp_path / "broadcaster_cursor.json"
        broadcaster = SequentialHashChainBroadcaster(
            database_url="postgresql://fake@localhost/fake",
            signing_key="test-hmac-key",
            remote_webhook_url="https://witness.example.invalid/hook",
            cursor_file_path=str(cursor_file),
        )

        row1 = _make_ledger_row(1, GENESIS_HASH)
        row2 = _make_ledger_row(2, row1["current_leaf_hash"])
        row3_tampered = _make_ledger_row(3, row2["current_leaf_hash"], tamper_current_hash="f" * 64)
        row4 = _make_ledger_row(4, "f" * 64)
        row5 = _make_ledger_row(5, row4["current_leaf_hash"])

        mock_conn = AsyncMock()
        tx_mock = MagicMock()
        tx_mock.__aenter__ = AsyncMock(return_value=None)
        tx_mock.__aexit__ = AsyncMock(return_value=None)
        mock_conn.transaction = MagicMock(return_value=tx_mock)
        mock_conn.fetch.return_value = [row1, row2, row3_tampered, row4, row5]

        pool = MagicMock()
        acquire_ctx = MagicMock()
        acquire_ctx.__aenter__ = AsyncMock(return_value=mock_conn)
        acquire_ctx.__aexit__ = AsyncMock(return_value=None)
        pool.acquire.return_value = acquire_ctx

        http_client = AsyncMock()

        with pytest.raises(HashChainVerificationError, match="digest mismatch"):
            await broadcaster.execute_broadcast_cycle(pool, http_client)

        assert http_client.post.call_count == 0
        assert broadcaster.get_last_cursor() == (0, GENESIS_HASH)


class TestMission5DefeatFalseEquivalence:
    """No name collapse dicts, explicit insufficient data flags."""

    def test_mahmud_does_not_collapse_to_mohammad(self):
        norm_mahmud = BengaliPhoneticEngine.normalize_text("মাহমুদ হাসান")
        assert "মোহাম্মদ" not in norm_mahmud
        assert "মাহমুদ" in norm_mahmud

    def test_missing_data_outputs_insufficient_data_flag_not_05(self):
        candidate = BengaliDisambiguationEvaluator.evaluate_pair(
            target_entity_id=str(uuid.uuid4()),
            name_bn_1="রফিকুল ইসলাম",
            father_name_bn_1=None,
            thana_1=None,
            age_1=35,
            cand_entity_id=str(uuid.uuid4()),
            name_bn_2="রফিকুল ইসলাম",
            name_en_2="Rafiqul Islam",
            father_name_bn_2="আব্দুর রহমান",
            thana_2="Labanchora",
            age_2=35,
        )

        assert candidate.insufficient_data is True
        assert candidate.father_name_insufficient_data is True
        assert candidate.thana_insufficient_data is True
        assert candidate.father_name_sim == 0.0
        assert candidate.thana_match_score == 0.0

    @patch("backend.app.routers.entity.db_manager")
    @pytest.mark.asyncio
    async def test_entity_search_endpoint(self, mock_db_manager):
        mock_conn = AsyncMock()
        mock_conn.fetch.return_value = [
            {
                "entity_id": uuid.uuid4(),
                "primary_name_bn": "রফিকুল ইসলাম",
                "primary_name_en": "Rafiqul Islam",
                "father_name_bn": "আব্দুর রহমান",
                "thana_jurisdiction": "Labanchora",
                "age": 40,
                "match_score": 0.95,
            }
        ]

        @asynccontextmanager
        async def mock_conn_ctx(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_conn_ctx

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                "/entity/search?q=Rafiqul",
                headers=auth_headers(uuid.uuid4(), ["entity:read"]),
            )
            assert resp.status_code == 200
            results = resp.json()
            assert len(results) == 1
            assert results[0]["primary_name_bn"] == "রফিকুল ইসলাম"
            assert results[0]["match_score"] == 0.95


@pytest.mark.asyncio
class TestMission6HealthAndSensitiveExportAudit:
    """Health checks (DB + WORM retention), startup fail-closed behavior, and export auditing."""

    @patch("backend.app.main.db_manager")
    async def test_lifespan_fails_when_db_unreachable(self, mock_db):
        mock_db.connect = AsyncMock(side_effect=RuntimeError("DB unreachable"))
        mock_db.disconnect = AsyncMock()
        with patch.object(settings, "ALLOW_DEGRADED_STARTUP", False):
            with pytest.raises(RuntimeError, match="PostgreSQL connection failed"):
                async with lifespan(app):
                    pass

    @patch("backend.app.main.db_manager")
    @patch("backend.app.main.storage_service")
    async def test_health_check_returns_503_on_db_down(self, mock_storage, mock_db):
        mock_db.execute = AsyncMock(side_effect=RuntimeError("DB Connection Lost"))
        mock_storage.verify_worm_compliance.return_value = {
            "object_lock_enabled": True,
            "retention_mode": "COMPLIANCE",
        }

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get("/health")
            assert resp.status_code == 503
            assert resp.json()["detail"]["status"] == "DEGRADED"

    @patch("backend.app.main.db_manager")
    @patch("backend.app.main.storage_service")
    async def test_health_check_returns_503_on_minio_or_retention_missing(self, mock_storage, mock_db):
        mock_db.execute = AsyncMock(return_value="SELECT 1")
        mock_storage.verify_worm_compliance.side_effect = RuntimeError(
            "Bucket 'attilan' lacks active COMPLIANCE default retention"
        )

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get("/health")
            assert resp.status_code == 503
            assert resp.json()["detail"]["status"] == "DEGRADED"
            assert "COMPLIANCE" in resp.json()["detail"]["failures"][0]

    @patch("backend.app.main.db_manager")
    @patch("backend.app.main.storage_service")
    async def test_health_check_returns_200_when_db_and_worm_operational(self, mock_storage, mock_db):
        mock_db.execute = AsyncMock(return_value="SELECT 1")
        mock_storage.verify_worm_compliance.return_value = {
            "object_lock_enabled": True,
            "retention_mode": "COMPLIANCE",
            "duration": 3650,
            "duration_unit": "Days",
        }

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get("/health")
            assert resp.status_code == 200
            body = resp.json()
            assert body["status"] == "OPERATIONAL"
            assert body["worm"]["retention_mode"] == "COMPLIANCE"
            assert "compliance" not in body

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_sensitive_export_audits_to_ledger(self, mock_db_manager, mock_storage):
        source_id = uuid.uuid4()
        now = datetime.now()
        payload_bytes = b"Verified S3 evidence bytes"
        mock_storage.bucket_name = "bucket"
        mock_storage.get_object.return_value = _make_stream(payload_bytes)

        mock_conn = AsyncMock()
        mock_conn.fetchrow.side_effect = [
            {
                "source_id": source_id,
                "source_type": "COURT_ORDER",
                "document_reference": "Sessions Case No. 12/2026",
                "issuing_authority": "Sessions Court Khulna",
                "publication_date": date(2026, 4, 15),
                "ingestion_timestamp": now,
                "storage_uri": "s3://bucket/order.pdf",
                "sha256_hash": hashlib.sha256(payload_bytes).hexdigest(),
                "blake3_hash": blake3(payload_bytes).hexdigest(),
                "uploaded_by_user_id": uuid.uuid4(),
                "upload_status": "STORED_COMPLIANCE_LOCK",
            },
            None,
        ]

        @asynccontextmanager
        async def mock_conn_ctx(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_conn_ctx

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 200
            mock_conn.execute.assert_called_with(
                "SELECT log_sensitive_export_audit('source_registry', $1, $2)",
                source_id,
                "json",
            )

    @patch("backend.app.routers.export.storage_service")
    @patch("backend.app.routers.export.db_manager")
    async def test_sensitive_export_fails_closed_412_on_audit_error(self, mock_db_manager, mock_storage):
        """Export raises HTTP 412 if audit log insert fails."""
        source_id = uuid.uuid4()
        now = datetime.now()
        payload_bytes = b"Verified S3 evidence bytes"
        mock_storage.bucket_name = "bucket"
        mock_storage.get_object.return_value = _make_stream(payload_bytes)

        mock_conn = AsyncMock()
        mock_conn.fetchrow.side_effect = [
            {
                "source_id": source_id,
                "source_type": "COURT_ORDER",
                "document_reference": "Sessions Case No. 12/2026",
                "issuing_authority": "Sessions Court Khulna",
                "publication_date": date(2026, 4, 15),
                "ingestion_timestamp": now,
                "storage_uri": "s3://bucket/order.pdf",
                "sha256_hash": hashlib.sha256(payload_bytes).hexdigest(),
                "blake3_hash": blake3(payload_bytes).hexdigest(),
                "uploaded_by_user_id": uuid.uuid4(),
                "upload_status": "STORED_COMPLIANCE_LOCK",
            },
            None,
        ]
        mock_conn.execute.side_effect = RuntimeError("Ledger lock contention or write failure")

        @asynccontextmanager
        async def mock_conn_ctx(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_conn_ctx

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{source_id}",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 412
            assert "Mandatory audit trail insertion failed" in resp.json()["detail"]


class TestMission7InputAndStorageGuards:
    """Verifies query validation, batch limits, upload caps, and S3 error handling."""

    @pytest.mark.asyncio
    async def test_search_rejects_empty_whitespace_query_400(self):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            headers = auth_headers(uuid.uuid4(), ["entity:read"])
            resp = await client.get("/entity/search?q=%20%20%20", headers=headers)
            assert resp.status_code == 400
            assert "non-whitespace" in resp.json()["detail"]

    @pytest.mark.asyncio
    async def test_disambiguation_rejects_empty_whitespace_bn_query_400(self):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            headers = auth_headers(uuid.uuid4(), ["entity:read"])
            payload = {
                "primary_name_bn": "    ",
                "primary_name_en": "Test",
            }
            resp = await client.post("/entity/evaluate_disambiguation", json=payload, headers=headers)
            assert resp.status_code == 400
            assert "primary_name_bn" in resp.json()["detail"]

    def test_calculate_batch_integrity_rejects_sequence_gap(self):
        broadcaster = SequentialHashChainBroadcaster(
            database_url="postgresql://fake@localhost/fake",
            signing_key="audit-key-test",
        )
        batch = [
            {"leaf_index": 1, "current_leaf_hash": "a" * 64, "data_payload_hash": "d" * 64},
            {"leaf_index": 3, "current_leaf_hash": "b" * 64, "data_payload_hash": "e" * 64},
        ]
        with pytest.raises(HashChainVerificationError, match="HASH_CHAIN_VERIFICATION_FAILED"):
            broadcaster.calculate_batch_integrity(batch)

    def test_calculate_batch_integrity_enforces_batch_limit(self):
        broadcaster = SequentialHashChainBroadcaster(
            database_url="postgresql://fake@localhost/fake",
            signing_key="audit-key-test",
        )
        oversized_batch = [{"leaf_index": i, "current_leaf_hash": "a" * 64} for i in range(1, 52)]
        with pytest.raises(ValueError, match="50-record limit"):
            broadcaster.calculate_batch_integrity(oversized_batch)

    @pytest.mark.asyncio
    async def test_ingest_rejects_oversized_upload_413(self):
        transport = ASGITransport(app=app)
        with patch.object(settings, "MAX_UPLOAD_BYTES", 16):
            async with AsyncClient(transport=transport, base_url="http://test") as client:
                files = {"file": ("oversized.pdf", b"X" * 32, "application/pdf")}
                data = {
                    "source_type": "COURT_ORDER",
                    "document_reference": "Ref-413",
                    "issuing_authority": "Auth",
                    "publication_date": "2026-05-12",
                }
                resp = await client.post(
                    "/ingest",
                    files=files,
                    data=data,
                    headers=auth_headers(uuid.uuid4(), ["evidence:ingest"]),
                )
                assert resp.status_code == 413

    @pytest.mark.asyncio
    async def test_invalid_hex_source_signature_rejected_422(self):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            files = {"file": ("test.pdf", b"Content", "application/pdf")}
            data = {
                "source_type": "COURT_ORDER",
                "document_reference": "Ref-101",
                "issuing_authority": "Auth",
                "publication_date": "2026-05-12",
                "source_signature": "NOT_VALID_HEX_ZZZ!!",
            }
            resp = await client.post(
                "/ingest",
                files=files,
                data=data,
                headers=auth_headers(uuid.uuid4(), ["evidence:ingest"]),
            )
            assert resp.status_code == 422
            assert "hexadecimal bytes" in resp.json()["detail"]

    @pytest.mark.asyncio
    async def test_unsupported_export_format_rejected_422(self):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.get(
                f"/export/certificate/{uuid.uuid4()}?format=xml",
                headers=auth_headers(uuid.uuid4(), ["evidence:export"]),
            )
            assert resp.status_code == 422
            assert "Unsupported export format" in resp.json()["detail"]

    def test_storage_object_name_normalization_and_error_propagation(self):
        assert MinioWORMStorage._normalize_object_name("evidence/2026/test.pdf") == "evidence/2026/test.pdf"
        assert MinioWORMStorage._normalize_object_name("evidence\\2026\\test.pdf") == "evidence/2026/test.pdf"
        assert MinioWORMStorage._normalize_object_name("/evidence/../2026/./test.pdf") == "evidence/2026/test.pdf"
        with pytest.raises(ValueError):
            MinioWORMStorage._normalize_object_name("/../..")

        storage = MinioWORMStorage()
        storage.bucket_name = "attilan-evidence-worm"
        mock_client = MagicMock()
        mock_client.bucket_exists.return_value = False
        mock_client.make_bucket.side_effect = S3Error(
            code="AccessDenied",
            message="Denied",
            resource="attilan-evidence-worm",
            request_id="r1",
            host_id="h1",
            response=None,
        )
        storage.client = mock_client
        with pytest.raises(S3Error):
            storage.ensure_bucket_exists()
