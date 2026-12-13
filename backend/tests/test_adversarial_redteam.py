from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from difflib import SequenceMatcher
import hashlib
import logging
import os
from unittest.mock import AsyncMock, patch
import uuid

import asyncpg
from httpx import ASGITransport, AsyncClient
import pytest
import pytest_asyncio

from backend.app.main import app
from backend.app.services.disambiguation import (
    BengaliDisambiguationEvaluator,
    BengaliPhoneticEngine,
    commit_same_as_link,
)
from backend.tests.conftest import auth_headers

# Core connection string to test PostgreSQL 17 DB containing Stage 1 Schema.
TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL", "postgres://postgres:postgres@localhost:5432/attilan_test")


@pytest_asyncio.fixture(scope="function")
async def live_db_conn():
    """Establish a direct, low-level asyncpg connection mimicking DBA terminal access."""
    try:
        conn = await asyncpg.connect(TEST_DATABASE_URL)
    except (OSError, asyncpg.PostgresError) as exc:
        pytest.skip(f"Live PostgreSQL unavailable for adversarial DDL tests: {exc}")
    await conn.execute(
        "SELECT set_config('app.current_actor_id', $1, false)",
        str(uuid.uuid4()),
    )
    await conn.execute(
        "SELECT set_config('app.current_clearances', $1, false)",
        '["criminal:write","entity:resolve","evidence:ingest"]',
    )
    yield conn
    await conn.close()


# ==============================================================================
# CLASS 1: TestRT01UnverifiedIntakeQuarantine (Threat RT-01, SECURITY.md)
# ==============================================================================
@pytest.mark.asyncio
class TestRT01UnverifiedFIRIntake:
    """
    RT-01: Caller submits an FIR_REGISTRATION without a judicial_validation_token.
    The endpoint must route the submission into quarantine_intake as UNVERIFIED_ALLEGATION.
    """

    @patch("backend.app.routers.events.db_manager")
    async def test_unverified_fir_quarantine(self, mock_db_manager, caplog):
        caplog.set_level(logging.WARNING)
        user_uuid = str(uuid.uuid4())

        mock_conn = AsyncMock()

        @asynccontextmanager
        async def mock_connection(**kwargs):
            yield mock_conn

        mock_db_manager.connection = mock_connection

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            headers = auth_headers(uuid.UUID(user_uuid), ["criminal:write"])
            spoofed_actor = str(uuid.uuid4())
            # Spoofed identity header must be ignored; JWT sub is the only actor source.
            headers["X-Actor-User-Id"] = spoofed_actor
            payload = {
                "parent_case_number": "Khulna PS Case No. 99(09)2026",
                "event_type": "FIR_REGISTRATION",
                "thana_jurisdiction": "Labanchora KMP",
                "district": "Khulna",
                "event_date": "2026-09-15",
                "primary_source_id": str(uuid.uuid4()),
                "procedural_weight": "FIR_COGNIZANCE",
                "event_summary": "Unverified allegation missing court registry token.",
                "judicial_validation_token": None,
            }

            resp = await client.post("/events/create", json=payload, headers=headers)
            assert resp.status_code == 201, f"Expected 201 Created but got {resp.status_code}"

            data = resp.json()
            assert data["procedural_weight"] == "UNVERIFIED_ALLEGATION"
            assert data["quarantined"] is True
            assert data.get("active_event_id") is None
            assert mock_conn.execute.called
            assert "INSERT INTO quarantine_intake" in mock_conn.execute.call_args.args[0]

            assert user_uuid in caplog.text
            assert spoofed_actor not in caplog.text
            assert data["actor_user_id"] == user_uuid


# ==============================================================================
# CLASS 2: TestRT02RogueDBADestructiveAction (Threat RT-02, SECURITY.md)
# ==============================================================================
@pytest.mark.asyncio
class TestRT02RogueDBADestructiveAction:
    """
    RT-02: LIVE EXECUTION TEST. Tests Stage 1 DDL and trigger protections against
    direct TRUNCATE and DELETE statements on PostgreSQL.
    """

    async def test_live_dba_truncate_audit_ledger_blocked(self, live_db_conn: asyncpg.Connection):
        """Direct TRUNCATE on audit_merkle_ledger must be blocked by PostgreSQL triggers/privileges."""
        with pytest.raises((asyncpg.exceptions.InsufficientPrivilegeError, asyncpg.exceptions.RaiseError)) as exc_info:
            await live_db_conn.execute("TRUNCATE TABLE audit_merkle_ledger CASCADE;")

        error_msg = str(exc_info.value).lower()
        assert any(x in error_msg for x in ["permission denied", "prohibited", "cannot truncate", "append-only"]), (
            f"Postgres accepted a TRUNCATE command on the audit ledger. Output: {error_msg}"
        )

    async def test_live_dba_hard_delete_criminal_events_blocked(self, live_db_conn: asyncpg.Connection):
        """Direct DELETE on criminal_events must be blocked by soft-tombstone trigger."""
        source_id = uuid.uuid4()
        user_id = uuid.uuid4()
        event_id = uuid.uuid4()
        sha256_dummy = hashlib.sha256(f"seed_rt02_{source_id}".encode("utf-8")).hexdigest()
        blake3_dummy = hashlib.sha256(f"seed_rt02_b3_{source_id}".encode("utf-8")).hexdigest()

        await live_db_conn.execute(
            """
            INSERT INTO source_registry (
                source_id, source_type, document_reference, issuing_authority,
                publication_date, storage_uri, sha256_hash, blake3_hash, uploaded_by_user_id
            ) VALUES ($1, 'POLICE_FIR', 'REF-RT02-EVIDENCE', 'Labanchora Police Station', '2026-04-10', 's3://evidence/rt02.pdf', $2, $3, $4);
            """,
            source_id,
            sha256_dummy,
            blake3_dummy,
            user_id,
        )

        await live_db_conn.execute(
            """
            INSERT INTO criminal_events (
                event_id, parent_case_number, event_type, thana_jurisdiction,
                district, event_date, primary_source_id, procedural_weight, event_summary
            ) VALUES ($1, 'Khulna Sadar PS Case No. 44(04)2026', 'FIR_REGISTRATION', 'Labanchora KMP', 'Khulna', '2026-04-10', $2, 'FIR_COGNIZANCE', 'Seed event for hard-delete trigger verification');
            """,
            event_id,
            source_id,
        )

        with pytest.raises((asyncpg.exceptions.InsufficientPrivilegeError, asyncpg.exceptions.RaiseError)) as exc_info:
            await live_db_conn.execute("DELETE FROM criminal_events WHERE event_id = $1;", event_id)

        error_msg = str(exc_info.value).lower()
        assert any(x in error_msg for x in ["permission denied", "soft-tombstone required", "evidentiary integrity violation"]), (
            "System allowed hard data removal on criminal_events."
        )


# ==============================================================================
# CLASS 3: TestRT03TransliterationCollision (Threat RT-03, SECURITY.md)
# ==============================================================================
@pytest.mark.asyncio
class TestRT03TransliterationCollision:
    """
    RT-03: Closely transliterated Bengali naming overlap routes to human queue only.
    """

    async def test_transliteration_collision_routing(self):
        name_1 = "Qazi Rashidul"
        name_2 = "Kazi Rashidul"

        hash_1 = BengaliPhoneticEngine.generate_phonetic_hash(name_1)
        hash_2 = BengaliPhoneticEngine.generate_phonetic_hash(name_2)
        similarity = SequenceMatcher(None, hash_1, hash_2).ratio()

        assert similarity >= 0.80, f"Phonetic baseline engine failure. Expected >=0.80, got {similarity}"

        uuid_a = str(uuid.uuid4())
        uuid_b = str(uuid.uuid4())

        candidate = BengaliDisambiguationEvaluator.evaluate_pair(
            target_entity_id=uuid_a,
            name_bn_1="কাজী রাশিদুল",
            father_name_bn_1="আব্দুল বারী",
            thana_1="Khulna Sadar",
            age_1=35,
            cand_entity_id=uuid_b,
            name_bn_2="কাজী রাশিদুল",
            name_en_2=name_2,
            father_name_bn_2="আব্দুল বারী",
            thana_2="Khulna Sadar",
            age_2=36,
        )

        assert candidate.action == "ROUTE_TO_QUEUE"
        assert candidate.action != "AUTO_MERGE"
        assert uuid_a != uuid_b


# ==============================================================================
# CLASS 4: TestRT04FalseIdentityMerge (Threat RT-04, SECURITY.md)
# ==============================================================================
@pytest.mark.asyncio
class TestRT04FalseIdentityMerge:
    """
    RT-04: Divergent personal attributes block candidate recommendation; manual
    resolution creates a SAME_AS edge without mutating underlying entity nodes.
    """

    async def test_divergent_identity_merge_blocked(self):
        candidate = BengaliDisambiguationEvaluator.evaluate_pair(
            target_entity_id=str(uuid.uuid4()),
            name_bn_1="মোঃ রফিকুল ইসলাম",
            father_name_bn_1="মরহুম আব্দুল আলী",
            thana_1="Khalishpur",
            age_1=42,
            cand_entity_id=str(uuid.uuid4()),
            name_bn_2="মোঃ রফিকুল ইসলাম",
            name_en_2="Md. Rafiqul Islam",
            father_name_bn_2="সিরাজুদ্দীন",
            thana_2="Sonadanga",
            age_2=31,
        )

        assert candidate.action == "BLOCKED_DIVERGENCE"
        assert "father_name" in str(candidate.divergence_flags)

    async def test_manual_override_never_mutates_source_node(self, live_db_conn: asyncpg.Connection):
        e_uuid_1 = str(uuid.uuid4())
        e_uuid_2 = str(uuid.uuid4())
        source_doc = str(uuid.uuid4())
        user_uuid = str(uuid.uuid4())

        doc_sha = hashlib.sha256(f"seed_rt04_{source_doc}".encode("utf-8")).hexdigest()
        doc_blake = hashlib.sha256(f"seed_rt04_b3_{source_doc}".encode("utf-8")).hexdigest()

        await live_db_conn.execute(
            """
            INSERT INTO source_registry (
                source_id, source_type, document_reference, issuing_authority,
                publication_date, storage_uri, sha256_hash, blake3_hash, uploaded_by_user_id
            ) VALUES ($1, 'COURT_ORDER', 'CR-REVISION-2026-101', 'Khulna Sessions Court', '2026-05-18', 's3://evidence/rt04.pdf', $2, $3, $4);
            """,
            uuid.UUID(source_doc),
            doc_sha,
            doc_blake,
            uuid.UUID(user_uuid),
        )

        await live_db_conn.execute(
            """
            INSERT INTO entities (
                entity_id, entity_type, primary_name_bn, primary_name_en, phonetic_hash_bn
            ) VALUES 
                ($1, 'INDIVIDUAL', 'মোঃ রফিকুল ইসলাম', 'Md. Rafiqul Islam', 'R123'),
                ($2, 'INDIVIDUAL', 'রফিকুল ইসলাম', 'Rafiqul Islam', 'R123');
            """,
            uuid.UUID(e_uuid_1),
            uuid.UUID(e_uuid_2),
        )

        result = await commit_same_as_link(
            conn=live_db_conn,
            entity_a_id=e_uuid_1,
            entity_b_id=e_uuid_2,
            source_document_id=source_doc,
            primary_authenticated_user_id=str(uuid.uuid4()),
            secondary_authenticated_user_id=str(uuid.uuid4()),
            contextual_label="MANUAL_MERGE_OFFICER_AUTHORIZED",
        )

        assert result["nodes_deleted"] == 0
        assert result["relationship_type"] == "SAME_AS"
