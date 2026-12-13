from datetime import date
import logging
from typing import Optional
import uuid

import asyncpg
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from backend.app.database import db_manager
from backend.app.auth import AuthenticatedUser, require_clearance

router = APIRouter(prefix="/events", tags=["Documented Events & Soft-Tombstoning"])
logger = logging.getLogger("attilan.events")


class EventCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    parent_case_number: str = Field(..., description="e.g. 'Khulna Sadar PS Case No. 12(05)2025'")
    event_type: str = Field(..., description="'FIR_REGISTRATION', 'BAIL_ORDER', 'CHARGE_SHEET', 'JUDICIAL_VERDICT'")
    thana_jurisdiction: str = Field(..., description="e.g. 'Labanchora KMP'")
    district: str = Field(default="ZONE_ALPHA_7")
    event_date: date
    primary_source_id: uuid.UUID
    procedural_weight: str = Field(
        ...,
        description="'UNVERIFIED_INTELLIGENCE', 'GD_REGISTERED', 'FIR_COGNIZANCE', 'SEIZURE_MANIFEST', 'CHARGE_SHEET_ALLEGED', 'JUDICIAL_CONVICTION', 'JUDICIAL_ACQUITTAL'",
    )
    event_summary: str
    judicial_validation_token: Optional[str] = Field(
        default=None,
        description="District CMM/CJM daily cause-list registry validation token",
    )


class SoftTombstoneRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    legal_justification: str = Field(
        ...,
        description="Citation for superseding record (e.g. 'Certified Court Judgment: Criminal Revision No. 45/2026')",
    )
    court_order_source_id: uuid.UUID = Field(
        ...,
        description="UUID of the court order source in source_registry",
    )
    new_event_type: str = Field(default="JUDICIAL_VERDICT")
    new_procedural_weight: str = Field(
        ...,
        description="Updated weight: typically 'JUDICIAL_ACQUITTAL' or 'JUDICIAL_CONVICTION'",
    )
    new_event_summary: str = Field(..., description="Summary of the superseding judicial disposition")
    new_event_date: date


class TombstoneResponse(BaseModel):
    superseded_v1_event_id: uuid.UUID
    active_v2_event_id: uuid.UUID
    status: str
    legal_justification: str
    previous_procedural_weight: str
    active_procedural_weight: str
    message: str


@router.post("/create", status_code=status.HTTP_201_CREATED)
async def create_event(
    payload: EventCreateRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_clearance("criminal:write")),
):
    """Create a documented event linked to an authenticated source with quarantine intake."""
    actor_id = current_user.user_id
    client_ip = request.client.host if request.client else "127.0.0.1"

    # Callers cannot directly submit adjudicated judicial statuses on intake.
    if payload.procedural_weight in ("JUDICIAL_CONVICTION", "JUDICIAL_ACQUITTAL"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CALLER_EVIDENTIARY_BYPASS_PROHIBITED: Callers cannot directly assert judicial status (JUDICIAL_CONVICTION or JUDICIAL_ACQUITTAL). Judicial status requires a superseding court order transition.",
        )

    token_uuid: Optional[uuid.UUID] = None
    if payload.judicial_validation_token:
        try:
            token_uuid = uuid.UUID(payload.judicial_validation_token)
        except (ValueError, TypeError):
            token_uuid = None

    quarantine_id = uuid.uuid4()

    # Unverified FIR missing a registry validation token must be durably quarantined (fail closed on DB errors).
    if payload.event_type.upper() == "FIR_REGISTRATION" and not token_uuid:
        logger.warning(
            "Quarantined unverified FIR_REGISTRATION for actor %s: missing registry token (case '%s').",
            actor_id,
            payload.parent_case_number,
        )
        try:
            async with db_manager.connection(
                actor_user_id=actor_id,
                actor_clearances=current_user.clearances,
                client_ip=client_ip,
            ) as conn:
                await conn.execute(
                    """
                    INSERT INTO quarantine_intake (
                        quarantine_id, parent_case_number, event_type, thana_jurisdiction,
                        district, event_date, primary_source_id, procedural_weight,
                        event_summary, quarantine_status, quarantine_reason, submitted_by_user_id
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'AWAITING_VERIFICATION', $8, 'AWAITING_VERIFICATION', $9, $10)
                    """,
                    quarantine_id,
                    payload.parent_case_number,
                    payload.event_type,
                    payload.thana_jurisdiction,
                    payload.district,
                    payload.event_date,
                    payload.primary_source_id,
                    payload.event_summary,
                    "Submission quarantined: Unverified FIR missing court registry token.",
                    actor_id,
                )
        except (OSError, asyncpg.PostgresError, RuntimeError) as db_err:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="QUARANTINE PERSISTENCE FAILED: Database unavailable; unverified event rejected.",
            ) from db_err

        return {
            "quarantine_id": quarantine_id,
            "event_id": None,
            "active_event_id": None,
            "status": "QUARANTINED_UNVERIFIED_ALLEGATION",
            "procedural_weight": "UNVERIFIED_ALLEGATION",
            "quarantined": True,
            "actor_user_id": str(actor_id),
            "message": "Submission quarantined: Unverified FIR missing verified court registry token.",
        }

    async with db_manager.connection(
        actor_user_id=actor_id,
        actor_clearances=current_user.clearances,
        client_ip=client_ip,
    ) as conn:
        is_court_token_valid = False
        if token_uuid:
            court_token_rec = await conn.fetchrow(
                "SELECT source_id FROM source_registry WHERE source_id = $1 AND source_type = 'COURT_ORDER'",
                token_uuid,
            )
            if court_token_rec:
                is_court_token_valid = True

        if payload.event_type.upper() == "FIR_REGISTRATION" and not is_court_token_valid:
            logger.warning(
                "Quarantined unverified FIR_REGISTRATION for actor %s: invalid court token (case '%s').",
                actor_id,
                payload.parent_case_number,
            )
            await conn.execute(
                """
                INSERT INTO quarantine_intake (
                    quarantine_id, parent_case_number, event_type, thana_jurisdiction,
                    district, event_date, primary_source_id, procedural_weight,
                    event_summary, quarantine_status, quarantine_reason, submitted_by_user_id
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'AWAITING_VERIFICATION', $8, 'AWAITING_VERIFICATION', $9, $10)
                """,
                quarantine_id,
                payload.parent_case_number,
                payload.event_type,
                payload.thana_jurisdiction,
                payload.district,
                payload.event_date,
                payload.primary_source_id,
                payload.event_summary,
                "Submission quarantined: Unverified FIR missing court registry token.",
                actor_id,
            )
            return {
                "quarantine_id": quarantine_id,
                "event_id": None,
                "active_event_id": None,
                "status": "QUARANTINED_UNVERIFIED_ALLEGATION",
                "procedural_weight": "UNVERIFIED_ALLEGATION",
                "quarantined": True,
                "actor_user_id": str(actor_id),
                "message": "Submission quarantined: Unverified FIR missing verified court registry token.",
            }

        # Record intake in quarantine_intake prior to active event insertion.
        await conn.execute(
            """
            INSERT INTO quarantine_intake (
                quarantine_id, parent_case_number, event_type, thana_jurisdiction,
                district, event_date, primary_source_id, procedural_weight,
                event_summary, quarantine_status, quarantine_reason, submitted_by_user_id
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'AWAITING_VERIFICATION', $10, $11)
            """,
            quarantine_id,
            payload.parent_case_number,
            payload.event_type,
            payload.thana_jurisdiction,
            payload.district,
            payload.event_date,
            payload.primary_source_id,
            payload.procedural_weight,
            payload.event_summary,
            "Initial intake recorded; verifying source provenance.",
            actor_id,
        )

        source_rec = await conn.fetchrow(
            "SELECT source_id, source_type FROM source_registry WHERE source_id = $1",
            payload.primary_source_id,
        )
        if not source_rec:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Referenced primary_source_id not found in Source Registry.",
            )

        if payload.procedural_weight in ("JUDICIAL_CONVICTION", "JUDICIAL_ACQUITTAL"):
            if source_rec["source_type"] != "COURT_ORDER":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Transition to judicial status requires primary_source_id with source_type = 'COURT_ORDER'.",
                )

        event_id = uuid.uuid4()
        query = """
            INSERT INTO criminal_events (
                event_id, parent_case_number, event_type, thana_jurisdiction,
                district, event_date, primary_source_id, procedural_weight,
                event_summary, is_superseded
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::evidentiary_status, $9, FALSE)
            RETURNING event_id, event_date;
        """
        row = await conn.fetchrow(
            query,
            event_id,
            payload.parent_case_number,
            payload.event_type,
            payload.thana_jurisdiction,
            payload.district,
            payload.event_date,
            payload.primary_source_id,
            payload.procedural_weight,
            payload.event_summary,
        )
        return {"event_id": row["event_id"], "status": "ACTIVE_EVENT_RECORDED"}


@router.post("/{event_id}/tombstone_and_supersede", response_model=TombstoneResponse)
async def tombstone_and_supersede_event(
    event_id: uuid.UUID,
    payload: SoftTombstoneRequest,
    request: Request,
    current_user: AuthenticatedUser = Depends(require_clearance("criminal:write")),
) -> TombstoneResponse:
    """
    Soft-tombstone an existing event and record a superseding V2 event:
    1. Lock current V1 event (must exist and not already be superseded).
    2. Insert active V2 event pointing to a COURT_ORDER source.
    3. Invoke supersede_criminal_event(...) atomically to mark V1 superseded.
    """
    actor_id = current_user.user_id
    client_ip = request.client.host if request.client else "127.0.0.1"

    async with db_manager.connection(
        actor_user_id=actor_id,
        actor_clearances=current_user.clearances,
        client_ip=client_ip,
    ) as conn:
        async with conn.transaction():
            v1_row = await conn.fetchrow(
                """
                SELECT event_id, parent_case_number, thana_jurisdiction, district,
                       procedural_weight, is_superseded
                FROM criminal_events
                WHERE event_id = $1 FOR UPDATE;
                """,
                event_id,
            )

            if not v1_row:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Event record not found.",
                )

            if v1_row["is_superseded"]:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="This event record has already been soft-tombstoned and superseded.",
                )

            court_source = await conn.fetchrow(
                "SELECT source_id, source_type FROM source_registry WHERE source_id = $1 AND source_type = 'COURT_ORDER'",
                payload.court_order_source_id,
            )
            if not court_source:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Referenced court order source_id must exist in Source Registry with source_type = 'COURT_ORDER'.",
                )

            v2_event_id = uuid.uuid4()
            insert_v2_sql = """
                INSERT INTO criminal_events (
                    event_id,
                    parent_case_number,
                    event_type,
                    thana_jurisdiction,
                    district,
                    event_date,
                    primary_source_id,
                    procedural_weight,
                    event_summary,
                    is_superseded
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::evidentiary_status, $9, FALSE);
            """
            await conn.execute(
                insert_v2_sql,
                v2_event_id,
                v1_row["parent_case_number"],
                payload.new_event_type,
                v1_row["thana_jurisdiction"],
                v1_row["district"],
                payload.new_event_date,
                payload.court_order_source_id,
                payload.new_procedural_weight,
                payload.new_event_summary,
            )

            # Call the database procedure directly without masking DB errors or trigger invariants.
            await conn.execute(
                "SELECT supersede_criminal_event($1, $2, $3)",
                event_id,
                v2_event_id,
                payload.legal_justification,
            )

            return TombstoneResponse(
                superseded_v1_event_id=event_id,
                active_v2_event_id=v2_event_id,
                status="MUTATED_TO_SUPERSEDED",
                legal_justification=payload.legal_justification,
                previous_procedural_weight=str(v1_row["procedural_weight"]),
                active_procedural_weight=payload.new_procedural_weight,
                message="Record successfully soft-tombstoned. Historical V1 preserved in audit trail with legal justification; V2 is now the active state.",
            )
