"""Read-only external broadcaster for the sequential hash-chain ledger.

Note: `audit_merkle_ledger` is a legacy table name in the database schema; it stores
a linear SHA-256 sequential hash chain (`preceding_leaf_hash -> current_leaf_hash`)
and does not construct Merkle trees.
"""

import asyncio
from datetime import datetime
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import signal
from typing import Any, Dict, List, Optional, Tuple

import asyncpg
import blake3
import httpx

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [HashChainBroadcaster] %(message)s",
)
logger = logging.getLogger("attilan.hash_broadcaster")

GENESIS_HASH = "0" * 64


class HashChainVerificationError(RuntimeError):
    """Raised when sequential hash-chain continuity or digest verification fails."""


def _is_hex64(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    normalized = value.strip().lower()
    return len(normalized) == 64 and all(ch in "0123456789abcdef" for ch in normalized)


class SequentialHashChainBroadcaster:
    """Broadcasts sequential hash-chain leaves through a SELECT-only database role."""

    def __init__(
        self,
        database_url: Optional[str] = None,
        signing_key: Optional[str] = None,
        remote_webhook_url: Optional[str] = None,
        cursor_file_path: Optional[str] = None,
        poll_interval_seconds: int = 300,
    ) -> None:
        self.database_url = database_url if database_url is not None else os.getenv("AUDIT_REPLICA_DATABASE_URL", "")
        raw_signing_key = signing_key if signing_key is not None else os.getenv("AUDIT_BROADCAST_HMAC_KEY", "")
        if not raw_signing_key or not str(raw_signing_key).strip():
            raise ValueError("AUDIT_BROADCAST_HMAC_KEY (signing_key) must be non-empty.")
        self.signing_key = str(raw_signing_key)
        self.remote_webhook_url = (
            remote_webhook_url if remote_webhook_url is not None else os.getenv("REMOTE_AUDIT_WEBHOOK_URL", "")
        )
        self.cursor_file_path = Path(
            cursor_file_path or os.getenv("CURSOR_FILE_PATH", "/var/lib/attilan/broadcaster_cursor.json")
        )
        self.poll_interval_seconds = int(os.getenv("BROADCAST_INTERVAL_SECONDS", str(poll_interval_seconds)))
        self._shutdown_event = asyncio.Event()

    def get_last_cursor(self) -> Tuple[int, str]:
        if not self.cursor_file_path.exists():
            return 0, GENESIS_HASH
        try:
            raw_text = self.cursor_file_path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise HashChainVerificationError(f"Failed to read broadcaster cursor file: {exc}") from exc

        if not raw_text:
            raise HashChainVerificationError("Broadcaster cursor file is empty.")

        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise HashChainVerificationError(f"Malformed JSON in broadcaster cursor file: {exc}") from exc

        if not isinstance(data, dict) or "last_leaf_index" not in data:
            raise HashChainVerificationError("Broadcaster cursor JSON must contain 'last_leaf_index' and 'last_leaf_hash'.")

        try:
            last_index = int(data["last_leaf_index"])
        except (TypeError, ValueError) as exc:
            raise HashChainVerificationError("Broadcaster cursor 'last_leaf_index' must be an integer.") from exc

        if last_index < 0:
            raise HashChainVerificationError("Broadcaster cursor 'last_leaf_index' cannot be negative.")

        if last_index == 0:
            last_hash = str(data.get("last_leaf_hash") or GENESIS_HASH).strip().lower()
            if not _is_hex64(last_hash):
                raise HashChainVerificationError("Broadcaster cursor 'last_leaf_hash' is invalid.")
            return 0, last_hash

        last_hash_raw = data.get("last_leaf_hash")
        if not _is_hex64(last_hash_raw):
            raise HashChainVerificationError(
                "Non-zero broadcaster cursor requires a valid 64-character hex 'last_leaf_hash'."
            )
        return last_index, str(last_hash_raw).strip().lower()

    def commit_cursor(self, last_index: int, last_hash: str) -> None:
        if last_index <= 0:
            raise ValueError("last_index must be a positive integer when committing cursor.")
        normalized_hash = str(last_hash).strip().lower()
        if not _is_hex64(normalized_hash):
            raise ValueError("last_hash must be a 64-character hexadecimal SHA-256 digest.")

        self.cursor_file_path.parent.mkdir(parents=True, exist_ok=True)
        pending = self.cursor_file_path.with_name(f".{self.cursor_file_path.name}.tmp.{os.getpid()}")
        payload = json.dumps(
            {
                "last_leaf_index": last_index,
                "last_leaf_hash": normalized_hash,
            },
            indent=2,
        )
        pending.write_text(payload, encoding="utf-8")
        os.replace(pending, self.cursor_file_path)

    def _require_signing_key(self) -> bytes:
        if not self.signing_key or not self.signing_key.strip():
            raise ValueError("AUDIT_BROADCAST_HMAC_KEY (signing_key) must be non-empty.")
        return self.signing_key.encode("utf-8")

    def compute_hmac_signature(self, payload: bytes) -> str:
        return hmac.new(self._require_signing_key(), payload, hashlib.sha256).hexdigest()

    def calculate_batch_integrity(
        self,
        batch: List[Dict[str, Any]],
        remote_anchor_block_id: Optional[str] = None,
        expected_prev_index: Optional[int] = None,
        expected_prev_hash: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Verify sequential ordering (max 50 records per batch) and compute a chained
        HMAC-SHA256 signature over each record's canonical JSON and BLAKE3 digest.
        """
        signing_key_bytes = self._require_signing_key()
        anchor_id = remote_anchor_block_id or os.getenv("REMOTE_ANCHOR_BLOCK_ID", "ANCHOR-GENESIS-001")

        if len(batch) > 50:
            raise ValueError("Batch chunk exceeds 50-record limit.")

        prev_envelope_hash: Optional[str] = None
        prev_leaf_index: Optional[int] = expected_prev_index
        prev_chain_hash: Optional[str] = expected_prev_hash.strip().lower() if expected_prev_hash else None

        validated_batch: List[Dict[str, Any]] = []
        for item in batch:
            idx = int(item["leaf_index"])
            if prev_leaf_index is not None and idx != prev_leaf_index + 1:
                err_msg = (
                    f"HASH_CHAIN_VERIFICATION_FAILED: Sequence gap discovered. "
                    f"Expected index {prev_leaf_index + 1}, found {idx} (anchor {anchor_id})."
                )
                logger.critical(err_msg)
                raise HashChainVerificationError(err_msg)

            if prev_chain_hash is not None and "preceding_leaf_hash" in item:
                item_prev_hash = str(item["preceding_leaf_hash"]).strip().lower()
                if item_prev_hash != prev_chain_hash:
                    err_msg = (
                        f"HASH_CHAIN_VERIFICATION_FAILED: Cross-batch predecessor hash mismatch at leaf {idx}. "
                        f"Expected {prev_chain_hash}, found {item_prev_hash}."
                    )
                    logger.critical(err_msg)
                    raise HashChainVerificationError(err_msg)

            item_copy = dict(item)
            item_bytes = json.dumps(item_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
            b3_digest = blake3.blake3(item_bytes).hexdigest()
            envelope_payload = f"{anchor_id}:{idx}:{item_copy.get('current_leaf_hash', '')}:{b3_digest}".encode("utf-8")
            if prev_envelope_hash:
                envelope_payload = f"{prev_envelope_hash}:".encode("utf-8") + envelope_payload

            current_sig = hmac.new(
                signing_key_bytes,
                envelope_payload,
                hashlib.sha256,
            ).hexdigest()

            item_copy["batch_chain_hmac"] = current_sig
            prev_envelope_hash = current_sig
            prev_leaf_index = idx
            if "current_leaf_hash" in item_copy:
                prev_chain_hash = str(item_copy["current_leaf_hash"]).strip().lower()
            validated_batch.append(item_copy)

        return validated_batch

    async def fetch_unbroadcast_leaves(
        self,
        conn: asyncpg.Connection,
        cursor_index: int,
        cursor_hash: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        if cursor_index < 0:
            raise HashChainVerificationError("cursor_index cannot be negative.")
        if cursor_index == 0:
            expected_preceding_hash = (cursor_hash or GENESIS_HASH).strip().lower()
        else:
            if not _is_hex64(cursor_hash):
                raise HashChainVerificationError(
                    "Non-zero cursor_index requires a valid 64-character hex cursor_hash."
                )
            expected_preceding_hash = str(cursor_hash).strip().lower()

        expected_next_index = cursor_index + 1

        # The login principal holds no direct table grants. It assumes audit_reader
        # for this transaction only (SELECT on audit_merkle_ledger).
        async with conn.transaction():
            await conn.execute("SET LOCAL ROLE audit_reader")
            records = await conn.fetch(
                """
                SELECT leaf_index, timestamp, timestamp::text AS timestamp_raw,
                       action_type, target_table, target_uuid,
                       actor_user_id, client_ip, client_ip::text AS client_ip_raw,
                       preceding_leaf_hash, data_payload_hash, current_leaf_hash
                FROM audit_merkle_ledger
                WHERE leaf_index > $1
                ORDER BY leaf_index ASC
                LIMIT 50;
                """,
                cursor_index,
            )

        verified_leaves: List[Dict[str, Any]] = []

        for record in records:
            leaf_index = int(record["leaf_index"])
            ts_str = record["timestamp_raw"]
            action_type = str(record["action_type"])
            target_table = str(record["target_table"])
            target_uuid = str(record["target_uuid"])
            actor_user_id = str(record["actor_user_id"])
            client_ip_str = record["client_ip_raw"]
            data_payload_hash = str(record["data_payload_hash"]).strip()
            preceding_leaf_hash = str(record["preceding_leaf_hash"]).strip()
            stored_current_hash = str(record["current_leaf_hash"]).strip()

            if leaf_index != expected_next_index:
                err_msg = (
                    f"HASH_CHAIN_VERIFICATION_FAILED: Sequence gap in audit_merkle_ledger. "
                    f"Expected index {expected_next_index}, found {leaf_index}."
                )
                logger.critical(err_msg)
                raise HashChainVerificationError(err_msg)

            if preceding_leaf_hash.lower() != expected_preceding_hash.lower():
                err_msg = (
                    f"HASH_CHAIN_VERIFICATION_FAILED: Predecessor hash mismatch at leaf {leaf_index}. "
                    f"Expected {expected_preceding_hash}, found {preceding_leaf_hash}."
                )
                logger.critical(err_msg)
                raise HashChainVerificationError(err_msg)

            envelope = (
                f"{leaf_index}{ts_str}{action_type}{target_table}"
                f"{target_uuid}{actor_user_id}{client_ip_str}"
                f"{data_payload_hash}{preceding_leaf_hash}"
            )
            recomputed_hash = hashlib.sha256(envelope.encode("utf-8")).hexdigest()

            if recomputed_hash.lower() != stored_current_hash.lower():
                err_msg = (
                    f"HASH_CHAIN_VERIFICATION_FAILED: Leaf {leaf_index} digest mismatch. "
                    f"Expected {stored_current_hash}, recalculated {recomputed_hash}."
                )
                logger.critical(err_msg)
                raise HashChainVerificationError(err_msg)

            expected_preceding_hash = stored_current_hash.lower()
            expected_next_index = leaf_index + 1

            verified_leaves.append(
                {
                    "leaf_index": leaf_index,
                    "timestamp": record["timestamp"].isoformat()
                    if isinstance(record["timestamp"], datetime)
                    else str(record["timestamp"]),
                    "action_type": action_type,
                    "target_table": target_table,
                    "target_uuid": target_uuid,
                    "actor_user_id": actor_user_id,
                    "client_ip": client_ip_str,
                    "preceding_leaf_hash": preceding_leaf_hash,
                    "data_payload_hash": data_payload_hash,
                    "current_leaf_hash": stored_current_hash,
                }
            )

        if verified_leaves:
            verified_leaves = self.calculate_batch_integrity(
                verified_leaves,
                expected_prev_index=cursor_index,
                expected_prev_hash=cursor_hash or GENESIS_HASH,
            )

        return verified_leaves

    async def broadcast_batch(self, client: httpx.AsyncClient, batch: List[Dict[str, Any]]) -> bool:
        if not self.remote_webhook_url:
            logger.error("Read-only broadcaster is missing REMOTE_AUDIT_WEBHOOK_URL.")
            return False
        payload = json.dumps(batch, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "X-Audit-Signature-256": self.compute_hmac_signature(payload),
            "X-Audit-Batch-Count": str(len(batch)),
            "X-Audit-Min-Leaf-Index": str(batch[0]["leaf_index"]),
            "X-Audit-Max-Leaf-Index": str(batch[-1]["leaf_index"]),
            "User-Agent": "Attilan-Hash-Chain-Forwarder/1.0",
        }
        try:
            response = await client.post(self.remote_webhook_url, content=payload, headers=headers)
            if response.status_code in (200, 201):
                return True
            logger.error("External checkpoint rejected batch: HTTP %s", response.status_code)
        except httpx.HTTPError as exc:
            logger.error("External checkpoint transport failure: %s", exc)
        return False

    async def execute_broadcast_cycle(self, pool: asyncpg.Pool, client: httpx.AsyncClient) -> None:
        cursor_index, cursor_hash = self.get_last_cursor()
        try:
            async with pool.acquire() as conn:
                leaves = await self.fetch_unbroadcast_leaves(conn, cursor_index, cursor_hash)
            if not leaves:
                return
            if await self.broadcast_batch(client, leaves):
                self.commit_cursor(leaves[-1]["leaf_index"], leaves[-1]["current_leaf_hash"])
                logger.info("External checkpoint advanced to chain index %s.", leaves[-1]["leaf_index"])
            else:
                logger.warning("Checkpoint dispatch failed; cursor remains at %s.", cursor_index)
        except asyncpg.PostgresError as exc:
            logger.error("Read-only ledger query failed: %s", exc)

    async def run(self) -> None:
        if not self.database_url:
            raise RuntimeError("AUDIT_REPLICA_DATABASE_URL is required")
        pool: Optional[asyncpg.Pool] = None
        while not self._shutdown_event.is_set() and pool is None:
            try:
                pool = await asyncpg.create_pool(self.database_url, min_size=1, max_size=3, command_timeout=60)
            except (OSError, asyncpg.PostgresError) as exc:
                logger.error("Read-only replica connection failed: %s", exc)
                try:
                    await asyncio.wait_for(self._shutdown_event.wait(), timeout=10)
                except asyncio.TimeoutError:
                    pass
        if pool is None:
            return
        try:
            async with httpx.AsyncClient(timeout=30, verify=True) as client:
                while not self._shutdown_event.is_set():
                    try:
                        await self.execute_broadcast_cycle(pool, client)
                    except HashChainVerificationError as exc:
                        logger.critical("Broadcaster halted on verification failure: %s", exc)
                        raise
                    try:
                        await asyncio.wait_for(self._shutdown_event.wait(), timeout=self.poll_interval_seconds)
                    except asyncio.TimeoutError:
                        pass
        finally:
            await pool.close()

    def stop(self) -> None:
        self._shutdown_event.set()


def main() -> None:
    daemon = SequentialHashChainBroadcaster()
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def stop_handler(*_: Any) -> None:
        daemon.stop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_handler)
        except NotImplementedError:
            signal.signal(sig, stop_handler)
    try:
        loop.run_until_complete(daemon.run())
    finally:
        loop.close()


if __name__ == "__main__":
    main()
