# Security Policy & Threat Model

> **Status: Exploratory Prototype — not production-audited.** This repository is an experimental local-first provenance prototype. It does not issue legally admissible certificates, X.509 signatures, or HSM attestations.

## 1. Epistemic & Cryptographic Boundaries

- **Byte Integrity vs. Factual Truth**: SHA-256 and BLAKE3 digests establish byte identity between an ingested payload and the object retrieved from MinIO; they do not verify whether the underlying allegation or document is factually true.
- **Sequential Hash-Chain Ledger**: Audit records are stored in `audit_merkle_ledger` (legacy table name). The database trigger `process_sequential_hash_chain_event()` builds a **linear SHA-256 hash chain** (`preceding_leaf_hash -> current_leaf_hash`), serialized via `hash_chain_mutex`. No Merkle tree or inclusion proof is constructed.
- **Source Signatures (`source_signature`)**: Optional `source_signature` form input on `/ingest` is hex-decoded and stored in `source_registry.source_signature` (`BYTEA`) for potential future verification; it is **not** cryptographically verified against any issuer public key or certificate authority.
- **Export Manifests**: `GET /api/export/certificate/{source_id}` (legacy path) returns an `UNCERTIFIED_RAW_DIGEST_MANIFEST` after streaming the object from MinIO and verifying both SHA-256 and BLAKE3 against `source_registry`. It is not a signed certificate.

## 2. Threat Matrix (`RT-01` – `RT-10`)

| ID | Threat | Implemented Control | Test Coverage | Residual Limitation |
| :--- | :--- | :--- | :--- | :--- |
| **RT-01** | Unverified or fabricated `FIR_REGISTRATION` intake | Callers cannot submit `JUDICIAL_CONVICTION` or `JUDICIAL_ACQUITTAL` on `/events/create` (`403`). `FIR_REGISTRATION` without a valid `COURT_ORDER` reference in `source_registry` is quarantined in `quarantine_intake` (`AWAITING_VERIFICATION`), failing closed (`503`) if DB persistence fails. | `TestRT01UnverifiedFIRIntake`, `TestMission1DurableQuarantine`, quarantine DB-failure regression test | Relies on `source_registry` containing authentic `COURT_ORDER` records; no external court API integration exists. |
| **RT-02** | Privileged / DBA tampering with ledger or evidence tables | `api_worker_login` assumes `NOLOGIN` `api_worker` via `SET LOCAL ROLE` with column-restricted grants and `FORCE ROW LEVEL SECURITY`. `BEFORE DELETE`, `BEFORE UPDATE`, `BEFORE TRUNCATE`, and `sql_drop` event triggers restrict mutations on core tables. `hash_broadcaster` uses `SELECT`-only `audit_reader`. | `TestRT02RogueDBADestructiveAction` (live PostgreSQL DDL/trigger tests in CI) | **Single-host limit:** A PostgreSQL superuser or host root user can disable triggers, drop event triggers, or tamper with `hash_broadcaster` and its keys/cursor on the same host. |
| **RT-03** | Bengali transliteration collisions | `BengaliPhoneticEngine` normalizes Unicode NFC and strips zero-width characters; high-similarity matches route only to human adjudication (`ROUTE_TO_QUEUE`). | `TestRT03TransliterationCollision`, `TestBengaliDisambiguationEvaluator` | Similarity thresholds and heuristics have not been evaluated against a large production corpus. |
| **RT-04** | Automated false identity merges | Name-collapse dictionaries are omitted, missing father/thana attributes do not receive `0.5` inflation (`insufficient_data` flags), divergent attributes trigger `BLOCKED_DIVERGENCE`, and `SAME_AS` edges require two distinct JWTs enforced by `CHECK (authorized_by_key_1 != authorized_by_key_2)`. | `TestRT04FalseIdentityMerge`, `TestMission2FourEyesEnforcement`, `TestSecurityBarrierAndDualKeyResolution` | Two compromised or colluding user accounts with `entity:resolve` clearance can still link two entity UUIDs. |
| **RT-09** | Bulk extraction / unverified export | `GET /api/export/certificate/{source_id}` verifies S3 URI, streams object bytes to recalculate SHA-256 and BLAKE3 (failing closed on missing/mismatched/unavailable objects), and requires `log_sensitive_export_audit(...)` to succeed before returning data. Nginx rate-limits `/api/export` (`5r/m`, `burst=2`) and `/api/ingest` (`10r/m`, `burst=3`). | `TestRawDigestManifestExport`, `TestMission6HealthAndSensitiveExportAudit` | Rate limits apply at `nginx_gateway` by client IP, not inside FastAPI; direct access to port 8000 bypasses Nginx rate limits. |
| **RT-10** | Hash-chain tampering or broadcaster cursor desync | `SequentialHashChainBroadcaster` persists `(last_leaf_index, last_leaf_hash)` atomically in `broadcaster_cursor.json`, verifies cross-batch continuity and per-leaf SHA-256 envelopes, rejects the entire batch on any gap/mismatch without advancing the cursor, and signs outbound payloads with HMAC-SHA256 (`AUDIT_BROADCAST_HMAC_KEY`). | `TestMission3SequentialAuditLedger`, cross-batch broadcaster tests | Requires an independent remote webhook receiver (`REMOTE_AUDIT_WEBHOOK_URL`) outside host control; without a remote witness, single-host compromise can forge checkpoints. |

## 3. Transport, Storage & Upload Boundaries

- `nginx/nginx.prod.conf` enforces TLS 1.3 and redirects HTTP to HTTPS.
- `ingest.py` caps streamed uploads at `MAX_UPLOAD_BYTES` (default 10 MiB, HTTP `413`), matching `client_max_body_size 10m` in Nginx; `SpooledTemporaryFile(max_size=1 MB)` is only the memory-to-disk spill threshold.
- `minio_setup` (`minio/minio-entrypoint.sh` running `mc` in `cgr.dev/chainguard/minio-client:latest-dev`) provisions the `minio_worm` bucket with Object Lock enabled (`--with-lock`), enforces `COMPLIANCE` default retention (`3650d`), verifies retention via `mc retention info --default`, and exits non-zero on failure. `fastapi_engine`'s `/health` verifies both PostgreSQL (`SELECT 1`) and MinIO Object Lock + `COMPLIANCE` default retention directly via `verify_worm_compliance()`.

## 4. Historical Development Keypair Disclosure

Earlier commits in this repository included a self-signed X.509 certificate and private key (`nginx/certs/fullchain.pem` and `nginx/certs/privkey.pem`) issued for `CN=localhost` (`DNS:localhost, IP:127.0.0.1`). That keypair was strictly a local development fixture, was never used in any production deployment, has been deleted from the working tree, and is excluded by `.gitignore` (`nginx/certs/*.pem`). Do not reuse it.

## 5. Reporting

Do not file public issues for security vulnerabilities. Report findings to `tazwardevp@gmail.com`.
