# ATTILAN

> **Status: Exploratory Prototype — not production-audited.** Experimental prototype exploring evidence ingestion, PostgreSQL sequential hash-chain trails, MinIO Object Lock retention, and raw digest manifests. Not production-deployed and does not provide certified legal evidence.

Exploratory local-first provenance & sequential hash-chain ledger prototype.

## Architecture

```text
browser
  | TLS 1.3 (runtime certs in nginx/certs/, never committed)
nginx_gateway
  |-- /api --> fastapi_engine (api_worker transaction role)
  |-- /     --> frontend_ui (UID 10001)
  |
  +--> db_core (PostgreSQL 17 + PostGIS + pgcrypto)
        |- db_owner             NOLOGIN: schema + trigger ownership
        |- api_worker           NOLOGIN: SELECT / INSERT / column-limited UPDATE (RLS enforced)
        |- api_worker_login     LOGIN: SET LOCAL ROLE api_worker
        |- audit_reader         NOLOGIN: SELECT audit_merkle_ledger only
        `- audit_replica_login  LOGIN: SET LOCAL ROLE audit_reader

fastapi_engine --> MinIO Object Lock storage (COMPLIANCE retention, scoped 'attilan_api' user)
hash_broadcaster --read-only--> Sequential hash-chain ledger (audit_merkle_ledger, batch max 50) --> remote webhook
```

## Technical Scope & Limitations

| Component | Behavior & Limits |
| :--- | :--- |
| **Hashing (`SHA-256` & `BLAKE3`)** | Establishes byte identity between ingested uploads and stored objects; does not establish factual truth of document contents. |
| **Sequential Hash-Chain Ledger** | Sequential hash-chain ledger (stored in table `audit_merkle_ledger`, legacy table name; does not build Merkle trees). Trigger `process_sequential_hash_chain_event()` links `preceding_leaf_hash -> current_leaf_hash` sequentially under `hash_chain_mutex`. |
| **Quarantine Intake** | `FIR_REGISTRATION` submissions without a valid `COURT_ORDER` reference in `source_registry` are stored in `quarantine_intake` (`AWAITING_VERIFICATION`). Fails closed (`HTTP 503`) if DB persistence fails. |
| **4-Eyes Entity Linking** | `SAME_AS` edges in `entity_edges` require two distinct bearer JWTs (`CHECK authorized_by_key_1 != authorized_by_key_2`) and never merge or delete underlying entity rows. |
| **Upload Buffering & Caps** | `/ingest` uses `SpooledTemporaryFile(max_size=1 MB)` solely as its memory-to-disk spill threshold while enforcing `MAX_UPLOAD_BYTES` (default `10 MiB`, `HTTP 413`), matching `client_max_body_size 10m` in Nginx. |
| **Source Signatures** | Optional `source_signature` hex input on `/ingest` is format-validated (`bytes.fromhex`) and stored in `source_registry.source_signature` (`BYTEA`) only; it is not cryptographically verified against an issuer key. |
| **Export Manifests** | `GET /api/export/certificate/{source_id}` (legacy path) validates `s3://<bucket>/<key>`, streams the object from MinIO to re-verify both `SHA-256` and `BLAKE3`, logs `SENSITIVE_EXPORT`, and returns an `UNCERTIFIED_RAW_DIGEST_MANIFEST` (no X.509 certificate or HSM signature). |
| **MinIO WORM Setup** | `minio_worm` (`cgr.dev/chainguard/minio:latest`) runs the MinIO server directly; `minio_setup` (`cgr.dev/chainguard/minio-client:latest-dev`, executing `minio/minio-entrypoint.sh`) creates the bucket with `--with-lock`, applies `COMPLIANCE` `3650d` default retention, verifies `mc retention info --default`, and exits non-zero on failure. `/health` checks both PostgreSQL and active MinIO Object Lock + `COMPLIANCE` retention. |
| **Threat-Model Limit** | Threat-model limit: In single-host Docker Compose deployments, a host or PostgreSQL superuser who also controls the `hash_broadcaster` container or env keys can forge checkpoints. Off-box tamper detection requires configuring an independent remote witness endpoint outside the host. |

## Local Usage

1. Configure environment variables:

```sh
cp .env.example .env
# Populate every variable in .env with strong local values.
```

2. Generate ephemeral self-signed `localhost` TLS files for `nginx_gateway` (ignored by `.gitignore`; never commit `.pem` files):

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout nginx/certs/privkey.pem \
  -out nginx/certs/fullchain.pem \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

3. Validate and start the Compose stack:

```sh
docker compose -f docker-compose.prod.yml config
docker compose -f docker-compose.prod.yml build --pull
docker compose -f docker-compose.prod.yml up -d
docker compose -f docker-compose.prod.yml ps
curl --fail --silent --show-error https://localhost/health
```

> **Image Pinning Note:** `docker-compose.prod.yml` references `cgr.dev/chainguard/minio:latest` (server) and `cgr.dev/chainguard/minio-client:latest-dev` (`mc` + shell init container). For a frozen deployment, pull each image locally and replace the tag with its verified `@sha256:...` digest from `docker inspect`.

4. Query raw digest manifest with a valid HS256 JWT (`sub` UUID, `exp`, `iat`, `iss`, `aud`, `clearances`):

```sh
curl --fail --silent --show-error \
  --header "Authorization: Bearer $ATTILAN_JWT" \
  "https://localhost/api/export/certificate/$SOURCE_UUID?format=markdown"
```

## Tests & Build Checks

```sh
python -m pip install --no-cache-dir -r backend/requirements.txt
export JWT_SECRET_KEY='ci-cryptographic-material-placeholder'
export JWT_ISSUER='attilan-core-idp'
export JWT_AUDIENCE='attilan-core-client'
export DATABASE_URL='postgresql://api_worker_login:ci_worker_password@localhost:5432/attilan_test'
export MINIO_EVIDENCE_BUCKET='attilan-evidence-test'
PYTHONPATH=. pytest backend/tests -q
npm --prefix frontend install
npm --prefix frontend run build
```

Demo video: https://youtu.be/F103dT0Bp0s
