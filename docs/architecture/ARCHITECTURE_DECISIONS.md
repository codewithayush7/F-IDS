# F-IDS Architecture: Architectural Decision Records (ADRs)

This document records the foundational architectural decisions established across Milestones 1 through 2.6, as well as proposed decisions for upcoming milestones.

---

## Decision Governance Protocol for Future Milestones

For every future implementation milestone, the engineering team must adhere to the following governance protocol:
1. **Inspect Existing Artifacts**: Review existing code, tests, documentation, and contracts before proposing changes.
2. **Present Implementation Plan**: Detail the proposed plan, files to be created/edited, and dependencies before modifying any code.
3. **Justify Material Decisions**: List all architectural or security-sensitive decisions and explain the technical rationale.
4. **Evaluate Alternatives**: Outline trade-offs whenever a design choice materially affects performance, reliability, or security.
5. **Identify Gaps & Risks**: Highlight missing requirements, contract mismatches, and security assumptions explicitly.
6. **Classify Status**: Clearly separate decisions already approved by project documentation from new decisions requiring user approval.
7. **STOP for Approval**: Never implement new architectural patterns, public API modifications, data model schema changes, or external service contracts without explicit written approval.

---

## Index of Architectural Decisions

| ID | Topic | Status | Category |
| :--- | :--- | :---: | :--- |
| **ADR-001** | Modular Monolith Application Architecture | **Approved** | Architecture |
| **ADR-002** | TypeScript NodeNext ESM & Strict Mode | **Approved** | Language & Runtime |
| **ADR-003** | MongoDB with Mongoose for Operational Persistence | **Approved** | Data Persistence |
| **ADR-004** | Redis with ioredis, BullMQ, and TLS Support | **Approved** | Messaging & Cache |
| **ADR-005** | Dual-Secret JWT Human Authentication | **Approved** | Security / Auth |
| **ADR-006** | Server-Side Sessions with SHA-256 Hashing & Atomic Rotation | **Approved** | Security / Auth |
| **ADR-007** | Database-Backed RBAC with Fixed Roles | **Approved** | Authorization |
| **ADR-008** | Separation of Human Identity and IDS-Node mTLS Identity | **Approved** | Security / Identity |
| **ADR-009** | Password Hashing with bcryptjs Work Factor 12 | **Approved** | Security / Crypto |
| **ADR-010** | Bounded Pagination & Explicit DTO Projections | **Approved** | API Design |
| **ADR-011** | Self-Lockout & Last Active Administrator Guards | **Approved** | Security / RBAC |
| **ADR-012** | Nginx mTLS Ingress Termination via Controlled Proxy Path | **Approved** | Infrastructure / Identity |
| **ADR-013** | Transactional Outbox Pattern for Attack Telemetry Ingestion | **Approved** | Data & Queueing |
| **ADR-014** | Worker Process Topology (Dedicated vs. In-Process) | **Proposed** | Operations / Runtime |
| **ADR-015** | Ingress Synchronous Prediction vs. Asynchronous Attack Ingestion | **Needs Approval** | Architecture / AI Integration |
| **ADR-016** | Mandatory Request-Body Redaction for Outbound ML Telemetry | **Approved in Principle** | Security / Privacy |
| **ADR-017** | Deterministic Job Deduplication & Caching for AI Explanations | **Proposed** | Reliability / AI Integration |
| **ADR-018** | Host-Level Separation of Human-Facing and IDS-Node APIs | **Approved** | Infrastructure / Security |
| **ADR-019** | One-Time Token & CSR Enrollment with Separate Private CA | **Approved** | Security / PKI |
| **ADR-020** | Dual-State Node Model: Administrative Lifecycle vs. Connectivity | **Approved** | Data & Lifecycle |

---

### ADR-001: Modular Monolith Application Architecture
- **Status**: `Approved`
- **Context/Problem**: The F-IDS backend requires clean domain separation across authentication, user management, edge node tracking, attack telemetry, model metadata, and alert processing, while keeping deployment complexity manageable during initial phases.
- **Decision**: Structure the backend as a feature-sliced modular monolith located in `backend/src/modules/<domain>/` with isolated controllers, services, models, routes, and validation schemas, unified under an Express application mounted at `/api/v1`.
- **Alternatives Considered**: Microservices per domain (rejected due to network latency, distributed transaction complexity, and high operational overhead at early development stage).
- **Rationale**: Provides clear code ownership, rapid refactoring boundaries, and single-binary deployment while preserving clean migration paths to independent services if scale warrants.
- **Security/Reliability Impact**: In-memory function invocations eliminate inter-service serialization vulnerabilities and network partition failures between core modules.
- **Affected Files**: `backend/src/app.ts`, `backend/src/modules/*`
- **Evidence/Source**: Milestone 1 & 2 requirements in `docs/`.
- **Consequences**: Modules must not directly mutate each other's models without traversing public service interfaces.

---

### ADR-002: TypeScript NodeNext ESM & Strict Mode
- **Status**: `Approved`
- **Context/Problem**: Modern JavaScript ecosystem is standardizing on ECMAScript Modules (ESM), but Node.js module resolution requires strict handling of file extensions (`.js` in imports) and types.
- **Decision**: Configure `tsconfig.json` with `"module": "NodeNext"`, `"moduleResolution": "NodeNext"`, `"target": "ES2022"`, and `"strict": true`. All relative imports in source code must explicitly include the `.js` extension.
- **Rationale**: Aligns with modern Node.js standards, enables top-level await, and avoids bundling quirks.
- **Security/Reliability Impact**: Strict TypeScript typing eliminates undefined variable lookups, type coercion bugs, and null pointer exceptions at compile time.
- **Affected Files**: `backend/tsconfig.json`, `backend/package.json`, all `.ts` files.
- **Evidence/Source**: Milestone 1 specifications.
- **Consequences**: Developers must supply `.js` extensions in imports; Jest requires `ts-jest` module mapping (`^(\\.{1,2}/.*)\\.js$: $1`).

---

### ADR-003: Operational Persistence via MongoDB & Mongoose
- **Status**: `Approved`
- **Context/Problem**: F-IDS stores structured operational data (users, sessions) and semi-structured security telemetry (IDS network events, polymorphic attack signatures, federated model checkpoint metadata).
- **Decision**: Use MongoDB with Mongoose ODM as the authoritative operational database. Manage connection lifecycle lazily via `backend/src/configs/db.config.ts`.
- **Rationale**: MongoDB handles semi-structured telemetry data (attack signatures, network metrics) naturally and provides high write throughput for continuous security event ingestion.
- **Security/Reliability Impact**: Mongoose schema validation enforces strict typing; indexes (e.g. TTL indexes on sessions, unique indexes on user emails) prevent invalid state.
- **Affected Files**: `backend/src/configs/db.config.ts`, `backend/src/modules/*/`
- **Evidence/Source**: Milestone 1 and 2.1 implementation.
- **Consequences**: Complex multi-document operations require careful indexing or explicit transactions where consistency is mandatory.

---

### ADR-004: Redis with ioredis, BullMQ, and TLS Support
- **Status**: `Approved`
- **Context/Problem**: The backend requires a distributed lock manager, session invalidation store, job broker for asynchronous alert dispatch, and compatibility with hosted cloud providers (such as Upstash Redis).
- **Decision**: Use `ioredis` with lazy connection management, configurable retry backoff, and optional TLS via `REDIS_TLS=true` in `backend/src/configs/redis.config.ts`. Use `BullMQ` for job queue processing.
- **Rationale**: ioredis provides robust cluster/sentinel/TLS support and is the foundational connection client required by BullMQ.
- **Security/Reliability Impact**: `REDIS_TLS` enables encrypted transport in transit over public clouds (Upstash); lazy connection prevents app crashes on transient broker disconnections during boot.
- **Affected Files**: `backend/src/configs/redis.config.ts`, `backend/src/configs/env.config.ts`.
- **Evidence/Source**: Milestone 1 Redis TLS enhancement.

---

### ADR-005: Dual-Secret JWT Human Authentication
- **Status**: `Approved`
- **Context/Problem**: Human users (analysts and administrators) require stateless, low-latency authentication for API requests, combined with the ability to revoke long-lived sessions.
- **Decision**: Implement dual-secret JWT authentication. Access tokens are short-lived (default 15 minutes), signed with `JWT_SECRET`, and carried in `Authorization: Bearer <token>`. Refresh tokens are long-lived (default 7 days), signed with a distinct `JWT_REFRESH_SECRET`, bound to a session identifier (`jti: sessionId`), and stored in an `HttpOnly`, `SameSite: strict` cookie scoped to `/api/v1/auth`.
- **Rationale**: Isolating access token signing keys from refresh token keys ensures that a compromised access token secret cannot be used to forge long-lived refresh tokens.
- **Security/Reliability Impact**: HttpOnly cookies prevent XSS theft of refresh tokens; strict path scoping prevents transmission to unrelated endpoints.
- **Affected Files**: `backend/src/utils/generateToken.ts`, `backend/src/modules/auth/auth.controller.ts`, `backend/src/middlewares/auth.middleware.ts`.
- **Evidence/Source**: Milestone 2.2 and 2.4 specifications.

---

### ADR-006: Server-Side Sessions with SHA-256 Hashing & Atomic Rotation
- **Status**: `Approved`
- **Context/Problem**: Purely stateless refresh tokens cannot be revoked before expiry. Storing raw refresh tokens in the database exposes users to token theft if the database is read-compromised. Concurrent refresh requests can cause race conditions.
- **Decision**: Persist refresh token sessions in MongoDB `Session` collection storing only the **SHA-256 hash** of the refresh token. Every refresh invocation performs **atomic conditional token rotation** using `Session.findOneAndUpdate` matching `{ sessionId, refreshTokenHash: oldHash, isRevoked: false, expiresAt: { $gt: now } }`.
- **Rationale**: Storing only SHA-256 hashes prevents database compromise from leaking usable credentials. Atomic conditional rotation ensures that exactly one concurrent request succeeds; replayed tokens fail immediately.
- **Security/Reliability Impact**: Constant-time comparison (`crypto.timingSafeEqual`) prevents timing attacks; atomic database updates guarantee replay detection without requiring distributed locks.
- **Affected Files**: `backend/src/modules/auth/session.model.ts`, `backend/src/modules/auth/auth.service.ts`.
- **Evidence/Source**: Milestone 2.3 and 2.4 implementations.

---

### ADR-007: Database-Backed RBAC with Fixed Roles
- **Status**: `Approved`
- **Context/Problem**: Human operators need differentiated permissions. Relying solely on claims encoded inside access tokens creates a vulnerability window where demoted or deactivated users retain elevated privileges until token expiration.
- **Decision**: Define two stable, immutable human security roles: `SECURITY_ADMIN` and `SECURITY_ANALYST`. On every authenticated request, `auth.middleware.ts` queries the user document in MongoDB to verify active status and loads the **current database role** rather than trusting a potentially stale role claim in the JWT.
- **Rationale**: Ensures immediate privilege revocation and role demotion across the entire application without waiting for access tokens to expire.
- **Security/Reliability Impact**: Analysts can never access administrative endpoints (`/api/v1/users`); deactivated accounts are rejected in the same millisecond.
- **Affected Files**: `backend/src/constants/role.constants.ts`, `backend/src/middlewares/auth.middleware.ts`, `backend/src/middlewares/role.middleware.ts`.
- **Evidence/Source**: Milestone 2.1 and 2.5 implementations.

---

### ADR-008: Separation of Human Identity and IDS-Node mTLS Identity
- **Status**: `Approved`
- **Context/Problem**: Systems often conflate service/device accounts with human user accounts. IDS nodes are edge machines sending continuous telemetry, not human users.
- **Decision**: IDS nodes are **strictly separated** from human authentication. Nodes do NOT exist in the `User` collection, cannot obtain human JWTs, and do not possess human roles (`SECURITY_ADMIN`/`SECURITY_ANALYST`). Node identity is established via mutual TLS (mTLS) with client certificates validated against an internal Certificate Authority (CA).
- **Rationale**: Prevents compromised edge IDS nodes from leveraging stolen credentials to access human management APIs or impersonate administrators.
- **Security/Reliability Impact**: Isolates blast radius: a compromised IDS sensor cannot invoke `/api/v1/users` or `/api/v1/auth`.
- **Affected Files**: `backend/src/constants/role.constants.ts`, planned `backend/src/modules/node/*`.
- **Evidence/Source**: F-IDS core architectural requirements.

---

### ADR-009: Password Hashing with bcryptjs Work Factor 12
- **Status**: `Approved`
- **Context/Problem**: User passwords must be protected against brute-force attacks and rainbow table compromises.
- **Decision**: Implement explicit password hashing using `bcryptjs` with a work factor of 12. Plaintext passwords must never be stored, logged, or assigned directly to the database document without prior hashing.
- **Rationale**: A work factor of 12 provides a secure balance between computational resistance against offline hash cracking (~250ms per hash) and server responsiveness.
- **Security/Reliability Impact**: Eliminates plaintext password exposure. In unit tests, an optional reduced work factor is permitted to maintain fast test suites.
- **Affected Files**: `backend/src/modules/auth/password.util.ts`.
- **Evidence/Source**: Milestone 2.2 implementation.

---

### ADR-010: Bounded Pagination & Explicit DTO Projections
- **Status**: `Approved`
- **Context/Problem**: Endpoints returning collections (e.g. `/api/v1/users`) can cause memory exhaustion or denial of service if unconstrained, and default Mongoose serialization risks leaking internal fields or password aliases.
- **Decision**: All list endpoints must enforce bounded pagination (defaults: `page=1`, `limit=10`, `maxLimit=100`) and deterministic sorting (`createdAt: -1, _id: -1`). All responses must pass through explicit DTO mappers (e.g. `toPublicUser`) that whitelist public fields and omit internal fields.
- **Rationale**: Prevents database query overload, ensures deterministic pagination across page boundaries, and guarantees zero leakage of `passwordHash`, `__v`, or internal flags.
- **Security/Reliability Impact**: Protects against resource exhaustion and data leakage.
- **Affected Files**: `backend/src/modules/user/user.service.ts`, `backend/src/modules/user/user.types.ts`.
- **Evidence/Source**: Milestone 2.6 implementation.

---

### ADR-011: Self-Lockout & Last Active Administrator Guards
- **Status**: `Approved`
- **Context/Problem**: Administrators could accidentally deactivate their own account or demote the sole remaining administrator, locking all human administrators out of the system.
- **Decision**: Implement validation guards in `user.service.ts`:
  1. An administrator cannot demote their own account away from `SECURITY_ADMIN`.
  2. An administrator cannot deactivate their own account.
  3. If target user is an active `SECURITY_ADMIN`, count active admins; reject demotion or deactivation if `activeAdminCount <= 1`.
- **Rationale**: Prevents accidental total system lockout.
- **Security/Reliability Impact**: Guarantees that at least one active administrator remains to manage the system.
- **Concurrency Note**: Under concurrent multi-admin actions without distributed locks, a race window exists. Documented in `OPEN_QUESTIONS.md`.
- **Affected Files**: `backend/src/modules/user/user.service.ts`.
- **Evidence/Source**: Milestone 2.6 implementation.

---

### ADR-012: Nginx mTLS Ingress Termination via Controlled Proxy Path
- **Status**: `Approved`
- **Context/Problem**: Edge IDS nodes authenticate cryptographically using X.509 client certificates. Terminating mTLS directly in Node.js creates certificate rotation complexity and high CPU overhead under heavy packet telemetry. Furthermore, relying on unverified HTTP headers without proxy isolation exposes the backend to header spoofing.
- **Decision**: Terminate mTLS at **Nginx** as the agreed production reverse proxy. The Node.js Express backend trusts authenticated client certificate headers (`X-SSL-Client-Cert-Thumbprint`, `X-SSL-Client-CN`, `X-SSL-Client-Verify`) **only through a strictly controlled internal proxy path** (e.g., isolated internal Docker network / Unix domain socket where external clients cannot directly send HTTP requests). Direct external traffic with client-supplied certificate headers is dropped at the ingress layer.
- **Rationale**: Isolates TLS cryptographic computation at Nginx, ensures certificate revocation lists (CRLs) or OCSP stapling are evaluated at the perimeter, and guarantees the Node.js backend receives verified identity headers only from the trusted proxy.
- **Security/Reliability Impact**: Eliminates client header spoofing; unverified or expired certificates fail during the TLS handshake before reaching the Express application.
- **Evidence/Source**: Authoritative requirements Q33 and Q58.
- **Affected Files**: Ingress configuration, `backend/src/modules/node/`.

---

### ADR-013: Transactional Outbox Pattern for Attack Telemetry Ingestion
- **Status**: `Approved`
- **Context/Problem**: In Milestone 4, attack telemetry must be persisted to MongoDB and queued to BullMQ for asynchronous AI classification and alert processing. If Redis is temporarily unreachable after a MongoDB write succeeds, telemetry exists in MongoDB but would be lost to the alert pipeline. Conversely, writing to queues before persistence risks phantom alerts if the database write subsequently fails.
- **Decision**: Implement an atomic **Transactional Outbox Pattern**:
  1. **Strict Transaction Requirement**: Each attack ingestion writes the `Attack` record and an `OutboxEvent` record inside a single MongoDB multi-document transaction (`session.withTransaction`). There is **no silent non-atomic fallback**. If the database cluster does not support transactions, ingestion fails safely with HTTP 503 (`DB_TRANSACTIONS_UNAVAILABLE`).
  2. **Worker Lease/Claim Strategy**: The background outbox poller uses atomic lease updates (`status: 'CLAIMED'`, `lockedUntil: now + 30s`, `lockedBy: workerId`) to prevent competing worker instances from claiming the same event.
  3. **Duplicate-Safe Enqueueing**: Outbox events are enqueued to BullMQ using the stable `eventId` as the job ID (`jobId: eventId`). If a worker crashes between enqueueing and marking an outbox event as `PROCESSED`, the lease expires, the event is re-claimed, and BullMQ natively deduplicates the job.
  4. **Exponential Backoff & Dead-Letter State**: Failing outbox relay attempts retry with exponential backoff (`nextRetryAt = now + 2^retries * 1000ms`, max 5 retries). Exhausted events transition to `DEAD_LETTER`.
  5. **Audited Administrative Recovery**: Only users with role `SECURITY_ADMIN` may trigger manual dead-letter retries via `POST /api/v1/attacks/outbox/dead-letter/:id/retry`, producing an immutable audit log entry.
- **Rationale**: Guarantees at-least-once delivery to downstream processors without data loss during Redis/network partitions, while ensuring multi-worker safety and idempotency.
- **Security/Reliability Impact**: Eliminates telemetry loss, prevents concurrent duplicate dispatch, and preserves forensic audit trails.
- **Affected Files**: `backend/src/modules/attack/attack.model.ts`, `backend/src/modules/attack/outbox.model.ts`, `backend/src/modules/attack/attack.service.ts`, `backend/src/workers/worker.ts`.
- **Evidence/Source**: Authoritative requirements Q17–Q23, Q45, Q70.

---

### ADR-014: Worker Process Topology (Dedicated vs. In-Process)
- **Status**: `Proposed`
- **Context/Problem**: Background tasks (alert dispatch, model evaluation) consume memory and CPU that could impact Express API response latency.
- **Decision**: Maintain a separate entry point `backend/src/workers/worker.ts` with its own script `npm run worker`, allowing background workers to run in an independent OS process or container separate from the Express HTTP server `src/server.ts`.
- **Status**: `Proposed` (Infrastructure is scaffolded via `package.json`, awaiting worker implementation in Milestone 5).

---

### ADR-015: Ingress Synchronous Prediction vs. Asynchronous Attack Ingestion
- **Status**: `Needs Approval`
- **Context/Problem**: The Python AI contract (`api contract and implementaion fids.pdf`) proposes an `idsInspectionMiddleware` that synchronously intercepts all incoming HTTP traffic in Express and calls `POST /api/v1/predictions` with a 500ms timeout. In a federated intrusion detection architecture, edge sensors capture network flows directly and report attack events via `POST /api/v1/attacks`. Adding synchronous HTTP inspection to every central API call adds 50–500ms latency to normal operational endpoints (e.g. `/api/v1/users`).
- **Proposed Approach**:
  - *Option A*: Apply synchronous ingress prediction strictly to public/perimeter routes (or dedicated simulated ingress endpoints), but exclude internal and administrative endpoints.
  - *Option B (Recommended)*: Align with the core federated design: route edge node attack telemetry through asynchronous queues (`POST /api/v1/attacks` -> BullMQ -> Python ML inference) rather than blocking synchronous Express ingress.
- **Status**: `Needs Approval` by project owner before implementing `ml.middleware.ts`.

---

### ADR-016: Mandatory Request-Body Redaction for Outbound ML Telemetry
- **Status**: `Approved in Principle`
- **Context/Problem**: The PDF sample code only redacts `authorization` and `cookie` headers, but transmits `JSON.stringify(req.body)` to the external FastAPI service. If users or administrators authenticate, their plaintext passwords and sensitive payloads would be transmitted over external networks to Render.
- **Decision**: The Node.js backend must implement deep recursive sanitization on `request.body` before transmitting payloads to `/api/v1/predictions`. Sensitive keys (`password`, `passwordHash`, `token`, `secret`, `creditCard`, `cookie`) must be replaced with `[REDACTED]`. Plaintext passwords must never leave the backend boundary under any circumstance.
- **Security/Reliability Impact**: Eliminates catastrophic credential leakage to external ML services.
- **Affected Files**: Planned `backend/src/services/ml.service.ts`.

---

### ADR-017: Deterministic Job Deduplication & Caching for AI Explanations
- **Status**: `Proposed`
- **Context/Problem**: Generative AI threat explanations (`POST /api/v1/ai/explanations`) query LLMs (Gemini) and consume tokens/credits. High attack volume or queue retries could generate duplicate explanation requests for the same attack event.
- **Decision**: Enforce deterministic BullMQ job IDs (`jobId: event_id`) so that re-enqueued events do not generate redundant jobs. Rely on the Python service's 24-hour Upstash Redis feature cache for repeated attack signatures.
- **Security/Reliability Impact**: Controls LLM API costs and prevents BullMQ queue bloat during high-rate attack bursts.
- **Status**: `Proposed` for Milestone 5.

---

### ADR-018: Host-Level Separation of Human-Facing and IDS-Node APIs
- **Status**: `Approved`
- **Context/Problem**: Human operators and automated edge sensors have completely different threat profiles, authentication mechanisms, and network topologies. Relying solely on URL path prefixes (e.g. `/api/v1/users` vs `/api/v1/nodes`) to segregate these domains on a single public host creates high risk of authorization bypass or accidental exposure of administrative endpoints on sensor networks.
- **Decision**: Enforce **host-level separation** between human-facing APIs and IDS-node APIs at the Nginx reverse proxy layer.
  - **Human API Host** (e.g., `api.fids.internal` / `admin.fids.internal`): Terminates standard HTTPS, requires human JWT authentication with RBAC, and forbids client certificate exchange.
  - **Node API Host** (e.g., `nodes.fids.internal` / `sensors.fids.internal`): Mandates mutual TLS (mTLS), terminates client certificates against the internal Private CA, and restricts routing exclusively to authorized node ingress endpoints. Human endpoints are not accessible from the node host.
- **Rationale**: Defense-in-depth: network perimeter segmentation ensures that even if a node attempts to request human endpoints, Nginx rejects or rewrites the request before reaching the Express application.
- **Security/Reliability Impact**: Eliminates perimeter confusion; enforces least privilege at the DNS and reverse-proxy layer.
- **Evidence/Source**: Authoritative requirements Q34 and Q59.
- **Affected Files**: Nginx configuration, Express route mounting architecture.

---

### ADR-019: One-Time Token & CSR Enrollment with Separate Private CA
- **Status**: `Approved`
- **Context/Problem**: Edge IDS nodes must obtain authentic X.509 client certificates for mTLS identity. If the Node.js backend handles private key generation or holds the CA private key, a compromise of the central backend compromises the entire public key infrastructure (PKI). Alternatively, relying on manual fingerprint pre-provisioning scales poorly and lacks automated cryptographic proof of possession.
- **Decision**: Implement a **temporary, one-time, short-lived enrollment token workflow**:
  1. A `SECURITY_ADMIN` generates a short-lived, one-time enrollment token in the backend.
  2. The edge IDS node generates its private key locally on the sensor (retained exclusively in TPM/filesystem) and generates a Certificate Signing Request (CSR).
  3. The node submits the CSR and one-time enrollment token to the enrollment ingress.
  4. A **separate Private CA service** (outside the Node.js backend) validates the enrollment token and signs the certificate.
  5. The Node.js backend **never holds the CA private key** and never generates or stores node private keys.
  6. The signed certificate fingerprint is bound to the node record in MongoDB upon successful issuance.
- **Rationale**: Isolates root cryptographic authority from the operational API backend; ensures edge private keys never traverse the network.
- **Security/Reliability Impact**: Compromise of the web application does not permit forging node identity certificates.
- **Evidence/Source**: Authoritative requirements Q29, Q54, Q55, Q56, and Q57.
- **Affected Files**: Node enrollment service, planned PKI integration.

---

### ADR-020: Dual-State Node Model: Administrative Lifecycle vs. Connectivity
- **Status**: `Approved`
- **Context/Problem**: Conflating administrative authorization with real-time network connectivity leads to critical security bugs, such as a revoked or compromised sensor automatically returning to active service simply by reconnecting and sending a heartbeat.
- **Decision**: The Node data model must decouple **Administrative Lifecycle Status** from **Operational Connectivity State** into two distinct fields:
  1. **Administrative Lifecycle State (`lifecycleStatus`)**:
     - `PENDING_ENROLLMENT`: Node registered, awaiting CSR enrollment.
     - `ACTIVE`: Approved for normal operation.
     - `SUSPENDED`: Temporarily deactivated by an administrator; traffic rejected.
     - `REVOKED`: Permanently decommissioned or compromised; certificates invalidated.
  2. **Operational Connectivity State (`connectivityStatus`)**:
     - `OFFLINE`: No active connection or heartbeat exceeded timeout.
     - `ONLINE`: Active WebSocket connection and healthy heartbeats.
     - `DEGRADED`: Connected but reporting severe packet drops or resource exhaustion.
  - **Non-Negotiable Invariants & Transition Enforcement**:
     - **Service-Layer Enforcement**: Valid state transitions must be strictly enforced in `node.service.ts` before modifying persistence; input schema validation alone is insufficient.
     - **Terminal Revocation**: A `REVOKED` node cannot be transitioned back to `ACTIVE`, `SUSPENDED`, or `PENDING_ENROLLMENT`.
     - **No Enrollment Bypass**: A `PENDING_ENROLLMENT` node cannot be transitioned to `ACTIVE` through administrative PATCH; activation occurs exclusively upon verified certificate binding (Milestone 3.2).
     - **Reactivation Guard**: `SUSPENDED` nodes can be reactivated to `ACTIVE` exclusively through explicit, authenticated administrative action (`SECURITY_ADMIN`) with an audit reason. Automated machine events (heartbeats, reconnections) can NEVER reactivate suspended or revoked nodes.
     - **Idempotent Soft-Decommissioning**: `DELETE /api/v1/nodes/:id` performs a soft decommission by transitioning `lifecycleStatus` to `REVOKED` and setting `connectivityStatus` to `OFFLINE`. Security-sensitive node history, telemetry, and audit logs are preserved (hard deletion is prohibited). Repeated requests are idempotent.
  - **Configurable Heartbeat**: Heartbeat cadence defaults to **30 seconds**; timeout threshold defaults to **90 seconds** (configurable via environment variables `NODE_HEARTBEAT_INTERVAL_SEC` and `NODE_HEARTBEAT_TIMEOUT_SEC`).
- **Rationale**: Guarantees that administrative revocation is absolute and cannot be overridden by automated machine events.
- **Security/Reliability Impact**: Prevents rogue/compromised edge nodes from resuming operation without explicit administrative reactivation.
- **Evidence/Source**: Authoritative requirements Q40, Q41, Q42, Q65, Q66, and Q67.
- **Affected Files**: `backend/src/modules/node/node.model.ts`, `backend/src/modules/node/node.service.ts`.

