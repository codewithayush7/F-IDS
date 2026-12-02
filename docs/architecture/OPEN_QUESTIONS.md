# F-IDS Architecture: Open Architectural, Security, & Operational Questions

This document maintains a living, numbered inventory of unresolved design decisions, missing interface contracts, and technical debt. Each question identifies its architectural impact, risk, and the owning team responsible for resolution.

---

### 1. Python ML Service Contract Clarifications & Operational Parameters
- **Question**: Following review of `api contract and implementaion fids.pdf` (v1.0.0), four specific operational items require sign-off from the AI service owner:
  1. *Password scrubbing in request bodies*: Can the ML model inspect traffic effectively if the backend scrubs `password` to `[REDACTED]` in `request.body`?
  2. *Cold-start latency on Render*: How will 30–60 second cold starts on Render free tier be managed to avoid continuous fail-open timeouts on ingress?
  3. *Synchronous ingress placement*: Should `/api/v1/predictions` be invoked synchronously on all Express traffic or asynchronously on edge attack reports (ADR-015)?
  4. *Deep neural net parameter tensor format*: In `/api/v1/federated/rounds/{id}/updates`, how will large model weight matrices be serialized beyond simple logistic regression coefficients?
- **Impact**: Determines client design in `backend/src/services/ml.service.ts` and middleware mounting strategy.
- **Risk**: High (blocks Milestone 4 & 6 implementation).
- **Owning Team**: AI / Data Science Team.
- **Resolution Plan**: Detailed in `docs/implementation/AI_INTEGRATION_PLAN.md`.

---

### 2. Edge IDS Node Ingress & mTLS Termination Architecture (RESOLVED)
- **Question**: Where will X.509 client certificate verification be terminated: directly inside the Node.js process using native TLS sockets, or at an upstream ingress reverse proxy that injects verified client headers into requests?
- **Resolution**: **RESOLVED** per authoritative requirements Q33 and Q58 (ADR-012 and ADR-018).
  1. Nginx is the agreed production mTLS termination point on dedicated host `nodes.fids.internal`.
  2. The Node.js Express backend trusts authenticated identity headers (`X-SSL-Client-Cert-Thumbprint`, `X-SSL-Client-CN`, `X-SSL-Client-Verify`) strictly through an isolated internal proxy path. Direct external client-supplied certificate headers are rejected.
  3. Host-level separation isolates human-facing APIs (`admin.fids.internal` / `api.fids.internal`) from node APIs.
- **Status**: **RESOLVED / Approved** (ADR-012, ADR-018).

---

### 3. Distributed Rate Limiting & Brute-Force Protection
- **Question**: Should rate limiting be implemented strictly in-memory (using `express-rate-limit`) or backed by Redis (using `rate-limit-redis`) across all clustered backend instances?
- **Impact**: `backend/src/middlewares/rateLimit.middleware.ts` is currently a 0-byte placeholder. In-memory limiting does not protect horizontally scaled deployments.
- **Risk**: Medium (vulnerability to distributed credential stuffing on `/api/v1/auth/login`).
- **Owning Team**: Backend Engineering.
- **Recommendation**: Use Redis-backed rate limiting with a fallback to memory if Redis is unavailable.

---

### 4. Distributed Locking for Multi-Administrator Concurrency Guard
- **Question**: Should administrative mutations (deactivation and demotion of administrators) employ a Redis distributed lock (`Redlock`) or MongoDB multi-document transactions to eliminate the read-then-write race condition in `user.service.ts`?
- **Impact**: Currently, two administrators issuing simultaneous demotion requests could pass the `activeAdminCount <= 1` read check concurrently and leave the system with 0 active administrators.
- **Risk**: Low (requires rare, near-simultaneous administrative actions).
- **Owning Team**: Backend Engineering.
- **Resolution Plan**: Address prior to multi-admin production rollout.

---

### 5. Ingestion Outbox vs. Direct Queue Enqueue for Attack Telemetry
- **Question**: When an edge node reports an attack via `POST /api/v1/attacks`, should the event be pushed directly to BullMQ, or persisted to a dedicated `Outbox` collection in MongoDB and published via change streams?
- **Impact**: Direct queue insertion risks telemetry loss if Redis fails immediately after the MongoDB attack write. An Outbox pattern guarantees at-least-once delivery at the cost of additional storage and write latency.
- **Risk**: Medium (telemetry reliability under Redis network partitions).
- **Owning Team**: Backend Engineering / System Architect.
- **Status**: Tracked in [ARCHITECTURE_DECISIONS.md](ARCHITECTURE_DECISIONS.md#adr-013-transactional-outbox-vs-direct-queue-enqueue-for-attacks).

---

### 6. Real-Time Telemetry & Alert Broadcast Transport
- **Question**: Should real-time telemetry streaming to the frontend web dashboard use full duplex WebSockets (`socket.io`), Server-Sent Events (SSE), or HTTP long-polling?
- **Impact**: Determines the implementation of `backend/src/services/socket.service.ts` and horizontal cluster scalability (e.g. requiring Redis Pub/Sub adapters for Socket.IO).
- **Risk**: Medium.
- **Owning Team**: Frontend and Backend Teams.
- **Recommendation**: Socket.IO with `@socket.io/redis-adapter` for multi-instance scaling.

---

### 7. Initial Bootstrap / Seed Administrator Provisioning Process
- **Question**: What is the authoritative mechanism for provisioning the initial `SECURITY_ADMIN` account in a clean database?
- **Impact**: `backend/src/bootstrap/index.ts` is currently an empty 0-byte file. The system currently requires database seeds or manual CLI scripts to insert the first admin account.
- **Risk**: Low to Medium (affects CI/CD and production deployment automation).
- **Owning Team**: DevOps / Platform Engineering.
- **Recommendation**: Create an idempotent CLI script (`npm run seed:admin`) that reads bootstrap credentials from environment variables (`BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`) only when `User.countDocuments({ role: 'SECURITY_ADMIN' }) === 0`.

---

### 8. Immediate Revocation for Stateless Access Tokens
- **Question**: Should access tokens incorporate a `sessionId` claim so that logging out or revoking a session instantly invalidates existing access tokens before their 15-minute natural expiration?
- **Impact**: Requires updating `AccessTokenClaims` in `generateToken.ts`, adding an extra session verification check in `auth.middleware.ts`, and evaluating the latency impact on high-frequency API endpoints.
- **Risk**: Low to Medium (balance between pure stateless scalability and immediate revocation granularity).
- **Owning Team**: Security Architect / Backend Engineering.

---

### 9. Attack Classification Taxonomy Scope & Network Flood Handling
- **Question**: Should network DoS/DDoS floods and port scanning have explicit first-class values in `AttackType`, or must edge sensor telemetry categorize them under `OTHER_ANOMALY` to match the 5-class baseline?
- **Baseline Context**: The authoritative ML contract (`api contract and implementaion fids.pdf` v1.0.0, Page 5) specifies five classification targets: `"Normal"`, `"SQL Injection"`, `"XSS"`, `"Brute Force"`, and `"Other/Anomaly"`.
- **Impact**: Backend `AttackType` enum and ingestion validation schemas must strictly conform to the 5 authorized values (`NORMAL`, `SQL_INJECTION`, `XSS`, `BRUTE_FORCE`, `OTHER_ANOMALY`). Network-layer attacks such as SYN floods or port sweeps cannot be given custom enum values (`DOS_FLOOD`, `PORT_SCAN`) without an authorized change to the ML contract.
- **Risk**: Low (telemetry remains ingestible under `OTHER_ANOMALY`).
- **Owning Team**: AI / Data Science Team & Security Engineering.
- **Status**: Documented as an open question; backend standardizes strictly on the 5-class baseline for Milestone 4.0.

---

### 10. Central Telemetry Retention & Compliance Policy
- **Question**: What is the authoritative retention window for raw attack telemetry (`attacks` collection) and processed outbox events (`outboxEvents` collection)?
- **Impact**: Premature TTL deletion could destroy forensic evidence needed for security audits or incident response. Automatic database TTL indexes must not be enabled on security telemetry until retention and compliance requirements are formalized.
- **Risk**: High (potential data loss for compliance audits).
- **Owning Team**: Security Governance / Compliance Team.
- **Resolution Plan**: Outbox events with `status: 'PROCESSED'` retain a placeholder retention index candidate, but raw attacks and dead-letter queue records must never have automated TTL expiration without formal policy approval.


