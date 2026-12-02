# F-IDS Milestone 4.0 Preflight: Attack Telemetry Ingestion, Flow Validation & Transactional Outbox

**Document Status:** Approved with Corrections  
**Target Milestone:** 4.0 — Attack Telemetry Ingestion, Flow Validation, Distributed Rate Limiting & Transactional Outbox  
**Authoritative Baseline:** `F_IDS_Backend_Requirements_QA_Full_Q1-Q75.pdf` (Q1, Q2, Q5, Q6, Q11, Q12, Q17–Q23, Q34, Q35, Q45, Q47, Q51, Q58–Q60, Q70, Q72), `api contract and implementaion fids.pdf` (v1.0.0, Page 5)  
**Preceding Milestones:** Complete (M1.0, M2.1–M2.6, M3.1, M3.2, M3.3 — 34 Test Suites, 417 Tests Passing)  

---

## 1. Executive Summary & Authoritative Foundations

### 1.1 Objective
Milestone 4.0 establishes the core security telemetry pipeline for the F-IDS platform. It allows enrolled, active edge sensor nodes (`nodes.fids.internal`) to ingest high-throughput network flow attacks and anomaly detections (`POST /api/v1/attacks`) under strict mutual TLS client authentication and Redis-backed per-node rate limiting. It guarantees zero data loss when downstream brokers (Redis/BullMQ) or ML services are unavailable by persisting attacks and asynchronous relay events inside an atomic MongoDB Transactional Outbox (`Attack` + `OutboxEvent`). It also delivers cursor-paginated, filterable attack queries for human security analysts (`GET /api/v1/attacks`), audited investigation workflow transitions, and audited administrative dead-letter recovery.

### 1.2 Baseline Verification State
The backend foundation, user authentication, RBAC, node management, one-time enrollment, Private CA client, mTLS ingress, heartbeat watchdog, Socket.IO gateway, and administrative commands are fully implemented and verified:
- **TypeScript Compilation:** Clean (`tsc --noEmit` and `npm run build` exit code 0).
- **Test Suite Verification:** 34 test suites, 417 unit and integration tests passing deterministically.
- **Git State:** Clean working tree on branch `ayush-dev`.

### 1.3 Authoritative Requirements Traceability (Q1–Q75)

| Requirement / Decision | Topic | Authoritative Mandate | Implementation Strategy in M4.0 |
| :--- | :--- | :--- | :--- |
| **Q1 / Q2 / Q58 / Q60** | Authenticated Ingress | Use mTLS for IDS-node communication; derive node identity exclusively from verified client certificate; do **NOT** trust client-supplied `nodeId`. | `POST /api/v1/attacks` mounted with `requireNodeMtls` and `requireHost(['nodes.fids.internal'])`. `req.node.nodeId` injected from certificate lookup. Reject request if body `nodeId` mismatches. |
| **Q5 / Q6** | Attack vs. Alert Separation | Give attacks their own investigation status while keeping alert/response status separate. | Attacks use lifecycle: `DETECTED` → `INVESTIGATING` → `CONFIRMED` / `FALSE_POSITIVE` → `CLOSED`. Alerts remain separate in M5.0. |
| **Q11** | Pagination Strategy | Use cursor-based pagination for attack records. | `GET /api/v1/attacks` implements opaque base64 cursor (`_id` + `detectedAt`) pagination with configurable bounds. |
| **Q12** | Attack API Filters | Support filters: `nodeId`, `attackType`, `severity`, `investigationStatus`, `startDate`, `endDate`, plus cursor, limit, and sort. | Strict Zod query validator and bounded MongoDB compound index lookups. |
| **Q17** | MongoDB Unavailable | Use bounded backend retries, then return HTTP 503; IDS client retries using the same `eventId`. | Transaction runner performs bounded retries on transient write conflicts; returns 503 `DB_UNAVAILABLE` on persistent failure. |
| **Q18** | Redis Unavailable | Use the outbox pattern so persisted attacks are not lost when Redis is unavailable. | Ingestion does not depend on immediate Redis availability; attack and `OutboxEvent` are committed to MongoDB before any queue dispatch. |
| **Q19** | Strict Transaction Atomicity | Create the attack and outbox event in a MongoDB transaction. | Uses `mongoose.startSession()` and `session.withTransaction()` to write `Attack` and `OutboxEvent` atomically. **No silent non-atomic fallback.** If transactions are unsupported on the configured database, ingestion fails closed with HTTP 503. |
| **Q20** | Outbox Processing | Mark outbox event `PROCESSED`, retain it temporarily, then clean it up. | Outbox worker claims event via atomic lease, publishes to BullMQ (`jobId: eventId`), and transitions status to `PROCESSED`. Retention policy confirmed before TTL index activation. |
| **Q21** | Outbox Retries & DLQ | Automatic retries with exponential backoff and maximum; move permanently failing events to dead-letter state/collection. | Outbox worker increments `retryCount`, computes `nextRetryAt = now + (2^retries * 1000ms)`, moves to `DEAD_LETTER` after 5 failures. |
| **Q22 / Q23** | Dead-Letter Recovery | Reprocess the same outbox event; Admins can manually retry dead-letter events; action is audited. | `POST /api/v1/attacks/outbox/dead-letter/:id/retry` restricted to `SECURITY_ADMIN` with audit log generation (`DLQ_RETRIED`). |
| **Q45 / Q51 / Q70** | Stale Model Telemetry | Accept attack events regardless of whether the node runs an outdated model version; preserve `modelVersion`. | Ingestion schema validates `modelVersion` format but never rejects attacks due to outdated model version. |
| **Q47 / Q72** | Distributed Rate Limiting | Use client-specific limits with Redis-backed distributed state; IDS limits are per authenticated node. | Implements Redis sliding-window middleware using key `ratelimit:node:<nodeId>`. If Redis is unavailable, falls back to a bounded local in-memory counter with security warning logs. |

---

## 2. Ingress & Telemetry Data Contracts

### 2.1 Ingress Submission Contract (`POST /api/v1/attacks`)

Mounted strictly on `nodes.fids.internal` behind Nginx reverse proxy with mutual TLS (`requireNodeMtls`).

```http
POST /api/v1/attacks HTTP/1.1
Host: nodes.fids.internal
Content-Type: application/json
X-SSL-Client-Verify: SUCCESS
X-SSL-Client-SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
X-Request-Id: 9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d

{
  "eventId": "evt_node01_1717000000000_a1b2",
  "attackType": "SQL_INJECTION",
  "severity": "HIGH",
  "confidence": 0.9811,
  "modelVersion": "logistic_regression_v1.0.0",
  "sourceIp": "192.168.1.105",
  "destinationIp": "10.0.0.10",
  "destinationPort": 443,
  "protocol": "TCP",
  "detectedAt": "2026-10-29T20:30:00.000Z",
  "payloadSummary": {
    "uri": "/api/users/login?redirect=admin",
    "method": "POST",
    "matchedRule": "SQLI_TAUTOLOGY_OR_TRUE",
    "entropy": 4.3925
  },
  "flowMetrics": {
    "flowDurationMs": 124,
    "packetCount": 14,
    "byteCount": 1840,
    "packetDropRatio": 0.0
  }
}
```

#### Response (`201 Created` or `200 OK` on idempotent retry):
```json
{
  "success": true,
  "data": {
    "attackId": "653b8f1a8e2b3c4d5e6f7a8b",
    "eventId": "evt_node01_1717000000000_a1b2",
    "status": "DETECTED",
    "investigationStatus": "DETECTED",
    "createdAt": "2026-10-29T20:30:01.120Z"
  }
}
```

### 2.2 Attack Record Domain Model & Constants Reconciled with ML Contract

Per `api contract and implementaion fids.pdf` (Page 5, "Attack Classes Enum (`prediction`)"), the authorized classification baseline consists of:
`"Normal"`, `"SQL Injection"`, `"XSS"`, `"Brute Force"`, and `"Other/Anomaly"`.

```typescript
export enum AttackType {
  NORMAL = 'NORMAL',
  SQL_INJECTION = 'SQL_INJECTION',
  XSS = 'XSS',
  BRUTE_FORCE = 'BRUTE_FORCE',
  OTHER_ANOMALY = 'OTHER_ANOMALY'
}

export enum AttackSeverity {
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL'
}

export enum AttackInvestigationStatus {
  DETECTED = 'DETECTED',
  INVESTIGATING = 'INVESTIGATING',
  CONFIRMED = 'CONFIRMED',
  FALSE_POSITIVE = 'FALSE_POSITIVE',
  CLOSED = 'CLOSED'
}
```

*(Note: Custom attack classifications such as `DOS_FLOOD` and `PORT_SCAN` are excluded from the baseline enum and categorized under `OTHER_ANOMALY`, tracked in `OPEN_QUESTIONS.md` #9).*

### 2.3 Transactional Outbox Schema (`backend/src/modules/attack/outbox.model.ts`)

```typescript
export enum OutboxStatus {
  PENDING = 'PENDING',
  CLAIMED = 'CLAIMED',
  PROCESSED = 'PROCESSED',
  FAILED = 'FAILED',
  DEAD_LETTER = 'DEAD_LETTER'
}

export interface IOutboxEvent {
  _id: Types.ObjectId;
  eventId: string;                  // Unique client/attack event correlation ID (Unique Index)
  aggregateType: 'ATTACK';
  aggregateId: Types.ObjectId;      // Reference to Attack._id
  eventType: 'ATTACK_INGESTED';
  payload: Record<string, unknown>; // Snapshot of attack for async workers
  status: OutboxStatus;
  retryCount: number;
  maxRetries: number;
  lastError?: string;
  nextRetryAt: Date;
  lockedUntil?: Date;               // Lease expiration timestamp for atomic multi-worker safety
  lockedBy?: string;                // Worker instance identifier
  processedAt?: Date;               // Populated strictly when status becomes PROCESSED
  createdAt: Date;
  updatedAt: Date;
}
```

---

## 3. Strict Persistence Atomicity & Fail-Safe Invariant (Q17–Q19)

### 3.1 No Silent Non-Atomic Fallback
1. Ingestion of security telemetry requires guaranteed delivery to the downstream alert processing pipeline.
2. Ingestion persists the `Attack` document and the corresponding `OutboxEvent` inside a single MongoDB multi-document transaction (`session.withTransaction`).
3. If MongoDB transactions are not supported by the underlying database engine, the backend **must not fall back to non-atomic sequential writes**. Non-atomic persistence creates split-brain vulnerabilities where an attack exists in the database with no outbox event (silent data loss) or an outbox event references a nonexistent attack document.
4. If transactions are unsupported or transient retries are exhausted, the ingestion endpoint fails safely with HTTP 503 (`DB_TRANSACTIONS_UNAVAILABLE`). The edge sensor retains the event and retries using the same `eventId`.

### 3.2 Real-World Database Capability Verification
The application verifies actual transaction capability against the configured database connection by attempting a lightweight session transaction probe during initialization or health checks, rather than trusting static client topology string flags alone.

---

## 4. Distributed Rate Limiting & Fail-Safe Strategy (Q47, Q72)

### 4.1 Redis Distributed Counter
- **Key Pattern:** `ratelimit:node:<nodeId>`
- **Window:** Configurable sliding window (default: 100 requests per 10-second window per node).
- **Cluster Enforcement:** Handled via Redis atomic pipelines (`MULTI` / `INCR` + `EXPIRE`).

### 4.2 Security Analysis of Redis Downtime & Chosen Fallback
- **Security Trade-Off:**
  - *Pure Fail-Open*: Guarantees that edge sensors never drop legitimate attack reports during a Redis blip, but allows unthrottled ingestion if an attacker compromises a sensor or floods the ingress.
  - *Pure Fail-Closed*: Prevents DoS on the backend, but drops genuine attack detections during transient cache downtime.
- **Chosen Architecture (Bounded Local Fallback):**
  - When Redis commands throw connection errors (`ECONNREFUSED`, `ETIMEDOUT`), the rate limiting middleware falls back to a **local bounded in-memory token bucket** per Express process (e.g. max 50 req/10s per node per process).
  - Backend logs a high-severity operational alert: `[SECURITY_WARN] Redis rate limiting unavailable; falling back to bounded process-local limits. Distributed quotas are degraded.`
  - The system explicitly acknowledges that distributed cluster-wide quotas are degraded during Redis partition, while bounding the maximum ingest throughput per Node.js worker process.

---

## 5. Outbox Relay Lease Strategy & Duplicate-Safe Publication (Q20–Q23)

### 5.1 Atomic Worker Claim/Lease Strategy
To prevent race conditions among multiple worker containers, the outbox processor claims events using atomic conditional updates:
```typescript
const claimedEvents = await OutboxEvent.findOneAndUpdate(
  {
    status: { $in: [OutboxStatus.PENDING, OutboxStatus.FAILED] },
    nextRetryAt: { $lte: new Date() },
    $or: [
      { lockedUntil: { $exists: false } },
      { lockedUntil: { $lte: new Date() } }
    ]
  },
  {
    $set: {
      status: OutboxStatus.CLAIMED,
      lockedUntil: new Date(Date.now() + 30000), // 30-second lease
      lockedBy: workerInstanceId
    }
  },
  { new: true }
);
```

### 5.2 Duplicate-Safe BullMQ Publication & Crash Recovery
1. When relaying to BullMQ, the worker assigns `jobId: event.eventId`.
2. BullMQ natively deduplicates jobs with identical `jobId` values within the queue's active/delayed retention scope.
3. **Crash Recovery Scenario:** If a worker process crashes after enqueueing to BullMQ but before setting `status = PROCESSED` in MongoDB:
   - The worker's 30-second lease (`lockedUntil`) expires.
   - Another worker instance claims the event during its polling sweep.
   - The new worker attempts to add the job to BullMQ with `jobId: event.eventId`.
   - BullMQ recognizes the existing job ID and rejects/deduplicates the duplicate submission.
   - The worker marks the MongoDB outbox record as `PROCESSED`.
   - Zero telemetry is lost, and downstream processors receive exactly-once execution semantics.

---

## 6. Investigation Workflow, Dead-Letter Recovery & Auditing (Q6, Q22–Q25)

### 6.1 Investigation Status State Machine
- Allowed state transitions:
  - `DETECTED` → `INVESTIGATING`
  - `INVESTIGATING` → `CONFIRMED` | `FALSE_POSITIVE`
  - `CONFIRMED` → `CLOSED`
  - `FALSE_POSITIVE` → `CLOSED`
- Direct jumps from `DETECTED` to `CLOSED` or backwards transitions are rejected with HTTP 400 (`INVALID_STATUS_TRANSITION`).
- Authorization: Protected by `authorizeRoles(UserRole.SECURITY_ADMIN, UserRole.ANALYST)`.
- Audit Logging: Every status change produces an immutable record in `auditLogs` containing:
  `{ action: 'ATTACK_INVESTIGATION_UPDATED', actorId, actorRole, attackId, previousStatus, newStatus, reason, timestamp }`.

### 6.2 Administrative Dead-Letter Recovery
- Route: `POST /api/v1/attacks/outbox/dead-letter/:id/retry`
- Authorization: Strictly `authorizeRoles(UserRole.SECURITY_ADMIN)`. Analysts are rejected with HTTP 403.
- Mutation: Resets `status = PENDING`, `retryCount = 0`, `nextRetryAt = new Date()`, `lockedUntil = null`, `lockedBy = null`.
- Audit Logging: Generates immutable audit record `{ action: 'DLQ_RETRIED', actorId, outboxEventId, eventId, timestamp }`.

### 6.3 Data Retention & TTL Index Safeguards
- **Attacks Collection:** Automatic TTL deletion is **DISABLED**. Attack records represent authoritative forensic evidence and remain preserved indefinitely until a compliance data retention policy is formally approved.
- **Outbox Collection:** A TTL index may strictly be created on `processedAt` with a conservative 7-day retention (`expireAfterSeconds: 604800`). Because `processedAt` is `undefined` on `PENDING`, `CLAIMED`, `FAILED`, and `DEAD_LETTER` events, MongoDB's TTL index will **NEVER** delete un-relayed or dead-letter events.

---

## 7. Phased Implementation Roadmap

1. **Phase 1: Constants, Types & Strict Zod Validation**
   - Populate `backend/src/constants/attack.constants.ts` with reconciled enums (`AttackType`, `AttackSeverity`, `AttackInvestigationStatus`, `OutboxStatus`).
   - Define domain interfaces and DTOs in `backend/src/modules/attack/attack.types.ts`.
   - Implement `backend/src/modules/attack/attack.validator.ts` with strict Zod schemas for ingestion payload, query filters (cursor, bounds, dates), and investigation updates.
   - Add unit tests for validation schemas.

2. **Phase 2: Data Models, Idempotency & Atomic Outbox Persistence**
   - Implement `backend/src/modules/attack/attack.model.ts` (compound indexes, unique index on `eventId`).
   - Implement `backend/src/modules/attack/outbox.model.ts` (unique index on `eventId`, lease fields).
   - Implement `backend/src/modules/attack/attack.service.ts` (`ingestAttackWithOutbox`, `listAttacksWithCursor`, `getAttackById`, `updateInvestigationStatus`).
   - Guarantee strict MongoDB transaction atomicity with fail-safe error handling when transactions are unavailable.

3. **Phase 3: Redis Distributed Rate Limiting & Bounded Fallback**
   - Implement `backend/src/middlewares/rateLimit.middleware.ts` with Redis sliding window (`ratelimit:node:<nodeId>`) and bounded in-memory fallback on connection failure.

4. **Phase 4: Dual-Boundary Route Mounting & Controllers**
   - Implement `backend/src/modules/attack/attack.controller.ts`.
   - Mount machine ingress `POST /api/v1/attacks` on `nodes.fids.internal` with mTLS and per-node rate limiting.
   - Mount human query and investigation routes under JWT auth and RBAC (`ANALYST` / `SECURITY_ADMIN`).

5. **Phase 5: Durable Outbox Relay & Worker Integration**
   - Implement `backend/src/modules/attack/outbox.service.ts` (`processPendingOutboxEvents`, `retryDeadLetterEvent`).
   - Wire outbox poller loop into `backend/src/workers/worker.ts` with lease management, exponential backoff, BullMQ publication, and dead-letter transitions.

6. **Phase 6: Comprehensive Unit & Integration Verification**
   - Execute complete test suite and verify all security invariants and error states.
