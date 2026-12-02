# F-IDS Architecture: Data Flow & Persistence Lifecycle

This document specifies the ingress, egress, transformation, persistence, and trust boundaries of all data entities in the F-IDS platform. Implemented data flows are separated from planned target flows.

---

## 1. Data Ingress & Egress Inventory

### Implemented Data Paths (Milestones 1 – 2.6)

| Endpoint / Channel | Direction | Payload Ingress | Payload Egress | Trust Boundary | Sensitive Fields |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `POST /api/v1/auth/login` | Inbound | `email`, `password` (JSON) | `accessToken`, `user` DTO; `refreshToken` in HttpOnly Cookie | Public Internet -> Express | Plaintext password (ephemeral, never logged) |
| `POST /api/v1/auth/refresh` | Inbound | `refreshToken` (HttpOnly Cookie or body) | New `accessToken`; Replacement `refreshToken` in Cookie | Browser Cookie -> Express | Refresh token value (hashed before persistence) |
| `POST /api/v1/auth/logout` | Inbound | `refreshToken` (Cookie / Body) | Generic 200 Success; Cleared Cookie | Browser Cookie -> Express | Refresh token identifier (`jti`) |
| `GET /api/v1/users` | Inbound | Query: `page`, `limit` | `users: UserPublicDto[]`, pagination metadata | Security Admin -> Express | None (passwords & tokens excluded) |
| `GET /api/v1/users/:id` | Inbound | Param: `id` (ObjectId) | `UserPublicDto` | Security Admin -> Express | None |
| `POST /api/v1/users` | Inbound | `email`, `password`, `role` (JSON) | Created `UserPublicDto` | Security Admin -> Express | Plaintext password (hashed prior to insert) |
| `PATCH /api/v1/users/:id/role` | Inbound | Param: `id`, Body: `role` | Updated `UserPublicDto` | Security Admin -> Express | None |
| `PATCH /api/v1/users/:id/status`| Inbound | Param: `id`, Body: `isActive` | Updated `UserPublicDto` | Security Admin -> Express | None |
| `GET /health/live` | Inbound | None | `status: "ok"`, `uptime`, `timestamp` | Unauthenticated / Public | None |
| `GET /health/ready` | Inbound | None | `status`, `dependencies: { mongodb, redis }` | Unauthenticated / Public | Connection strings/credentials masked |

### Planned Data Paths (Milestone 3+)

#### Administrative API Ingress (Host: `admin.fids.internal` / Standard HTTPS + JWT)

| Endpoint / Channel | Direction | Payload Ingress | Payload Egress | Trust Boundary | Status |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `GET /api/v1/nodes` | Inbound | Query: `page`, `limit`, `lifecycleStatus`, `connectivityStatus` | `nodes: NodePublicDto[]`, pagination metadata | Security Admin / Analyst -> Express | *Planned (M3.1)* |
| `GET /api/v1/nodes/:id` | Inbound | Param: `id` (ObjectId or `nodeId`) | `NodePublicDto` | Security Admin / Analyst -> Express | *Planned (M3.1)* |
| `POST /api/v1/nodes` | Inbound | `nodeId`, `hostname`, `ipAddress`, `name`, `tags` | Created `NodePublicDto` | Security Admin -> Express | *Planned (M3.1)* |
| `PATCH /api/v1/nodes/:id/lifecycle` | Inbound | Param: `id`, Body: `lifecycleStatus`, `reason` | Updated `NodePublicDto` | Security Admin -> Express | *Planned (M3.1)* |
| `DELETE /api/v1/nodes/:id` | Inbound | Param: `id` | Generic 200 Success / Decommission confirmation | Security Admin -> Express | *Planned (M3.1)* |
| `POST /api/v1/nodes/enrollment-tokens` | Inbound | `nodeId`, `expiresInMinutes` | Temporary one-time enrollment token | Security Admin -> Express | *Planned (M3.2)* |

#### Machine Ingress (Host: `nodes.fids.internal` / Nginx Controlled mTLS Proxy Path)

| Endpoint / Channel | Direction | Payload Ingress | Payload Egress | Trust Boundary | Status |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `POST /api/v1/nodes/heartbeat` | Inbound | Metrics: `{ cpu, memory, disk, dropRate }`, activeModelVersion | Acknowledged, serverTime, configFlags | Enrolled Edge Node (mTLS) -> Express | *Planned (M3.3)* |
| `GET /api/v1/nodes/me` | Inbound | None (Identity from verified mTLS cert headers) | `NodePublicDto` (own profile & status) | Enrolled Edge Node (mTLS) -> Express | *Planned (M3.3)* |
| `WSS /ws/nodes` | Bidirectional | Streaming metrics, telemetry keepalives | Allowlisted events, expiring admin commands | Enrolled Edge Node (mTLS) -> Express | *Planned (M3.3)* |
| `POST /api/v1/attacks` | Inbound | Source IP, Dest IP, Port, PCAP summary, Flow Stats | `attackId`, status: "INGESTED" | Enrolled Edge Node (mTLS) -> Central | *Planned (M4)* |
| `POST /api/v1/models/updates` | Inbound | Round ID, Client model weights, num_examples, metrics | Acknowledged | Enrolled Edge Node (mTLS) -> Central | *Planned (M6)* |
| `GET /api/v1/models/latest` | Inbound | None | Global model weights & version metadata | Enrolled Edge Node (mTLS) -> Central | *Planned (M6)* |

#### Outbound AI & Processing Paths

| Endpoint / Channel | Direction | Payload Ingress | Payload Egress | Trust Boundary | Status |
| :--- | :---: | :--- | :--- | :--- | :--- |
| `POST /api/v1/predictions` | Outbound | Redacted method, url, sanitized headers, sanitized body, IP, rate | `prediction`, `confidence`, `class_probabilities`, `features` | Central -> Python ML (HTTPS) | *Planned (M4)* |
| `POST /api/v1/ai/explanations` | Outbound | `event_id`, `prediction`, `confidence`, `model_version`, `features` | `explanation`, `recommendations`, `provider` | BullMQ -> Python ML (HTTPS) | *Planned (M5)* |
| `POST /api/v1/ai/summaries` | Outbound | `logs: string[]`, `focus: string` | `summary`, `key_findings`, `records_processed` | Admin -> Python ML (HTTPS) | *Planned (M5)* |
| `POST /api/v1/federated/rounds/*` | Outbound | Round configurations, client weights `{ coef, intercept }` | Round status, global aggregated model version | Central -> Python ML (HTTPS) | *Planned (M6)* |
| `WebSocket /socket.io` | Outbound | Subscription request | Real-time Alert Broadcast | Central -> Analyst Dashboard | *Planned (M5)* |

---

## 2. Persistence Locations & Ownership

```mermaid
erDiagram
    USERS ||--o{ SESSIONS : "issues"
    USERS {
        ObjectId _id PK
        string email UK "Normalized, trimmed, lowercase"
        string passwordHash "bcrypt (factor 12), select: false"
        string role "SECURITY_ADMIN | SECURITY_ANALYST"
        boolean isActive "Default true"
        Date lastLoginAt "Optional"
        Date createdAt
        Date updatedAt
    }

    SESSIONS {
        ObjectId _id PK
        string sessionId UK "UUID v4, token jti"
        ObjectId userId FK "References USERS._id"
        string refreshTokenHash "SHA-256 hex, select: false"
        Date expiresAt "TTL Indexed (auto-expire)"
        boolean isRevoked "Default false"
        Date revokedAt
        Date lastUsedAt
        string userAgent
        string ipAddress
    }

    NODES ||--o{ ATTACKS : "reports"
    NODES {
        ObjectId _id PK
        string nodeId UK "UUID / Machine Identifier"
        string hostname "FQDN or machine name"
        string ipAddress "Observed or registered IP"
        string certFingerprint "SHA-256 fingerprint of X.509 cert"
        string lifecycleStatus "PENDING_ENROLLMENT | ACTIVE | SUSPENDED | REVOKED"
        string connectivityStatus "OFFLINE | ONLINE | DEGRADED"
        Date lastHeartbeatAt "Updated every 30s heartbeat"
        string activeModelVersion "Current local ML model"
        ObjectId enrolledBy FK "References USERS._id (Admin who registered/enrolled)"
        Date enrolledAt "Timestamp of completed enrollment"
        Date revokedAt "Timestamp of decommissioning/revocation"
        string lifecycleReason "Audit reason for suspension/revocation"
        Date lastSeenAt "Last network contact"
        object metrics "CPU, RAM, disk, dropRate"
        Date createdAt
        Date updatedAt
    }

    ATTACKS {
        ObjectId _id PK
        ObjectId nodeId FK "References NODES._id"
        string sourceIp
        string destinationIp
        number destinationPort
        string protocol "TCP | UDP | ICMP"
        string classificationStatus "PENDING | CLASSIFIED | REJECTED"
        string severity "LOW | MEDIUM | HIGH | CRITICAL"
        Date detectedAt
    }
```

> [!NOTE]
> `USERS` and `SESSIONS` are fully **Implemented** (Milestones 2.1 and 2.3). `NODES` and `ATTACKS` are **Planned** schema models.

---

## 3. Sensitive Data Classification & Sanitization

| Data Classification | Fields | Storage Protection | In-Transit Protection | Logging Rule |
| :--- | :--- | :--- | :--- | :--- |
| **Passwords** | `password`, `passwordHash` | Salted bcrypt hash (`cost: 12`); never store plaintext. Mongoose `select: false`. | HTTPS (TLS 1.3) | **REDACTED**: Winston logger sanitization filter replaces any field named `password` with `[REDACTED]`. |
| **Refresh Tokens** | `refreshToken`, `refreshTokenHash` | SHA-256 cryptographic digest; Mongoose `select: false`. | `HttpOnly`, `SameSite: strict`, `Secure` cookie. | **REDACTED**: Token strings and cookie headers are sanitized by logger. |
| **Access Tokens** | Signed JWT string | Ephemeral (held in client memory, not stored in DB). | Authorization: Bearer header. | **REDACTED**: Token values never printed in console or audit logs. |
| **Secrets / Keys** | `JWT_SECRET`, `JWT_REFRESH_SECRET`, `MONGO_URI`, `REDIS_PASSWORD` | Environment variables validated via Zod on startup. | In-memory only; never exported. | **REDACTED**: Winston sanitizer redacts all sensitive environment keys. |
| **Node Certificates** | Client Certificate, Fingerprint | Stored in MongoDB `nodes` collection (Planned). | mTLS handshake. | Certificate bytes excluded from standard application logs. |
| **Outbound ML Telemetry** | `request.body`, `request.headers` | Never persisted with credentials. | HTTPS (TLS 1.3) to ML Service. | **MANDATORY SCRUBBING**: Header filter alone is insufficient. Body scrubber must replace `password`, `token`, and `secret` with `[REDACTED]` prior to outbound JSON serialization. |

---

## 4. Planned Queue Lifecycle & Outbox Pattern (Milestones 4 – 5)

When an Edge IDS Node dispatches high-velocity attack telemetry, data flows through the following lifecycle:

```mermaid
flowchart LR
    subgraph Ingestion["Ingestion Phase"]
        Node["Edge Node"] -->|"POST /api/v1/attacks"| Controller["attack.controller"]
        Controller -->|"Write Document"| AttackDB[("MongoDB: attacks")]
    end

    subgraph Outbox["Queueing Phase (Planned)"]
        Controller -->|"Enqueue Job"| BullMQ["BullMQ: alertQueue"]
        BullMQ -->|"Store State"| Redis[("Redis")]
    end

    subgraph Processing["Worker Phase (Planned)"]
        BullMQ -->|"Dispatch Job"| Processor["alert.processor"]
        Processor -->|"Feature Vector"| PyML["Python AI Service"]
        PyML -->|"Classification Result"| Processor
        Processor -->|"Update Document"| AttackDB
        Processor -->|"Push Notification"| SocketIO["Socket.IO Broadcast"]
    end
```

### Idempotency and Deduplication Requirements:
1. **Node Event Deduplication**: Edge nodes generate unique `eventId` or `nonce` values for every attack flow to prevent network re-transmissions from duplicating records.
2. **At-Least-Once Delivery**: BullMQ guarantees that jobs are delivered at least once. Attack processors must be idempotent: classifying an already classified attack document must be a no-op.
3. **Dead-Letter Queue (DLQ)**: Failed classification jobs retry 3 times with exponential backoff before being shifted to `ALERT_PROCESSING_DLQ` for analyst investigation.

