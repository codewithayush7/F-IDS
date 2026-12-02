# F-IDS Architecture: Security Boundaries & Hardening Specifications

This document defines the security architecture, threat model boundaries, cryptographic policies, and unresolved hardening measures across the F-IDS platform.

---

## 1. Identity & Trust Boundaries

F-IDS strictly isolates **Human Operators** from **Automated Network Sensors (Edge IDS Nodes)**. They occupy distinct trust domains, connect over separate hostnames, and utilize non-interchangeable authentication protocols:

```mermaid
flowchart TD
    subgraph HumanDomain["Human Security Domain (admin.fids.internal / api.fids.internal)"]
        HumanAdmin["Security Admin<br/>(Full Administrative Control)"]
        HumanAnalyst["Security Analyst<br/>(Read / Triage Telemetry)"]
        HumanToken["Bearer JWT (15m expiry) +<br/>HttpOnly Refresh Cookie (7d)"]
        HumanRBAC["Database-Backed Role Check<br/>(Immediate Revocation)"]
    end

    subgraph SensorDomain["Edge Sensor Domain (nodes.fids.internal)"]
        EdgeSensor["Edge IDS Node<br/>(Sensor Host)"]
        NodeKey["Private Key in TPM / Local FS<br/>(Never leaves sensor)"]
        NodeIdentity["X.509 Client Certificate<br/>(Signed by Private CA)"]
        NginxIngress["Nginx Reverse Proxy<br/>(mTLS Termination & Host Isolation)"]
    end

    subgraph PKIDomain["PKI Trust Domain (ca.fids.internal)"]
        PrivateCA["Separate Private CA Service<br/>(Holds CA Private Key)"]
        EnrollmentToken["Temporary One-Time Token<br/>(15m TTL, single use)"]
    end

    subgraph CoreBackend["Central F-IDS Backend (Express Monolith)"]
        AdminAPIs["Administrative APIs<br/>(/api/v1/users, /api/v1/auth, /api/v1/nodes)"]
        NodeIngressAPIs["Node Ingress APIs<br/>(Internal Controlled Proxy Path)"]
    end

    HumanAdmin --> HumanToken --> AdminAPIs
    HumanAnalyst --> HumanToken --> AdminAPIs
    HumanToken --> HumanRBAC

    HumanAdmin -->|"Issue Token"| EnrollmentToken
    EdgeSensor --> NodeKey -->|"CSR + Token"| PrivateCA
    PrivateCA -->|"Issue Cert"| NodeIdentity
    NodeIdentity -->|"mTLS Handshake"| NginxIngress
    NginxIngress -->|"Controlled Internal Path"| NodeIngressAPIs

    EdgeSensor -. "ACCESS BLOCKED (Perimeter Host Filter & No JWT)" .-> AdminAPIs
    HumanToken -. "ACCESS BLOCKED (No Client Cert on nodes host)" .-> NodeIngressAPIs
```

### Boundary Isolation & Least-Privilege Rules:
1. **Host-Level Separation (ADR-018 / Q34, Q59)**:
   - Human APIs are served on `admin.fids.internal` / `api.fids.internal`. Only HTTPS + JWT authentication is accepted; mTLS is disabled.
   - Node APIs are served exclusively on `nodes.fids.internal`. Mandatory mTLS is terminated at Nginx; JWT authentication is not accepted.
2. **Zero Shared Credentials & Zero CA Key Leakage (ADR-008, ADR-019 / Q29, Q54–Q57)**:
   - An Edge IDS Node has no human account, no password, and no representation in the `User` collection.
   - The central Node.js backend **never holds the CA private key** and never generates or stores edge private keys.
   - Nodes generate and retain private keys locally (in TPM or hardened filesystem).
3. **Controlled Proxy Path Trust (ADR-012 / Q33, Q58)**:
   - Express trusts client certificate headers (`X-SSL-Client-Cert-Thumbprint`, `X-SSL-Client-CN`, `X-SSL-Client-Verify`) **strictly over an isolated internal network path** (Unix socket or private Docker network). Direct external client-supplied certificate headers are dropped.
4. **Strict Node Least-Privilege Matrix (Q35, Q60)**:
   - Enrolled IDS nodes are restricted exclusively to **6 permitted operations**:
     1. Attack submission (`POST /api/v1/attacks`)
     2. Heartbeat (`POST /api/v1/nodes/heartbeat`)
     3. WebSocket streaming (`WSS /ws/nodes` with an explicit allowlist of events)
     4. Model update submission (`POST /api/v1/models/updates`)
     5. Latest model retrieval (`GET /api/v1/models/latest`)
     6. Own-status retrieval (`GET /api/v1/nodes/me`)
   - Any attempt by a node to access user-management, administrative, or unauthorized endpoints is blocked immediately (403 Forbidden).
5. **Dual-State Non-Reactivation Invariant (ADR-020 / Q40–Q42, Q65–Q67)**:
   - Administrative lifecycle state (`lifecycleStatus`: `PENDING_ENROLLMENT`, `ACTIVE`, `SUSPENDED`, `REVOKED`) is strictly decoupled from operational connectivity state (`connectivityStatus`: `OFFLINE`, `ONLINE`, `DEGRADED`).
   - **Non-negotiable rule**: A node whose `lifecycleStatus` is `SUSPENDED` or `REVOKED` **must NEVER be automatically reactivated** to `ACTIVE` by sending a heartbeat or reconnecting.
6. **Expiring Administrative Node Commands (Q36–Q39, Q61–Q64)**:
   - Administrative commands to edge nodes must be authenticated (`SECURITY_ADMIN`), audited, and have a mandatory `expiresAt` timestamp. Commands that expire while a node is offline are permanently discarded upon reconnection.
7. **Role Segregation**: `SECURITY_ANALYST` human tokens are forbidden (HTTP 403) from invoking administrative or user-management endpoints.
8. **Service-Enforced Lifecycle Transitions & Soft Decommissioning (ADR-020)**:
   - Lifecycle state transitions are strictly validated in `node.service.ts`.
   - `REVOKED` is terminal: a revoked node can never be transitioned back to `ACTIVE`, `SUSPENDED`, or `PENDING_ENROLLMENT`.
   - `PENDING_ENROLLMENT` cannot be activated via administrative PATCH; activation occurs exclusively upon verified certificate binding (Milestone 3.2).
   - Re-activation from `SUSPENDED` to `ACTIVE` requires an explicit, audited `SECURITY_ADMIN` lifecycle operation. Heartbeats and reconnections never reactivate suspended/revoked nodes.
   - Decommissioning (`DELETE /api/v1/nodes/:id`) performs a soft decommission to `REVOKED` with `OFFLINE` connectivity, preserving historical telemetry, attack logs, and audit logs. Repeated calls are idempotent.
9. **Strict Field Ownership & Input Immunity**:
   - APIs strictly separate administrator-writable fields (`nodeId`, `hostname`, `name`, `ipAddress`, `tags`, `lifecycleStatus`, `reason`) from server-managed fields (`_id`, `certFingerprint`, `connectivityStatus`, `lastHeartbeatAt`, `lastSeenAt`, `enrolledAt`, `enrolledBy`, `metrics`, `activeModelVersion`, `revokedAt`).
   - Ordinary input DTOs use Zod strict mode to reject any server-managed fields. Public DTO projections ensure no internal persistence fields or secrets are exposed.

---

## 2. Cryptographic Policies & Secret Storage

### Password Hashing
- **Algorithm**: Salted bcrypt (`bcryptjs`).
- **Work Factor (Cost)**: Configured to **12** rounds in production, providing resistance against GPU-accelerated dictionary attacks.
- **Enforcement**: Plaintext passwords are validated via `strongPasswordSchema` (minimum 8 characters, maximum 128 characters) and hashed via `hashPassword()` immediately prior to document creation. Plaintext is never saved or logged.
- **Field Hiding**: `passwordHash` in `auth.model.ts` is declared with `select: false` to prevent accidental inclusion in MongoDB query results.

### Refresh Token Security
- **Algorithm**: Cryptographically secure pseudorandom token string signed with `JWT_REFRESH_SECRET`.
- **Database Storage**: The raw token is **never stored**. Only its **SHA-256 digest** (`crypto.createHash('sha256')`) is stored in the `Session` model.
- **Verification**: Candidate refresh tokens are hashed and compared to stored hashes using constant-time comparison (`crypto.timingSafeEqual`) to prevent side-channel timing attacks.
- **Rotation Mechanics**: Every `/refresh` call atomically replaces the stored SHA-256 hash with a new token hash. Reusing an old refresh token fails immediately with 401 Unauthorized.
- **Cookie Flags**:
  - `HttpOnly: true` (inaccessible to JavaScript; protects against XSS).
  - `SameSite: strict` (prevents Cross-Site Request Forgery / CSRF).
  - `Secure: true` in production (transfers strictly over HTTPS).
  - `Path: '/api/v1/auth'` (cookie is only sent to authentication endpoints).

### Access Token Security
- **Algorithm**: HMAC-SHA256 (`HS256`) signed with `JWT_SECRET`.
- **Claims**: `{ sub: userId, role: UserRole, type: 'access' }`.
- **Lifespan**: Short-lived (default `15m` via `JWT_EXPIRES_IN`).
- **Secret Separation**: `JWT_SECRET` and `JWT_REFRESH_SECRET` must be distinct, high-entropy strings (minimum 32 characters, enforced by Zod configuration validation).

---

## 3. Request Sanitization & Logging Protections

To prevent credential leakage in application logs and monitoring streams:
1. **Winston Log Sanitizer (`logger.ts`)**:
   - A recursive redaction filter mutates logging metadata to replace sensitive keys with `[REDACTED]`.
   - Redacted keys: `password`, `token`, `secret`, `authorization`, `cookie`, `jwt`, `jwt_secret`, `jwt_refresh_secret`, `mongo_uri`, `redis_password`.
2. **HTTP Request Logger (`requestLog.middleware.ts`)**:
   - Logs only non-sensitive HTTP request metadata: `method`, `url`, `statusCode`, `durationMs`, `requestId`, `ip`, and `user-agent`.
   - Never logs request headers or request bodies.
3. **Correlation ID Tracking**:
   - Assigns a UUID `X-Request-Id` to every request (or reuses incoming client correlation headers) for traceable security audit logs.
4. **Helmet Security Headers**:
   - Configured in `app.ts` to set standard security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Strict-Transport-Security`, and Content Security Policies.

---

## 4. Current Known Security Limitations & Technical Debt

The following limitations exist in the current implementation and are tracked for resolution prior to production deployment:

### 1. Stateless Access Token Lifetime Window
- **Description**: Access tokens are stateless JWTs that do not contain a `sessionId` claim. If a user logs out or an individual session is revoked, the access token remains cryptographically valid until its expiration (up to 15 minutes).
- **Mitigating Factor**: On every protected request, `auth.middleware.ts` queries the MongoDB `User` document to verify that `user.isActive === true` and uses the fresh database role. Deactivating an account terminates access immediately.
- **Hardening Requirement**: Bind `sessionId` into `AccessTokenClaims` and check session revocation state in Redis or MongoDB if instant per-token revocation is required.

### 2. Concurrency Race Condition on Last Administrator Guard
- **Description**: In `user.service.ts`, protecting the last active administrator relies on a read-then-write check (`countDocuments` followed by `save`). In a high-concurrency race condition where two administrators simultaneously demote or deactivate two different admins, both requests could read `count = 2` and succeed.
- **Hardening Requirement**: Implement a MongoDB multi-document transaction or a Redis distributed lock (`Redlock`) during administrative status/role modifications.

### 3. Missing Rate Limiting Implementation
- **Description**: `rateLimit.middleware.ts` is currently a 0-byte placeholder. The `/api/v1/auth/login` endpoint is not yet protected against brute-force password guessing at the application layer.
- **Hardening Requirement**: Implement Redis-backed distributed rate limiting on authentication routes (e.g. 5 failed attempts per IP per 15 minutes).

### 4. Edge IDS mTLS Gateway & Private CA Service Setup
- **Description**: Reverse proxy configuration (Nginx) for terminating client X.509 certificates on `nodes.fids.internal` and forwarding verified headers (`X-SSL-Client-Cert-Thumbprint`, `X-SSL-Client-CN`, `X-SSL-Client-Verify`) over an isolated internal network path is not yet provisioned in infrastructure. The standalone Private CA service is also scheduled for dedicated infrastructure rollout.
- **Hardening Requirement**: In Milestone 3.1, implement the internal Node model, validators, and administrative management APIs. In Milestone 3.2+, implement the enrollment-token service and Nginx proxy profile.

### 5. Outbound ML Telemetry Credential Leakage Risk
- **Description**: The AI integration contract specifies sending HTTP request bodies to `/api/v1/predictions`. If authentication bodies are serialized without deep key scrubbing, plaintext passwords and session tokens will be transmitted to external servers.
- **Hardening Requirement**: Implement mandatory recursive key scrubbing in `src/services/ml.service.ts` before serialization (ADR-016).

### 6. Ingress Blocking Mode False-Positive & Denial of Service Risks
- **Description**: Enabling `IDS_BLOCK_MODE="true"` on synchronous ingress allows prediction heuristic errors (e.g. false-positive SQLi matches) to block legitimate administrators, and creates an attack vector where an attacker can flood the ML service to force 500ms latency on all traffic.
- **Hardening Requirement**: Default `IDS_BLOCK_MODE=false` (passive alert mode) and evaluate shifting telemetry evaluation to asynchronous BullMQ queues (ADR-015).


