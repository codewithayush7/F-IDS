# F-IDS Architecture: Component Flows & Interaction Sequences

This document provides formal sequence and component flow diagrams for all core operations in F-IDS. Each diagram details the initiating actor, intermediate components, destination, data payloads, and explicit failure boundaries. Implemented flows reflect the exact codebase; planned flows reflect project requirements and are explicitly marked as *Planned*.

---

## 1. Overall System Architecture Flow

The end-to-end interaction topology spans edge network capture, central orchestration, background job queues, and the Python ML pipeline:

```mermaid
flowchart TB
    subgraph Clients["Client Tier"]
        AdminUser["Security Admin<br/>(Browser)"]
        AnalystUser["Security Analyst<br/>(Browser)"]
        IDSNode["Edge IDS Node<br/>(Snort/Suricata/Python Client)"]
    end

    subgraph EntryPoint["API Gateway & Reverse Proxy"]
        Proxy["Reverse Proxy / Ingress<br/>(TLS & mTLS Termination)"]
    end

    subgraph Monolith["Node.js Backend Monolith (Express)"]
        Router["Express Router (/api/v1)"]
        AuthMid["auth.middleware"]
        RoleMid["role.middleware"]
        AuthMod["modules/auth"]
        UserMod["modules/user"]
        NodeMod["modules/node (Planned)"]
        AttackMod["modules/attack (Planned)"]
        AlertMod["modules/alert (Planned)"]
        ModelMod["modules/model (Planned)"]
    end

    subgraph BackgroundTier["Background Processing (BullMQ)"]
        RedisQueue[("Redis Queue Broker")]
        WorkerProc["Worker Process (worker.ts)<br/>(Alert & Model Processors)"]
    end

    subgraph MLTier["Python AI Service (FastAPI)"]
        MLService["Python ML Pipeline<br/>(FedAvg & Drift Detection)"]
    end

    subgraph StorageTier["Persistence Tier"]
        MongoDB[("MongoDB Primary<br/>(Operational Store)")]
    end

    AdminUser -->|"HTTPS (Cookies + JWT)"| Proxy
    AnalystUser -->|"HTTPS (Cookies + JWT)"| Proxy
    IDSNode -.->|"HTTPS / mTLS (Planned)"| Proxy

    Proxy --> Router
    Router --> AuthMid
    AuthMid --> RoleMid
    RoleMid --> UserMod
    Router --> AuthMod
    Router -.-> NodeMod
    Router -.-> AttackMod
    Router -.-> AlertMod
    Router -.-> ModelMod

    AuthMod --> MongoDB
    UserMod --> MongoDB
    NodeMod -.-> MongoDB
    AttackMod -.-> MongoDB
    AlertMod -.-> MongoDB
    ModelMod -.-> MongoDB

    AttackMod -.->|"Push Job"| RedisQueue
    ModelMod -.->|"Push Job"| RedisQueue
    RedisQueue --> WorkerProc
    WorkerProc -.->|"Inference / Aggregation"| MLService
```

---

## 2. Human Authentication & Token Lifecycle Flow (Implemented)

This flow illustrates `POST /api/v1/auth/login`, access token usage on protected endpoints, and atomic refresh token rotation via `POST /api/v1/auth/refresh`.

```mermaid
sequenceDiagram
    autonumber
    actor User as Human User (Admin / Analyst)
    participant Client as Frontend Client (Browser)
    participant AuthCtrl as auth.controller
    participant AuthService as auth.service
    participant UserDB as MongoDB (User Collection)
    participant SessionDB as MongoDB (Session Collection)
    participant AuthMid as auth.middleware
    participant ProtectedCtrl as Protected Controller

    Note over User,SessionDB: 1. User Login (Implemented)
    User->>Client: Enter Email & Password
    Client->>AuthCtrl: POST /api/v1/auth/login { email, password }
    AuthCtrl->>UserDB: User.findOne({ email }).select('+passwordHash')
    alt User not found or password mismatch
        AuthCtrl-->>Client: 401 Unauthorized ("Invalid email or password")
    else User is inactive
        AuthCtrl-->>Client: 401 Unauthorized ("Account has been deactivated")
    else Credentials Valid & Active
        AuthCtrl->>AuthService: comparePassword(candidate, user.passwordHash)
        AuthCtrl->>AuthService: createSession({ userId, refreshToken, expiresAt, sessionId })
        AuthService->>SessionDB: Session.create({ sessionId, refreshTokenHash, expiresAt })
        AuthCtrl-->>Client: 200 OK + Body: { accessToken, user } + Set-Cookie: refreshToken (HttpOnly, Path: /api/v1/auth, Strict)
    end

    Note over User,ProtectedCtrl: 2. Authenticated Request with Access Token (Implemented)
    Client->>AuthMid: GET /api/v1/users (Header: Authorization: Bearer <accessToken>)
    AuthMid->>AuthMid: verifyAccessToken(token) -> Validate signature, expiry, type='access'
    AuthMid->>UserDB: User.findById(decoded.sub)
    alt User missing or inactive
        AuthMid-->>Client: 401 Unauthorized
    else User active
        AuthMid->>AuthMid: Attach req.user = { userId, email, role: user.role, isActive }
        AuthMid->>ProtectedCtrl: next() -> Execute handler
        ProtectedCtrl-->>Client: 200 OK Response
    end

    Note over User,SessionDB: 3. Token Refresh with Atomic Rotation (Implemented)
    Client->>AuthCtrl: POST /api/v1/auth/refresh (Cookie: refreshToken)
    AuthCtrl->>AuthCtrl: verifyRefreshToken(token) -> Signature, expiry, type='refresh', jti=sessionId
    AuthCtrl->>AuthService: rotateSessionToken(sessionId, oldToken, newToken)
    AuthService->>SessionDB: findOneAndUpdate({ sessionId, refreshTokenHash: oldHash, isRevoked: false, expiresAt: { $gt: now } }, { $set: { refreshTokenHash: newHash, lastUsedAt: now } })
    alt Token Hash Mismatch or Already Rotated (Concurrent Replay)
        SessionDB-->>AuthService: null (0 modified)
        AuthService-->>Client: 401 Unauthorized ("Session has already been rotated, expired, or revoked")
    else Atomic Update Succeeded
        AuthCtrl-->>Client: 200 OK + Body: { accessToken } + Set-Cookie: replacement refreshToken
    end
```

### Components and Failure Boundaries:
- **Initiator**: Frontend browser or API consumer.
- **Intermediates**: `validateBody(loginSchema)`, `auth.controller.ts`, `auth.service.ts`, `auth.middleware.ts`.
- **Destination**: MongoDB `users` and `sessions` collections.
- **Data Exchanged**: Login credentials in body, short-lived JWT in JSON response, SHA-256 hashed refresh token in HttpOnly cookie.
- **Failure Boundaries**: Invalid credentials (401), deactivation (401), expired JWT (401), tampered cookie (401), concurrent rotation collision (401).

---

## 3. User Management & RBAC Enforcement Flow (Implemented)

This flow illustrates administrative CRUD on `/api/v1/users`, self-lockout guards, and last active administrator protections.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Security Admin
    participant Router as Express Router
    participant AuthMid as auth.middleware
    participant RoleMid as role.middleware
    participant UserCtrl as user.controller
    participant UserService as user.service
    participant UserDB as MongoDB (User Collection)
    participant SessionDB as MongoDB (Session Collection)

    Admin->>Router: PATCH /api/v1/users/:id/status { isActive: false } (Bearer <adminToken>)
    Router->>AuthMid: Process Token
    AuthMid->>AuthMid: verifyAccessToken(token) -> Extracts sub
    AuthMid->>UserDB: User.findById(decoded.sub) -> Loads current role
    AuthMid->>RoleMid: req.user attached (role = SECURITY_ADMIN)
    RoleMid->>RoleMid: authorizeRoles(SECURITY_ADMIN) -> Match confirmed
    RoleMid->>UserCtrl: Invoke updateUserStatusHandler

    UserCtrl->>UserService: updateUserStatus(targetUserId, isActive: false, requestingAdminId)
    alt Self-Deactivation Attempt
        UserService-->>Admin: 400 Bad Request ("Administrators cannot deactivate their own account")
    else Target is Security Admin
        UserService->>UserDB: User.countDocuments({ role: 'SECURITY_ADMIN', isActive: true })
        alt activeAdminCount <= 1
            UserService-->>Admin: 400 Bad Request ("Cannot deactivate the last active Security Admin")
        else activeAdminCount > 1
            UserService->>UserDB: User.findByIdAndUpdate(targetUserId, { isActive: false })
            UserService->>SessionDB: revokeAllUserSessions(targetUserId) -> Set isRevoked = true
            UserService-->>Admin: 200 OK (UserPublicDto, no passwordHash)
        end
    end
```

### Components and Failure Boundaries:
- **Initiator**: Authenticated Security Admin.
- **Intermediates**: `auth.middleware.ts`, `role.middleware.ts`, `validateParams`, `validateBody`.
- **Destination**: MongoDB `users` and `sessions` collections.
- **Failure Boundaries**: Unauthenticated (401), Analyst forbidden (403), Self-deactivation/demotion (400), Last admin lockout (400), Invalid ObjectId (400).

---

## 4. Connection & Health Check Flow (Implemented)

This flow details startup connection establishment and the two-tier health monitoring endpoints (`/health/live` and `/health/ready`).

```mermaid
sequenceDiagram
    autonumber
    participant Process as Node.js Runtime (server.ts)
    participant App as Express Application (app.ts)
    participant DBConfig as configs/db.config.ts
    participant RedisConfig as configs/redis.config.ts
    participant Mongo as MongoDB Atlas / Server
    participant Redis as Redis / Upstash Cluster
    actor Orchestrator as Kubernetes / Docker / Monitoring

    Note over Process,Redis: Startup Phase
    Process->>DBConfig: connectDB()
    DBConfig->>Mongo: mongoose.connect(MONGO_URI)
    Mongo-->>DBConfig: connected (readyState = 1)
    Process->>RedisConfig: getRedisClient()
    RedisConfig->>Redis: new Redis(options) -> Lazy connect
    Process->>App: app.listen(PORT)

    Note over Orchestrator,App: Liveness Probe (/health/live)
    Orchestrator->>App: GET /health/live
    App-->>Orchestrator: 200 OK { status: "ok", uptime, timestamp }

    Note over Orchestrator,Redis: Readiness Probe (/health/ready)
    Orchestrator->>App: GET /health/ready
    par Check MongoDB
        App->>DBConfig: checkDBHealth()
        DBConfig->>Mongo: readyState check / ping
        Mongo-->>DBConfig: { status: "up", readyState: 1 }
    and Check Redis
        App->>RedisConfig: checkRedisHealth()
        RedisConfig->>Redis: client.ping()
        Redis-->>RedisConfig: "PONG" -> { status: "up" }
    end
    alt Both Dependencies Healthy
        App-->>Orchestrator: 200 OK { status: "ready", dependencies: { mongodb: up, redis: up } }
    else Any Dependency Down
        App-->>Orchestrator: 503 Service Unavailable { status: "unavailable", dependencies }
    end
```

---

## 5. IDS Node Enrollment, Ingress & Telemetry Lifecycle (Authoritative per Q1–Q75 — Planned)

This section documents the end-to-end lifecycle of Edge IDS nodes according to authoritative project requirements Q1–Q75 (specifically Q29, Q33–Q42, and Q54–Q67).

### 5.1 Phase A: One-Time Token & CSR Enrollment Flow (Q29, Q54–Q57)

Edge nodes do not pre-provision permanent credentials in code or database, and the central Node.js backend never holds the CA private key or edge private keys.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Security Admin (Browser)
    participant AdminAPI as Express (admin.fids.internal)
    participant NodeDB as MongoDB (Node Collection)
    actor Node as Edge IDS Node (Sensor Host)
    participant PrivateCA as External Private CA Service

    Admin->>AdminAPI: POST /api/v1/nodes/enrollment-tokens { nodeId, hostname }
    AdminAPI->>NodeDB: Create enrollment record (tokenHash, expiresAt: 15m, lifecycleStatus: 'PENDING_ENROLLMENT')
    AdminAPI-->>Admin: 201 Created { enrollmentToken: "raw_one_time_token" }

    Note over Node: Node generates private key locally (TPM / Secure FS)<br/>Generates CSR with CN=nodeId
    Node->>PrivateCA: POST /ca/v1/sign-csr { enrollmentToken, csr }
    PrivateCA->>AdminAPI: Verify & consume one-time token
    alt Invalid / Expired / Reused Token
        PrivateCA-->>Node: 401 Unauthorized (Enrollment Rejected)
    else Token Valid & Unused
        AdminAPI->>NodeDB: Mark token used, bind certFingerprint, lifecycleStatus: 'ACTIVE'
        PrivateCA->>PrivateCA: Sign CSR with Private CA Key
        PrivateCA-->>Node: 200 OK { signedCertificate, caBundle }
        Note over Node: Node saves certificate locally for mTLS ingress
    end
```

### 5.2 Phase B: Nginx Ingress Termination via Controlled Proxy Path (Q33–Q34, Q58–Q59)

All edge node traffic is segregated to a dedicated hostname (`nodes.fids.internal`), terminating mTLS at Nginx. Express trusts identity headers only over an isolated internal network path.

```mermaid
sequenceDiagram
    autonumber
    actor Node as Edge IDS Node (Client Cert)
    participant Nginx as Nginx Reverse Proxy (nodes.fids.internal)
    participant Express as Express App (Internal Network)
    participant NodeDB as MongoDB (Node Collection)

    Node->>Nginx: TLS Handshake (Presents X.509 Client Certificate)
    Nginx->>Nginx: Verify certificate against Private CA Root / CRL
    alt Invalid / Expired / Revoked Certificate
        Nginx-->>Node: 495 / 496 / 403 Forbidden (TLS Terminated)
    else Certificate Valid
        Note over Nginx,Express: Strict Controlled Internal Proxy Path<br/>Nginx injects verified headers: X-SSL-Client-Verify, X-SSL-Client-Cert-Thumbprint, X-SSL-Client-CN
        Nginx->>Express: Forward HTTP / WSS request to internal port / socket
        Express->>Express: nodeAuth.middleware: Verify request is from internal proxy socket<br/>Match thumbprint against MongoDB Node record
        alt Node lifecycleStatus == 'REVOKED' or 'SUSPENDED'
            Express-->>Node: 403 Forbidden ("Node access revoked/suspended")
        else Node is ACTIVE
            Express->>Express: Proceed to allowed node operation (1 of 6 permitted)
        end
    end
```

### 5.3 Phase C: Hybrid WebSocket & Heartbeat Health Tracking (Q40–Q42, Q65–Q67)

Node connectivity is tracked via persistent WebSocket and backup HTTP heartbeats (cadence: 30s, timeout: 90s).

```mermaid
sequenceDiagram
    autonumber
    actor Node as Edge IDS Node (ACTIVE)
    participant Express as Express App (nodes.fids.internal)
    participant NodeDB as MongoDB (Node Collection)

    Node->>Express: WebSocket Connection Established / Heartbeat (interval: 30s)
    Express->>NodeDB: Update lastHeartbeatAt = now, connectivityStatus = 'ONLINE'
    Express-->>Node: Heartbeat ACK { acknowledged: true, serverTime }

    Note over Express,NodeDB: Background Heartbeat Watchdog (Every 30s)
    alt now - lastHeartbeatAt > 90s
        Express->>NodeDB: Update connectivityStatus = 'OFFLINE'
        Note over NodeDB: Administrative lifecycleStatus remains unchanged!
    end

    Note over Node,Express: Reconnection Event
    Node->>Express: Reconnects & sends heartbeat
    Express->>NodeDB: Check lifecycleStatus
    alt lifecycleStatus == 'ACTIVE'
        Express->>NodeDB: Update connectivityStatus = 'ONLINE'
    else lifecycleStatus == 'SUSPENDED' or 'REVOKED'
        Note over Express: NON-REACTIVATION INVARIANT: Suspended/Revoked nodes are NEVER reactivated by reconnect!
        Express-->>Node: 403 Forbidden
    end
```

### 5.4 Phase D: Expiring Administrative Node Commands (Q36–Q39, Q61–Q64)

Administrative commands dispatched to edge nodes must be authenticated, audited, and strictly time-bounded to prevent delayed execution after reconnections.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Security Admin (JWT)
    participant AdminAPI as Express (admin.fids.internal)
    participant Redis as Redis / Command Buffer
    participant NodeWS as Express Node WS Server
    actor Node as Edge IDS Node

    Admin->>AdminAPI: POST /api/v1/nodes/:id/commands { command: 'RELOAD_RULES', ttlSec: 60 }
    AdminAPI->>Redis: Persist command with expiresAt = now + 60s (Audited)
    alt Node is ONLINE
        AdminAPI->>NodeWS: Push command event
        NodeWS->>Node: WS Message: { commandId, command: 'RELOAD_RULES', expiresAt }
        Node->>NodeWS: WS Ack: { commandId, status: 'EXECUTED' }
    else Node is OFFLINE
        Note over Redis: Node offline: Command sits in Redis queue
        alt Node reconnects AFTER expiresAt
            Node->>NodeWS: Reconnect
            NodeWS->>Redis: Check pending commands
            Note over NodeWS: Command expired! Discard without execution; log audit alert
        end
    end
```

---

## 6. Planned Attack Telemetry, Queueing, & AI Service Flow (Milestones 4–6 — Planned)

This flow illustrates how an incoming attack detection report is ingested, stored, evaluated against `/api/v1/predictions`, queued via BullMQ, and enriched via `/api/v1/ai/explanations` (as specified in `api contract and implementaion fids.pdf`).

```mermaid
sequenceDiagram
    autonumber
    participant Node as Edge IDS Node
    participant AttackCtrl as attack.controller (Planned)
    participant AttackDB as MongoDB (Attacks - Planned)
    participant MLService as services/ml.service (Planned)
    participant PyML as Python AI Service (FastAPI)
    participant AlertQueue as BullMQ (Alert Queue - Planned)
    participant Worker as Worker Process (alert.processor - Planned)
    participant SocketService as services/socket.service (Planned)
    actor Analyst as Connected Analyst Dashboard

    Node->>AttackCtrl: POST /api/v1/attacks (Attack Flow Telemetry)
    AttackCtrl->>AttackDB: Insert Attack Document (status: 'INGESTED')
    AttackCtrl->>MLService: predict(ingressContext)
    MLService->>PyML: POST /api/v1/predictions { event_id, request: { method, url, headers, body } } (Timeout: 500ms)
    alt Prediction Succeeded (e.g. SQL Injection, conf >= 0.85)
        PyML-->>MLService: 200 OK { prediction: "SQL Injection", confidence: 0.9811, feature_contributions }
        AttackCtrl->>AlertQueue: alertQueue.add('EXPLAIN_ATTACK', { attackId, prediction, confidence, features }, { jobId: event_id })
    else ML Timeout or 503
        PyML-->>MLService: Timeout (> 500ms) or 503
        MLService-->>AttackCtrl: null (Fail-Open)
    end
    AttackCtrl-->>Node: 202 Accepted { attackId, status: "queued" }

    Note over AlertQueue,Worker: Asynchronous Generative AI Explanation (BullMQ)
    AlertQueue->>Worker: Dequeue Job ('EXPLAIN_ATTACK')
    Worker->>PyML: POST /api/v1/ai/explanations { event_id, prediction, confidence, features } (Timeout: 15000ms)
    PyML-->>Worker: 200 OK { explanation, recommendations, provider: "gemini" }
    Worker->>AttackDB: Update Attack Document with AI explanation & remediation
    Worker->>SocketService: broadcastAlert({ attackId, severity: "HIGH", explanation, recommendations })
    SocketService-->>Analyst: WebSocket Message: "ALERT_GENERATED"
```

---

## 7. Failure & Retry Recovery Flow (Planned)

This flow documents the planned fault-handling behavior distinguishing synchronous 500ms fail-open prediction from asynchronous 15s BullMQ retries.

```mermaid
sequenceDiagram
    autonumber
    participant API as Ingress / Prediction Path
    participant PyML as Python AI Service
    participant Worker as BullMQ Worker (Explanation Path)
    participant Redis as BullMQ Redis State
    participant DeadLetter as Dead-Letter Queue (DLQ)

    Note over API,PyML: 1. Real-Time Prediction Failure (Fail-Open, 0 Retries)
    API->>PyML: POST /api/v1/predictions (Timeout: 500ms)
    alt 500ms Timeout / Error
        PyML-->>API: ETIMEDOUT / 503 Service Unavailable
        API->>API: Log warning & Fail-Open (0 retries; do not degrade user traffic)
    end

    Note over Worker,DeadLetter: 2. Asynchronous Threat Explanation Failure (BullMQ Retries)
    Worker->>PyML: POST /api/v1/ai/explanations (Timeout: 15000ms)
    alt Gemini API Error / 500 Internal Server Error
        PyML-->>Worker: 500 / Network Timeout
        Worker->>Redis: Job Failed (Attempt 1 of 3)
        Note over Worker,Redis: Exponential Backoff (2s, 4s, 8s)
        Worker->>PyML: Retry Attempt 2
        PyML-->>Worker: Error / Timeout
        Worker->>Redis: Job Failed (Attempt 2 of 3)
        Worker->>PyML: Retry Attempt 3
        PyML-->>Worker: Error / Timeout
        Worker->>Redis: Final Attempt Exhausted
        Worker->>DeadLetter: Shift to ALERT_PROCESSING_DLQ
        Worker->>Worker: Log structured error with correlationId
    else Success on Retry (or Served from Python 24h Cache)
        PyML-->>Worker: 200 OK Response
        Worker->>Redis: Job Completed
    end
```

---

## 8. Planned Federated Learning Round Management Flow (Milestone 6 — Planned)

This flow details the coordination of federated learning aggregation rounds using the Python service contracts (`/api/v1/federated/rounds/*`).

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Security Admin
    participant ModelCtrl as model.controller (Planned)
    participant ModelService as model.service (Planned)
    participant PyML as Python AI Service (FastAPI)
    participant Node as Enrolled Edge IDS Node

    Admin->>ModelCtrl: POST /api/v1/models/rounds/start { round_number: 1, num_clients: 3 }
    ModelCtrl->>ModelService: createRound()
    ModelService->>PyML: POST /api/v1/federated/rounds { round_number: 1, num_clients: 3, strategy: "fedavg" }
    PyML-->>ModelService: 201 Created { round_id: "round_001", status: "running" }
    ModelService-->>Admin: 201 Created (Round Initialized)

    Note over Node,PyML: Local Training & Weight Submission
    Node->>ModelService: POST /api/v1/models/rounds/round_001/submit { parameters: { coef, intercept }, metrics }
    ModelService->>PyML: POST /api/v1/federated/rounds/round_001/updates { client_id, parameters, num_examples, metrics }
    PyML-->>ModelService: 202 Accepted { accepted: true }

    Note over ModelService,PyML: Global FedAvg Aggregation Trigger
    ModelService->>PyML: POST /api/v1/federated/rounds/round_001/aggregate { force: false }
    PyML-->>ModelService: 200 OK { round_id: "round_001", status: "completed", resulting_model_version: "v1.1.0" }
    ModelService-->>Admin: Broadcast New Global Model Version v1.1.0 Available
```


