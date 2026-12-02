# F-IDS Architecture: External & Subsystem Integration Contracts

This document records the interface contracts, transport protocols, error boundaries, and integration status between the F-IDS Node.js backend and all external dependencies and sub-services.

---

## 1. Subsystem Integration Inventory

| Subsystem / Dependency | Owning Component / Team | Direction | Transport / Protocol | Authentication | Contract Status |
| :--- | :--- | :---: | :--- | :--- | :---: |
| **Python ML AI Service** | AI / Data Science Team | Backend -> AI Service | HTTP/1.1 (JSON) / Internal VPC | Pre-Shared Key (`X-API-Key`) | **CONTRACT INVENTORIED (v1.0.0)** |
| **MongoDB Database** | Infrastructure / Backend | Backend -> MongoDB | MongoDB Wire Protocol | SCRAM-SHA-256 / URI Credentials | **VERIFIED & CONNECTED** |
| **Redis Broker / Cache** | Infrastructure / Backend | Backend -> Redis | RESP3 with optional TLS | Redis AUTH (Password) | **VERIFIED & CONNECTED** |
| **Frontend Web App** | Frontend Team | Web Browser -> Backend | HTTPS (REST) & WSS | Bearer JWT + HttpOnly Cookie | **PARTIALLY INTEGRATED** |
| **Edge IDS Nodes** | Edge Infrastructure Team | Node -> Backend | HTTPS (mTLS) | X.509 Client Certificates | **PENDING MILESTONE 3** |
| **WebSocket Stream** | Backend / Frontend | Backend -> Web Browser | WebSocket / Socket.IO | JWT Handshake Auth | **PENDING MILESTONE 5** |

---

## 2. Python ML AI Service Integration Contract

- **Contract Source**: `api contract and implementaion fids.pdf` (Version: `v1.0.0`, OpenAPI 3.1.0)
- **Live Production URL**: `https://fids-ml-service.onrender.com`
- **Local Development URL**: `http://localhost:8000`
- **Authentication**: `X-API-Key: <ML_INTERNAL_API_KEY>` header.
- **Correlation Tracking**: `X-Request-ID: <UUID-v4>` header propagated and returned by ML service.

```mermaid
flowchart LR
    subgraph CentralBackend["Node.js Backend Monolith"]
        Worker["BullMQ Worker Process"]
        MLClient["services/ml.service.ts (Planned)"]
    end

    subgraph PythonML["Python AI Service (FastAPI)"]
        HealthAPI["Health Probe<br/>GET /api/v1/health/ready"]
        InferenceAPI["Ingress Predictor<br/>POST /api/v1/predictions"]
        ExplainAPI["Threat Explainer<br/>POST /api/v1/ai/explanations"]
        SummaryAPI["Log Summarizer<br/>POST /api/v1/ai/summaries"]
        FederatedAPI["FL Round Manager<br/>POST /api/v1/federated/rounds/*"]
    end

    MLClient --> HealthAPI
    MLClient --> InferenceAPI
    Worker --> ExplainAPI
    MLClient --> SummaryAPI
    Worker --> FederatedAPI
```

### Endpoints Inventory:

#### 1. `GET /api/v1/health/ready`
- **Method**: `GET`
- **Timeout**: `2000ms`
- **Status Codes**: `200 OK` (all ready), `503 Service Unavailable` (subsystems failed).
- **Response**:
  ```json
  {
    "status": "ok",
    "service": "fl-ids-ml-service",
    "version": "0.1.0",
    "checks": {
      "prediction": "ok", "explanation": "ok", "summarization": "ok",
      "training": "ok", "models": "ok", "federated": "ok",
      "datasets": "ok", "experiments": "ok"
    }
  }
  ```

#### 2. `POST /api/v1/predictions` (Real-Time Ingress Prediction)
- **Method**: `POST`
- **Execution Model**: Synchronous HTTP call.
- **Client Timeout**: `500ms` (Axios).
- **Failure Policy**: **Fail-Open** (pass traffic downstream on timeout/error with warning log).
- **Request Body**:
  ```json
  {
    "event_id": "evt_d3f9a81c",
    "node_id": "edge_client_01",
    "model_version": null,
    "request": {
      "method": "POST",
      "url": "/api/users/login?redirect=admin",
      "headers": { "user-agent": "...", "content-type": "application/json" },
      "body": "{\"username\":\"admin' OR '1'='1\",\"password\":\"[REDACTED]\"}",
      "source_ip": "192.168.1.105",
      "request_rate": 14.5,
      "failed_login_count": 3
    }
  }
  ```
- **Response (`200 OK`)**:
  ```json
  {
    "event_id": "evt_d3f9a81c",
    "prediction": "SQL Injection",
    "confidence": 0.9811,
    "model_version": "logistic_regression_v1.0.0",
    "class_probabilities": {
      "Normal": 0.0025,
      "SQL Injection": 0.9811,
      "XSS": 0.0136,
      "Brute Force": 0.0013,
      "Other/Anomaly": 0.0016
    },
    "detected_at": "2026-10-29T00:31:03.762714Z",
    "feature_contributions": [
      { "feature": "url_length", "value": 38.0 },
      { "feature": "query_parameter_count", "value": 1.0 },
      { "feature": "special_character_count", "value": 12.0 },
      { "feature": "sql_keyword_score", "value": 1.0 },
      { "feature": "payload_entropy", "value": 4.3925 }
    ]
  }
  ```

#### 3. `POST /api/v1/ai/explanations` (Threat Explanation)
- **Method**: `POST`
- **Execution Model**: Asynchronous background path via BullMQ.
- **Client Timeout**: `15000ms` (15 seconds).
- **Caching**: 24-hour cache in Upstash Redis by Python service.
- **Request Body**: `{ event_id, prediction, confidence, model_version, features: { url_length, sql_keyword_score, payload_entropy } }`
- **Response (`200 OK`)**: `{ explanation: "...", recommendations: ["..."], provider: "gemini", degraded: false }`

#### 4. `POST /api/v1/ai/summaries` (Log Summarization)
- **Method**: `POST`
- **Client Timeout**: `30000ms` (30 seconds).
- **Request Body**: `{ logs: string[], focus: string }`
- **Response (`200 OK`)**: `{ summary: "...", key_findings: string[], records_processed: number, provider: "gemini", degraded: false }`

#### 5. Federated Learning Round Management
- `POST /api/v1/federated/rounds`: Create round with `{ round_number, num_clients, strategy: "fedavg", min_client_fraction }`.
- `POST /api/v1/federated/rounds/{round_id}/updates`: Submit client local updates with `{ round_id, client_id, base_model_version, parameters: { coef, intercept }, num_examples, metrics }`.
- `POST /api/v1/federated/rounds/{round_id}/aggregate`: Trigger FedAvg aggregation with `{ force: false }`.

---

## 3. MongoDB Operational Database

- **Owning Team**: Backend Engineering / Database Operations.
- **Direction**: Node.js Backend -> MongoDB Cluster (Local or MongoDB Atlas).
- **Transport**: TCP via standard MongoDB Wire Protocol.
- **Authentication**: SCRAM-SHA-256 via `MONGO_URI`.
- **Driver**: Mongoose `^8.9.3`.
- **Connection Configuration**:
  - `serverSelectionTimeoutMS`: 5000ms.
  - `socketTimeoutMS`: 45000ms.
  - Auto-reconnect enabled via Mongoose event handlers (`connected`, `error`, `disconnected`).
- **Health Verification**: Checked dynamically at runtime via `checkDBHealth()` querying `mongoose.connection.readyState`.

---

## 4. Redis Cache & BullMQ Queue Broker

- **Owning Team**: Backend Engineering / Infrastructure.
- **Direction**: Node.js Backend -> Redis (Local or Upstash Cloud).
- **Transport**: TCP via `ioredis` with TLS support (`REDIS_TLS=true`).
- **Authentication**: Password authentication via `REDIS_PASSWORD` (`AUTH`).
- **Connection Policy**:
  - `lazyConnect: true` (instantiated on demand; prevents boot crashes on temporary Redis blips).
  - Exponential backoff retry strategy (`Math.min(times * 100, 3000)`).
  - Maximum reconnect retries: 10.
- **Health Verification**: Checked dynamically via `checkRedisHealth()` issuing an active `client.ping()`.

---

## 5. Frontend Client Integration

- **Owning Team**: Frontend Engineering (React / Vite Dashboard).
- **Direction**: Web Browser -> Backend Express API.
- **CORS Configuration**:
  - Whitelisted origin configured via `CLIENT_URL` (e.g. `http://localhost:3000`).
  - `credentials: true` enabled to allow transmitting HttpOnly refresh cookies.
- **Authentication Contract**:
  - `POST /api/v1/auth/login`: Accepts `{ email, password }`; returns `accessToken` in JSON body and sets `refreshToken` in HttpOnly Cookie.
  - Protected API calls: Client includes `Authorization: Bearer <accessToken>` header on all requests.
  - `POST /api/v1/auth/refresh`: Client sends empty body or omitted params; browser automatically transmits HttpOnly cookie; returns replacement `accessToken`.
  - `POST /api/v1/auth/logout`: Revokes active session and returns response with cleared cookie (`maxAge: 0`).

---

## 6. Edge IDS Node Ingress Contract (Authoritative per Q1–Q75)

- **Owning Team**: Edge Security / Embedded Systems Team.
- **Direction**: Edge IDS Node -> Central Backend Ingress.
- **Dedicated Host**: `nodes.fids.internal` (Host-level separation from human APIs per ADR-018 / Q34, Q59).
- **Transport**: HTTPS & WSS with mandatory mTLS (X.509 Client Certificates).
- **mTLS Ingress Termination**: Terminated at Nginx; verified client identity forwarded to Express exclusively over an isolated internal proxy path using standardized headers (`X-SSL-Client-SHA256` for the 64-character hex SHA-256 fingerprint, `X-SSL-Client-Verify: SUCCESS`, `X-SSL-Client-DN`, `X-SSL-Client-Serial`). Nginx unconditionally overwrites incoming client-supplied certificate headers. Direct external headers are dropped (ADR-012 / Q33, Q58).
- **Permitted Operations (Strict Least-Privilege Matrix per Q35, Q60)**:
  1. `POST /api/v1/attacks`: Ingest network attack reports and flow telemetry.
  2. `POST /api/v1/nodes/ingress/heartbeat`: Periodic health check (metrics, queue depth, active model hash). Cadence: 30s; timeout: 90s. Mounted on separate machine ingress route tree (`/nodes/ingress`).
  3. `WSS /nodes`: Dedicated machine Socket.IO namespace with explicit allowlist of events (`model.updated`, `node.pause`, `node.resume`, `node.shutdown`, `node.telemetry`, `node.ack`). Uses in-memory adapter for single-instance MVP; `@socket.io/redis-adapter` documented as future horizontal scaling path without adding dependencies now.
  4. `POST /api/v1/models/updates`: Submit local federated learning weight updates.
  5. `GET /api/v1/models/latest`: Retrieve latest global model weights and configuration.
  6. `GET /api/v1/nodes/me`: Node self-status and configuration inspection.
- **Heartbeat Watchdog Coordination**:
  - The heartbeat watchdog transitions timed-out nodes (`lastHeartbeatAt < now - 90s`) to `connectivityStatus = OFFLINE` (leaving administrative `lifecycleStatus` untouched).
  - Executed preferentially in the dedicated worker process (`backend/src/workers/worker.ts`).
  - In multi-instance deployments, instances coordinate via atomic Redis lock (`SET lock:heartbeat-watchdog <uuid> NX EX 25`).
  - If Redis is unavailable in multi-instance mode, instances fail safe: they log a warning and refuse to run uncoordinated concurrent polling sweeps to avoid database lock contention.
- **Expiring Administrative Commands (Q36–Q39, Q61–Q64)**:
  - Commands sent to edge nodes must include a mandatory `expiresAt` timestamp. If a node is offline, expired commands are dropped upon reconnection and never executed stale.
- **Dual-State Non-Reactivation Invariant (ADR-020 / Q40–Q42, Q65–Q67)**:
  - `REVOKED` or `SUSPENDED` nodes must NEVER be automatically reactivated to `ACTIVE` by sending a heartbeat or reconnecting.
- **Status**: Node data model, validation schemas, and administrative management APIs implemented in Milestone 3.1. Machine ingress endpoints and WebSocket stream implemented in Milestones 3.2+.

---

## 7. Private Certificate Authority (CA) Integration Contract (Q29, Q54–Q57)

- **Owning Team**: Security Engineering / PKI Infrastructure.
- **Direction**: Edge Node & Express Backend <-> Dedicated Private CA Service.
- **Host**: `ca.fids.internal` (Isolated internal VPC / PKI service).
- **Key Custody Invariant**:
  - The central Node.js backend **never holds the CA private key** and never generates or stores edge node private keys.
  - The edge node generates and retains its private key locally in TPM or a restricted filesystem.
- **Enrollment Handshake**:
  1. A `SECURITY_ADMIN` generates a temporary, one-time enrollment token via `POST /api/v1/nodes/enrollment-tokens` on `admin.fids.internal` (default TTL: 15 minutes).
  2. Edge node generates a Certificate Signing Request (CSR) with `CN=<nodeId>`.
  3. Edge node submits CSR and enrollment token to the Private CA (`POST /ca/v1/sign-csr`).
  4. Private CA verifies token validity against the backend internal validation endpoint, consumes the token, signs the CSR, and issues the X.509 client certificate to the node.
  5. The resulting certificate SHA-256 fingerprint is recorded in the MongoDB `nodes` collection, transitioning the node from `PENDING_ENROLLMENT` to `ACTIVE`.
- **Status**: Architecture approved; PKI service integration scheduled for Milestone 3.2.
