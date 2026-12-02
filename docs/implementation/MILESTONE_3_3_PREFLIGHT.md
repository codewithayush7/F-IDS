# F-IDS Milestone 3.3 Preflight: Machine Ingress mTLS, Heartbeat & WebSockets

**Document Status:** Pending Architecture Review & User Approval  
**Target Milestone:** 3.3 — Machine Ingress mTLS, Heartbeat Watchdog & Bidirectional WebSockets  
**Authoritative Baseline:** `F_IDS_Backend_Requirements_QA_Full_Q1-Q75.pdf` (Q1, Q2, Q33–Q42, Q58–Q67)  
**Preceding Milestones:** Complete (M1.0, M2.1–M2.6, M3.1, M3.2 — 27 Test Suites, 355 Tests Passing)  

---

## 1. Executive Summary & Authoritative Foundations

### 1.1 Objective
Milestone 3.3 establishes the operational runtime communication boundary for active, enrolled edge intrusion detection sensors (`ACTIVE` lifecycle status). It implements reverse-proxy mTLS client authentication, periodic telemetry heartbeats, automated offline watchdog tracking, bidirectional authenticated WebSocket communication, and audited administrative node command dispatching.

### 1.2 Baseline Verification State
The backend foundation, human authentication/RBAC, administrative node management (M3.1), and one-time enrollment token / Private CA integration (M3.2) are fully implemented and verified:
- **TypeScript Compilation:** Clean (`tsc` exit code 0).
- **Unit Test Suites:** 20 suites, 267 tests passing.
- **Integration Test Suites:** 7 suites, 88 tests passing.
- **Total Project Verification:** 27 suites, 355 tests passing.

### 1.3 Authoritative Requirements Traceability (Q1–Q75)

| Requirement / Decision | Topic | Mandate | Implementation Strategy in M3.3 |
| :--- | :--- | :--- | :--- |
| **Q1 / Q58** | Ingress Boundary | Use mTLS for IDS-node communication; Nginx terminates mTLS and forwards authenticated identity over a trusted internal path. | Express middleware trusts `X-SSL-*` headers strictly when request originates from `TRUSTED_PROXY_IPS`. |
| **Q2 / Guardrail** | Node Identity Invariant | Use authenticated IDS-node identity; do **NOT** trust `nodeId` supplied in request payloads or URL parameters. | Identity is derived strictly from `certFingerprint` matched against MongoDB `Node` collection. Client-supplied `nodeId` in body is rejected if mismatched. |
| **Q33 / Q58** | Reverse-Proxy Path | Backend trusts only the authenticated internal proxy path. | Reject direct connections attempting to forge `X-SSL-*` headers; fail closed with HTTP 401. |
| **Q34 / Q59** | Host Separation | Separate hosts/subdomains for human APIs (`admin.fids.internal`) and node APIs (`nodes.fids.internal`). | Reuses existing `hostGuard.middleware.ts` mounted on `/api/v1/nodes/ingress`. |
| **Q35** | Node Permissions | Restrict nodes to attack submission, heartbeat, WebSocket, model update, latest model retrieval, and own status; deny human/admin APIs. | Ingress route tree enforces machine-only scope; denies administrative endpoints. |
| **Q36 / Q61** | WebSocket Auth | Use mTLS only for IDS WebSockets; no separate JWT/token. Certificate identity establishes node connection context. | Socket.io handshake middleware validates internal proxy mTLS headers. |
| **Q37 / Q62** | WebSocket Protocol | Use explicit allowlisted operational events: `model.updated`, `node.pause`, `node.resume`, `node.shutdown`. No arbitrary command channel. | Strict event allowlist enums and Zod validation schemas for all socket frames. |
| **Q38 / Q63** | Node Control RBAC | Admin only may pause, resume, or shutdown nodes; Analyst is view-only. Actions are audited. | Administrative control routes protected by `authorizeRoles(UserRole.SECURITY_ADMIN)` with audit logging. |
| **Q39 / Q64** | Disconnected Commands | Store pending commands with expiry; only deliver to currently connected nodes; never execute stale commands after reconnect. | Pending commands stored with TTL; discarded if expired when a node reconnects. |
| **Q40 / Q65** | Health State Logic | Use hybrid WebSocket + heartbeat logic with `ONLINE` / `OFFLINE` states. | Decoupled `connectivityStatus` (`ONLINE`, `OFFLINE`). Administrative `lifecycleStatus` remains strictly unchanged. |
| **Q41 / Q66** | Heartbeat Timing | Timing configurable: default 30-second heartbeat interval and 90-second timeout. | `NODE_HEARTBEAT_INTERVAL_MS=30000`, `NODE_HEARTBEAT_TIMEOUT_MS=90000` via `env.config.ts`. |
| **Q42 / Q67** | Reconnect Status | Automatically return an authenticated, healthy reconnecting node to `ONLINE`. | Heartbeat ingestion or WebSocket connection immediately transitions `connectivityStatus` to `ONLINE`. |

---

## 2. Ingress mTLS Boundary & Identity Extraction Specification

### 2.1 Reverse-Proxy Trust Contract (Q1, Q33, Q58)

The Express backend operates behind an Nginx reverse-proxy terminating mutual TLS with edge sensors. The proxy passes client certificate attributes via trusted HTTP headers:

```
[Edge Node Sensor] 
       │
       │ (Mutual TLS: Client Certificate signed by F-IDS Private CA)
       ▼
[Nginx Ingress Proxy] (Terminates mTLS, validates against root-ca.crt)
       │
       │ (Trusted Internal Path over TRUSTED_PROXY_IPS)
       │ Headers:
       │   Host: nodes.fids.internal
       │   X-Forwarded-For: <sensor_ip>
       │   X-SSL-Client-Verify: SUCCESS
       │   X-SSL-Client-SHA256: <64-char lowercase hex sha256 fingerprint>
       │   X-SSL-Client-DN: CN=sensor-node-01,...
       │   X-SSL-Client-Serial: <hex serial>
       ▼
[Express Backend: requireNodeMtls Middleware]
```

### 2.2 Security Invariants & Anti-Spoofing Rules

1. **Proxy Source IP Validation**: The middleware checks `req.ip` (derived via Express `trust proxy` configured with `TRUSTED_PROXY_IPS`). If the request originates from an untrusted IP address, any client-supplied `X-SSL-*` headers are stripped and ignored, and the request fails closed with `401 Unauthorized`.
2. **Verification State Check**: The middleware verifies that `req.headers['x-ssl-client-verify'] === 'SUCCESS'`. If missing, `NONE`, or `FAILED`, the request is rejected with `401 Unauthorized`.
3. **Fingerprint Matching**: The middleware extracts `req.headers['x-ssl-client-sha256']`, normalizes it to a 64-character lowercase hex string, and queries:
   ```ts
   const node = await Node.findOne({
     certFingerprint: clientFingerprint,
     lifecycleStatus: { $ne: NodeLifecycleStatus.REVOKED },
   });
   ```
4. **Lifecycle Enforcement**:
   - If no node matches the fingerprint: `401 Unauthorized` (`Certificate fingerprint is not associated with an enrolled edge node`).
   - If `node.lifecycleStatus === NodeLifecycleStatus.PENDING_ENROLLMENT`: `401 Unauthorized` (`Node has not completed enrollment`).
   - If `node.lifecycleStatus === NodeLifecycleStatus.SUSPENDED`: `403 Forbidden` (`Edge node is administratively suspended`).
   - If `node.lifecycleStatus === NodeLifecycleStatus.REVOKED`: `403 Forbidden` (`Edge node is permanently revoked`).
   - If `node.lifecycleStatus === NodeLifecycleStatus.ACTIVE`: Request is permitted, and authenticated node document is attached to `req.node`.
5. **Node ID Immutability (Q2 Guardrail)**: Handlers downstream of `requireNodeMtls` must reference `req.node.nodeId` exclusively. Any `nodeId` provided in request bodies or query parameters must either match `req.node.nodeId` or be forbidden.

---

## 3. Node Ingress Heartbeat & Watchdog Architecture

### 3.1 Heartbeat Endpoint Specification

- **Route:** `POST /api/v1/nodes/ingress/heartbeat`
- **Host Restriction:** `nodes.fids.internal` (via `requireHost`)
- **Authentication:** mTLS certificate binding (via `requireNodeMtls`)
- **Request Body (Zod Strict Schema):**
  ```json
  {
    "activeModelVersion": "v1.2.0",
    "metrics": {
      "cpuUsagePercent": 24.5,
      "memoryUsagePercent": 48.2,
      "diskUsagePercent": 61.0,
      "packetDropRate": 0.002,
      "activeConnections": 12
    }
  }
  ```
- **Service Logic:**
  1. Validates body against `heartbeatPayloadSchema` (optional metrics and model version).
  2. Updates the authenticated node document in MongoDB:
     - `lastHeartbeatAt = new Date()`
     - `lastSeenAt = new Date()`
     - `connectivityStatus = NodeConnectivityStatus.ONLINE`
     - Updates `metrics` and `activeModelVersion` (if provided).
  3. Returns `ApiResponse.success('Heartbeat acknowledged', { nodeId, connectivityStatus: 'ONLINE', timestamp })`.

### 3.2 Connectivity vs. Administrative Lifecycle Independence (Q40, Q65)

> [!IMPORTANT]
> Administrative `lifecycleStatus` (`PENDING_ENROLLMENT`, `ACTIVE`, `SUSPENDED`, `REVOKED`) is completely decoupled from runtime `connectivityStatus` (`ONLINE`, `OFFLINE`, `DEGRADED`).
> Under no circumstances does a missed heartbeat or network disconnection modify `lifecycleStatus`. The state `UNHEALTHY` does not exist in the administrative lifecycle model.

```
+-------------------------------------------------------------+
|              NodeLifecycleStatus (Administrative)           |
|  PENDING_ENROLLMENT  ──►  ACTIVE  ◄──►  SUSPENDED           |
|           │                 │               │               |
|           └─────────────────┼───────────────┘               |
|                             ▼                               |
|                          REVOKED (Terminal)                 |
+-------------------------------------------------------------+
                              ▲
                 (Completely Decoupled)
                              ▼
+-------------------------------------------------------------+
|            NodeConnectivityStatus (Runtime Heartbeat)       |
|                                                             |
|           [ONLINE]  ◄───────►  [OFFLINE]                    |
|              ▲                    ▲                         |
|              └────────► [DEGRADED] ┘                         |
+-------------------------------------------------------------+
```

### 3.3 Heartbeat Watchdog Service & Background Worker (Q41, Q66)

- **Configuration:**
  - `NODE_HEARTBEAT_INTERVAL_MS`: Recommended transmission cadence from nodes (default: 30,000ms / 30s).
  - `NODE_HEARTBEAT_TIMEOUT_MS`: Threshold after which a missing node is marked offline (default: 90,000ms / 90s).
  - `NODE_WATCHDOG_INTERVAL_MS`: Polling interval for backend watchdog evaluation (default: 30,000ms / 30s).
- **Evaluation Logic:**
  ```ts
  const timeoutThreshold = new Date(Date.now() - envConfig.NODE_HEARTBEAT_TIMEOUT_MS);

  // Transition active nodes with expired heartbeats to OFFLINE
  const result = await Node.updateMany(
    {
      lifecycleStatus: NodeLifecycleStatus.ACTIVE,
      connectivityStatus: { $ne: NodeConnectivityStatus.OFFLINE },
      lastHeartbeatAt: { $lt: timeoutThreshold },
    },
    {
      $set: {
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
      },
    }
  );
  ```
- **Lifecycle Guarantees & Distributed Coordination:**
  - Watchdog execution is idempotent.
  - Suspended or revoked nodes are skipped (already offline).
  - Reconnection immediately clears offline state when a new valid heartbeat or WebSocket frame is received.
  - **Worker Coordination**: Preferentially executed by the dedicated worker process (`backend/src/workers/worker.ts`).
  - **Atomic Redis Lock**: Multi-instance coordination uses an atomic Redis lock (`lock:heartbeat-watchdog` with 25s TTL).
  - **Failure Behavior**: If Redis is unavailable in multi-instance environments, instances log a warning and do not initiate uncoordinated concurrent polling sweeps to avoid database lock contention. Single-node standalone instances continue safely as designated singletons.

---

## 4. Node WebSocket Gateway Specification (Q36, Q37, Q61, Q62)

### 4.1 Architecture & Server Binding

The WebSocket gateway is powered by `socket.io` (already in `backend/package.json`), mounted on the existing Node.js HTTP server without port duplication:

```
[Express App + Routes] ──┐
                         ├──► [http.Server (PORT 5000)]
[Socket.IO Server]    ──┘
```

- **Namespace:** `/nodes` (dedicated machine socket namespace)
- **Host Enforcement:** Handshake verifies `req.headers.host === 'nodes.fids.internal'`.

### 4.2 Handshake Authentication Protocol (Q36, Q61)

Mutual TLS headers forwarded by Nginx during the HTTP 101 WebSocket Upgrade request are inspected in the Socket.IO connection middleware:

```ts
io.of('/nodes').use(async (socket, next) => {
  const req = socket.request;
  const clientIp = req.socket.remoteAddress;

  // 1. Verify proxy trust
  if (!isTrustedProxy(clientIp)) {
    return next(new Error('Unauthorized: Untrusted proxy connection'));
  }

  // 2. Verify mTLS header
  const verifyStatus = req.headers['x-ssl-client-verify'];
  const certFingerprint = req.headers['x-ssl-client-sha256'];
  if (verifyStatus !== 'SUCCESS' || !certFingerprint) {
    return next(new Error('Unauthorized: Valid node mTLS certificate required'));
  }

  // 3. Authenticate active node
  const node = await Node.findOne({
    certFingerprint: String(certFingerprint).toLowerCase().replace(/:/g, ''),
    lifecycleStatus: NodeLifecycleStatus.ACTIVE,
  });

  if (!node) {
    return next(new Error('Forbidden: Node not found, inactive, or revoked'));
  }

  // 4. Attach authenticated node context and join private room
  socket.data.nodeId = node.nodeId;
  socket.data.nodeObjectId = node._id.toString();
  socket.join(`node:${node.nodeId}`);

  next();
});
```

### 4.3 Explicit WebSocket Event Protocol (Q37, Q62)

Arbitrary command channels are strictly forbidden. Communication is restricted to allowlisted events:

#### Server-to-Node Events (Downlink)
1. **`model.updated`** (Q37, Q43, Q52, Q68):
   - Triggered when a new global model round completes.
   - Payload: `{ modelVersion: string, sha256Checksum: string, downloadUrl: string, publishedAt: string }`
   - Node downloads model binary over standard HTTP GET endpoint; does not stream weights over WebSocket.
2. **`node.pause`** (Q37, Q38):
   - Command instructing node to pause local packet capture and telemetry dispatch.
   - Payload: `{ commandId: string, reason?: string, issuedAt: string, expiresAt: string }`
3. **`node.resume`** (Q37, Q38):
   - Command instructing node to resume local sensor operation.
   - Payload: `{ commandId: string, issuedAt: string, expiresAt: string }`
4. **`node.shutdown`** (Q37, Q38):
   - Command instructing node to gracefully shut down its sensor process.
   - Payload: `{ commandId: string, reason?: string, issuedAt: string, expiresAt: string }`

#### Node-to-Server Events (Uplink)
1. **`node.telemetry`** (Optional realtime metrics frame matching heartbeat schema).
2. **`node.ack`**:
   - Node acknowledgment of received command.
   - Payload: `{ commandId: string, status: 'EXECUTED' | 'REJECTED', details?: string, executedAt: string }`

---

## 5. Node Control Command Authorization & Delivery Protocol (Q38, Q39, Q63, Q64)

### 5.1 Administrative Command Endpoints (Human Host: `admin.fids.internal`)

- **Endpoints:**
  - `POST /api/v1/nodes/:id/pause`
  - `POST /api/v1/nodes/:id/resume`
  - `POST /api/v1/nodes/:id/shutdown`
- **Authorization:** `authorizeRoles(UserRole.SECURITY_ADMIN)`. Analysts receive `403 Forbidden`.
- **Validation:** Strict Zod body schema (optional `reason: string`, optional `expirySeconds: number` defaulting to 300s).
- **Audit Logging (Q24, Q38):** Emits structured audit log record (`NODE_COMMAND_DISPATCHED`) recording `adminUserId`, `nodeId`, `commandType`, and `commandId`.

### 5.2 Command Expiry & Stale Command Prevention (Q39, Q64)

```
[Admin Issues Command]
          │
          ▼
   Is node currently 
   connected to WS?
       ├──► YES ──► Deliver command frame over WS immediately
       │            Record command as PENDING in Redis/memory with TTL
       │
       └──► NO  ──► Store pending command with strict TTL (default 300s)
                    Wait for node reconnection
                         │
                         ▼
             [Node Reconnects Later]
                         │
              Has command TTL expired?
                 ├──► YES ──► DISCARD command silently; emit STALE_COMMAND_EXPIRED audit log
                 │            DO NOT deliver to node (Q39, Q64, Guardrail)
                 │
                 └──► NO  ──► Deliver command upon authenticated reconnection
```

---

## 6. Separation of Responsibilities: Application Code vs. Manual Infrastructure

To prevent scope creep and preserve architectural boundaries, application tasks and infrastructure tasks are strictly partitioned:

### In Scope for Milestone 3.3 (Application Code & Tests)
1. Ingress mTLS verification middleware (`requireNodeMtls.middleware.ts`).
2. Node heartbeat endpoint (`POST /api/v1/nodes/ingress/heartbeat`) and Zod validation.
3. Heartbeat watchdog evaluation service (`heartbeatWatchdog.service.ts`).
4. Socket.IO server initialization, `/nodes` namespace, mTLS handshake authenticator, and explicit event dispatchers (`services/socket.service.ts`).
5. Administrative node control routes (`pause`, `resume`, `shutdown`) with command queuing, TTL enforcement, and stale command discard logic.
6. Comprehensive unit and integration test suites with authentic mock TLS headers and socket fixtures.

### Out of Scope (Manual Infrastructure & Deployment Tasks)
1. **Nginx Reverse-Proxy Configuration**:
   - Production Nginx `nginx.conf` file deployment.
   - Enabling `ssl_verify_client on;` and pointing `ssl_client_certificate` to `root-ca.crt`.
   - Setting headers:
     ```nginx
     proxy_set_header X-SSL-Client-Verify $ssl_client_verify;
     proxy_set_header X-SSL-Client-SHA256 $ssl_client_fingerprint;
     proxy_set_header X-SSL-Client-DN $ssl_client_s_dn;
     proxy_set_header X-SSL-Client-Serial $ssl_client_serial;
     ```
2. **Network Perimeter & Firewall Configuration**:
   - Restricting direct external access to Node.js port 5000.
   - Configuring internal DNS routing for `admin.fids.internal` and `nodes.fids.internal`.
3. **Physical Edge Node Client Software**:
   - The Python/Go edge sensor client daemon that opens WebSockets and sends heartbeats.

---

## 7. Data Models, Types, and Schema Definitions

### 7.1 Existing Model Alignment
- `INode` and `Node` schema already possess:
  - `certFingerprint`: Lowercase 64-char SHA-256 hex string (indexed, unique, sparse).
  - `lifecycleStatus`: `PENDING_ENROLLMENT`, `ACTIVE`, `SUSPENDED`, `REVOKED`.
  - `connectivityStatus`: `OFFLINE`, `ONLINE`, `DEGRADED`.
  - `lastHeartbeatAt`, `lastSeenAt`, `activeModelVersion`, `metrics`.
- **No changes to `Node` collection schema required.**

### 7.2 Proposed Command Tracking Schema (`NodeCommand`)
For distributed environments, pending commands are tracked via MongoDB or Redis with TTL:

```ts
export enum NodeCommandType {
  PAUSE = 'PAUSE',
  RESUME = 'RESUME',
  SHUTDOWN = 'SHUTDOWN',
}

export enum NodeCommandStatus {
  PENDING = 'PENDING',
  DELIVERED = 'DELIVERED',
  EXECUTED = 'EXECUTED',
  EXPIRED = 'EXPIRED',
  REJECTED = 'REJECTED',
}

export interface INodeCommand {
  commandId: string;
  nodeId: string;
  commandType: NodeCommandType;
  status: NodeCommandStatus;
  issuedBy: Types.ObjectId;
  reason?: string;
  expiresAt: Date;
  deliveredAt?: Date;
  executedAt?: Date;
  createdAt: Date;
}
```

---

## 8. Implementation Plan & Target Files

### 8.1 Files to Create
- `backend/src/middlewares/nodeMtls.middleware.ts`: Verifies `X-SSL-*` headers against `TRUSTED_PROXY_IPS` and binds active `req.node`.
- `backend/src/modules/node/heartbeat.validator.ts`: Zod schema for heartbeat telemetry and metrics.
- `backend/src/modules/node/heartbeat.service.ts`: Service updating node timestamps, metrics, and online state.
- `backend/src/modules/node/command.validator.ts`: Zod schemas for pause/resume/shutdown control commands.
- `backend/src/modules/node/command.service.ts`: Command dispatch, pending queue with TTL, and stale command discard logic.
- `backend/src/services/socket.service.ts`: Socket.IO initialization, namespace isolation, mTLS handshake middleware, and event handlers (populating the 0-byte placeholder).
- `backend/src/workers/heartbeatWatchdog.ts`: Periodic watchdog evaluating heartbeat expirations and setting `OFFLINE`.

### 8.2 Files to Modify
- `backend/src/server.ts`: Attach Socket.IO to `httpServer` during bootstrap; start heartbeat watchdog timer; ensure clean teardown on shutdown.
- `backend/src/modules/node/nodeIngress.routes.ts`: Mount `POST /heartbeat` protected by `requireNodeMtls`.
- `backend/src/modules/node/node.routes.ts`: Mount admin control routes (`POST /:id/pause`, etc.) under `requireHost(['admin.fids.internal'])` and `authorizeRoles(UserRole.SECURITY_ADMIN)`.
- `backend/src/configs/env.config.ts`: Add `NODE_HEARTBEAT_INTERVAL_MS`, `NODE_HEARTBEAT_TIMEOUT_MS`, `NODE_WATCHDOG_INTERVAL_MS`.
- `backend/.env.example`: Document new timing variables.

### 8.3 Package & Dependency Evaluation
- **Zero New Dependencies Required**:
  - `socket.io` (^4.8.1) is already installed.
  - `ioredis` (^5.4.2) is already installed.
  - `zod` (^3.24.1) is already installed.

---

## 9. Comprehensive Testing & Verification Plan

### 9.1 Unit Test Coverage
1. `nodeMtls.middleware.test.ts`:
   - Rejects missing or non-SUCCESS `X-SSL-Client-Verify`.
   - Rejects untrusted proxy IPs attempting to pass certificate headers.
   - Rejects unassociated or malformed fingerprints.
   - Rejects `SUSPENDED` and `REVOKED` nodes with 403.
   - Attaches active node context on verified fingerprint.
2. `heartbeat.service.test.ts`:
   - Updates heartbeat timestamps and transitions `OFFLINE` -> `ONLINE`.
   - Validates metrics boundaries (0-100% bounds, non-negative packet drop).
   - Preserves administrative `lifecycleStatus` intact.
3. `heartbeatWatchdog.test.ts`:
   - Identifies active nodes with `lastHeartbeatAt` older than timeout.
   - Transitions expired nodes to `OFFLINE`.
   - Leaves healthy and suspended/revoked nodes untouched.
4. `command.service.test.ts`:
   - Dispatches command immediately if socket is connected.
   - Stores pending command with expiry.
   - Verifies stale command discard on reconnect when expired.
5. `socket.service.test.ts`:
   - Handshake authentication over mTLS headers.
   - Rejection of invalid certificates or untrusted proxy IPs.
   - Allowlisted event emission and ack handling.

### 9.2 Integration Test Coverage
1. `nodeIngress.heartbeat.test.ts`:
   - End-to-end `POST /api/v1/nodes/ingress/heartbeat` with mock TLS headers.
   - Rejection on wrong host (`admin.fids.internal`).
2. `nodeControl.routes.test.ts`:
   - Admin authorization check (Admin permits, Analyst rejects).
   - Audit trail creation for node control actions.

---

## 10. Preflight Governance & Sign-Off Gate

Implementation of Milestone 3.3 will begin **only** after:
1. The read-only security review of Milestone 3.2 is accepted.
2. The architectural decisions, event allowlist, and watchdog logic defined in this preflight are approved.

