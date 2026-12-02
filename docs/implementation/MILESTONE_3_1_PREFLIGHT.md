# F-IDS Milestone 3.1 Preflight Plan: Edge IDS Node Model & Administrative Management

**Authoritative Sources**: `F_IDS_Backend_Requirements_QA_Full_Q1-Q75.pdf` (Q29, Q33–Q42, Q54–Q67)  
**Status**: `Awaiting User Approval` (Preflight & Planning Only — Zero application code edited)  
**Target Milestone**: Milestone 3.1 — Node Data Model, Validators, Service, and Administrative APIs  
**Branch**: `ayush-dev`  
**Current Baseline**: Node.js + TypeScript (NodeNext ESM), Express 4, MongoDB/Mongoose 8, Redis/BullMQ, 227 passing tests across 18 suites.

---

## 1. Executive Summary & Authoritative Requirements Reconciliation

In accordance with `F_IDS_Backend_Requirements_QA_Full_Q1-Q75.pdf`, this preflight plan establishes the authoritative specification for the Edge IDS Node subsystem.

### The 7 Authoritative Q1–Q75 Corrections Incorporated:

1. **Enrollment Architecture (Q29, Q54–Q57)**:
   - Edge IDS nodes generate and retain their private keys locally (in TPM or secure filesystem). Private keys never leave the node.
   - Enrollment uses a **temporary, one-time, short-lived enrollment token** (default 15m TTL). The node submits its Certificate Signing Request (CSR) alongside this token.
   - A **separate Private CA service** (outside the Node.js backend monolith) validates the token and signs the certificate.
   - The central Node.js backend **never holds the CA private key** and never generates or stores edge private keys.
   - Permanent manual fingerprint pre-provisioning is rejected.

2. **mTLS Termination Point (Q33, Q58 / ADR-012)**:
   - **Nginx** is the agreed production mTLS termination point.
   - The Express backend trusts authenticated identity headers (`X-SSL-Client-Cert-Thumbprint`, `X-SSL-Client-CN`, `X-SSL-Client-Verify`) **strictly through an isolated internal proxy path** (Unix domain socket or internal Docker network).
   - Arbitrary client-supplied certificate headers from the external internet are stripped/dropped at Nginx.

3. **Host-Level Separation (Q34, Q59 / ADR-018)**:
   - Strict host-level segregation:
     - **Human API Host** (`admin.fids.internal` / `api.fids.internal`): HTTPS only, Bearer JWT + HttpOnly refresh cookie, RBAC enforced. mTLS disabled.
     - **Node API Host** (`nodes.fids.internal`): Mandatory mTLS terminated at Nginx. Human endpoints are not routable from this host.

4. **Node Permissions & Least-Privilege Matrix (Q35, Q60)**:
   - Edge IDS nodes are restricted exclusively to **6 permitted operations**:
     1. Attack submission (`POST /api/v1/attacks`)
     2. Heartbeat (`POST /api/v1/nodes/heartbeat`)
     3. WebSocket streaming (`WSS /ws/nodes` with an explicit allowlist of events)
     4. Model update submission (`POST /api/v1/models/updates`)
     5. Latest model retrieval (`GET /api/v1/models/latest`)
     6. Own-status retrieval (`GET /api/v1/nodes/me`)
   - Nodes can **never** access human/admin endpoints (`/api/v1/users`, `/api/v1/auth`, etc.).

5. **WebSocket Security & Expiring Administrative Commands (Q36–Q39, Q61–Q64)**:
   - Node WebSocket connections require mTLS authentication and operate against an explicit event allowlist.
   - Administrative commands (e.g. rule reload, model rollback) are admin-only, authenticated, and audited.
   - Commands must contain an `expiresAt` timestamp; stale commands that expire while a node is offline are discarded upon reconnection and never executed.

6. **Connectivity Status & Heartbeat Parameters (Q40–Q42, Q65–Q67)**:
   - Hybrid connectivity model combining persistent WebSocket connections with periodic HTTP heartbeats.
   - Heartbeat cadence defaults to **30 seconds** (`NODE_HEARTBEAT_INTERVAL_SEC=30`).
   - Heartbeat timeout threshold defaults to **90 seconds** (`NODE_HEARTBEAT_TIMEOUT_SEC=90`, strictly adhering to Q41/Q66, not 120s).
   - Reconnecting healthy nodes transition `connectivityStatus` to `ONLINE`.

7. **Dual-State Lifecycle Model & Non-Reactivation Invariant (ADR-020 / Q40–Q42, Q65–Q67)**:
   - Decouple **Administrative Lifecycle State** (`lifecycleStatus`) from **Operational Connectivity State** (`connectivityStatus`).
   - **Non-Negotiable Invariant**: A node whose `lifecycleStatus` is `SUSPENDED` or `REVOKED` **must NEVER be automatically reactivated** to `ACTIVE` by a heartbeat or reconnection. Reconnection attempts are rejected (403 Forbidden).

---

## 2. Milestone Scope & Subsystem Boundaries

To preserve architectural modularity, the node subsystem is divided into explicit phases:

### IN SCOPE for Milestone 3.1:
- **Node Data Model & Persistence** (`backend/src/modules/node/node.model.ts`):
  - Mongoose schema with dual-state fields, unique indexes, bounded metrics, and soft-decommission audit fields.
- **Node Types & DTOs** (`backend/src/modules/node/node.types.ts`):
  - TypeScript interfaces for model, query filters, update payloads, and public DTO projections.
- **Node Validation Schemas** (`backend/src/modules/node/node.validator.ts`):
  - Zod schemas with `.strict()` enforcement for query parameters, ID validation, pre-provisioning input, and lifecycle status updates.
- **Node Administrative Service** (`backend/src/modules/node/node.service.ts`):
  - Bounded pagination list, get by ID / nodeId, pre-provision node profile, service-enforced lifecycle transitions, and idempotent soft-decommissioning.
- **Node Administrative Controller & Routes** (`backend/src/modules/node/node.controller.ts`, `node.routes.ts`):
  - Human-facing endpoints mounted at `/api/v1/nodes` on `app.ts`.
  - Protected with existing `auth.middleware.ts` and `role.middleware.ts`.
- **Unit & Integration Test Suites**:
  - Full test coverage for validation, model constraints, lifecycle state machine, and administrative routes.

### EXPLICITLY DEFERRED to Subsequent Milestones:
- **Milestone 3.2 (PKI & Enrollment)**:
  - Private CA service integration (`ca.fids.internal`).
  - Temporary one-time enrollment token issuance (`POST /api/v1/nodes/enrollment-tokens`).
  - CSR verification, signing, and certificate fingerprint binding to the node record (`PENDING_ENROLLMENT` -> `ACTIVE`).
- **Milestone 3.3 (Machine Ingress & Telemetry)**:
  - Machine ingress mTLS middleware (`nodeAuth.middleware.ts`) trusting controlled internal Nginx proxy headers.
  - Node heartbeat endpoint (`POST /api/v1/nodes/heartbeat`).
  - Node self-inspection (`GET /api/v1/nodes/me`).
  - Node WebSocket stream server (`WSS /ws/nodes`) with allowlisted events and expiring command delivery.
- **Milestone 4.0**: Attack telemetry ingestion (`POST /api/v1/attacks`), validation, and BullMQ queueing.
- **Milestone 5.0**: Real-time analyst alert broadcasting via Socket.IO, BullMQ alert worker, and AI threat explanations.
- **Milestone 6.0**: Federated learning rounds and model weight update ingestion.

---

## 3. Data Model, Field Ownership & Schemas

### 3.1 Field Ownership & Immutability Matrix

To ensure defense-in-depth, fields are strictly segregated between administrator-writable inputs and server-managed attributes:

| Field | Type | Storage / Default | Writable In `POST /nodes` | Writable In `PATCH /lifecycle` | Mutability / Ownership |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `nodeId` | String | Unique string index | **Yes** (required) | No | Immutable after creation |
| `hostname` | String | FQDN / Hostname | **Yes** (required) | No | Admin-managed |
| `name` | String | Max 120 chars | **Yes** (required) | No | Admin-managed |
| `ipAddress` | String | IPv4 / IPv6 or null | **Yes** (optional) | No | Admin or observed |
| `tags` | String[] | Max 20 items | **Yes** (optional) | No | Admin-managed |
| `lifecycleStatus` | Enum | `PENDING_ENROLLMENT` | **No** (forced default) | **Yes** (service-enforced) | Admin lifecycle state |
| `lifecycleReason` | String | Max 500 chars | No | **Yes** (audit reason) | Admin lifecycle state |
| `connectivityStatus`| Enum | `OFFLINE` | **No** (rejected) | **No** (rejected) | **Server-managed only** |
| `certFingerprint` | String | Sparse unique / null | **No** (rejected) | **No** (rejected) | **Server-managed only** (M3.2 CA binding) |
| `lastHeartbeatAt` | Date | null | **No** (rejected) | **No** (rejected) | **Server-managed only** (M3.3 machine heartbeat) |
| `lastSeenAt` | Date | null | **No** (rejected) | **No** (rejected) | **Server-managed only** (M3.3 machine contact) |
| `enrolledAt` | Date | null | **No** (rejected) | **No** (rejected) | **Server-managed only** (M3.2 CA enrollment) |
| `enrolledBy` | ObjectId | References `User` | **No** (context injected) | **No** (rejected) | **Server-managed only** (`req.user.id`) |
| `revokedAt` | Date | null | **No** (rejected) | **No** (rejected) | **Server-managed only** (set on decommission) |
| `decommissionedBy`| ObjectId | References `User` | **No** (rejected) | **No** (rejected) | **Server-managed only** (set on decommission) |
| `activeModelVersion`| String| `v1.0.0` | **No** (rejected) | **No** (rejected) | **Server-managed only** (M6 model updates) |
| `metrics` | Object | Bounded metrics | **No** (rejected) | **No** (rejected) | **Server-managed only** (M3.3 telemetry) |

> [!IMPORTANT]
> **No Manual Fingerprint Pre-Provisioning**: `certFingerprint` is **strictly rejected** in `POST /api/v1/nodes`. A pre-provisioned node profile is NOT an enrolled or authenticated node. It remains in `PENDING_ENROLLMENT` with `certFingerprint: null` until the node generates its key locally and completes CSR signing via the Private CA (Milestone 3.2).

### 3.2 TypeScript Type Definitions (`node.types.ts`)

```typescript
export enum NodeLifecycleStatus {
  PENDING_ENROLLMENT = 'PENDING_ENROLLMENT',
  ACTIVE = 'ACTIVE',
  SUSPENDED = 'SUSPENDED',
  REVOKED = 'REVOKED',
}

export enum NodeConnectivityStatus {
  OFFLINE = 'OFFLINE',
  ONLINE = 'ONLINE',
  DEGRADED = 'DEGRADED',
}

export interface INodeMetrics {
  cpuUsagePercent?: number;       // Bound: 0 to 100
  memoryUsagePercent?: number;    // Bound: 0 to 100
  diskUsagePercent?: number;      // Bound: 0 to 100
  packetDropRate?: number;        // Bound: >= 0
  activeConnections?: number;     // Bound: >= 0 (integer)
  updatedAt?: Date;
}

export interface INode {
  _id: string; // ObjectId
  nodeId: string; // Unique machine / sensor identifier
  hostname: string;
  name: string;
  ipAddress?: string | null;
  certFingerprint?: string | null; // SHA-256 hex (64 chars, lowercase)
  lifecycleStatus: NodeLifecycleStatus;
  connectivityStatus: NodeConnectivityStatus;
  activeModelVersion?: string;
  metrics?: INodeMetrics;
  lastHeartbeatAt?: Date | null;
  lastSeenAt?: Date | null;
  enrolledAt?: Date | null;
  enrolledBy?: string | null; // ObjectId referencing User._id
  revokedAt?: Date | null;
  decommissionedBy?: string | null; // ObjectId referencing User._id
  lifecycleReason?: string | null;
  tags: string[];
  createdAt: Date;
  updatedAt: Date;
}

export interface NodePublicDto {
  id: string;
  nodeId: string;
  hostname: string;
  name: string;
  ipAddress?: string | null;
  certFingerprint?: string | null;
  lifecycleStatus: NodeLifecycleStatus;
  connectivityStatus: NodeConnectivityStatus;
  activeModelVersion?: string;
  metrics?: INodeMetrics;
  lastHeartbeatAt?: string | null;
  lastSeenAt?: string | null;
  enrolledAt?: string | null;
  enrolledBy?: string | null;
  revokedAt?: string | null;
  lifecycleReason?: string | null;
  tags: string[];
  createdAt: string;
  updatedAt: string;
}

export interface CreateNodeInput {
  nodeId: string;
  hostname: string;
  name: string;
  ipAddress?: string;
  tags?: string[];
}

export interface UpdateNodeLifecycleInput {
  lifecycleStatus: NodeLifecycleStatus.ACTIVE | NodeLifecycleStatus.SUSPENDED | NodeLifecycleStatus.REVOKED;
  reason?: string;
}

export interface NodeQueryInput {
  page?: number;
  limit?: number;
  lifecycleStatus?: NodeLifecycleStatus;
  connectivityStatus?: NodeConnectivityStatus;
  search?: string;
}
```

### 3.3 Mongoose Schema & Indexing (`node.model.ts`)

```typescript
const nodeMetricsSchema = new Schema<INodeMetrics>(
  {
    cpuUsagePercent: { type: Number, min: 0, max: 100 },
    memoryUsagePercent: { type: Number, min: 0, max: 100 },
    diskUsagePercent: { type: Number, min: 0, max: 100 },
    packetDropRate: { type: Number, min: 0 },
    activeConnections: { type: Number, min: 0 },
    updatedAt: { type: Date, default: Date.now },
  },
  { _id: false }
);

const nodeSchema = new Schema<INode>(
  {
    nodeId: {
      type: String,
      required: true,
      unique: true,
      trim: true,
      index: true,
    },
    hostname: {
      type: String,
      required: true,
      trim: true,
    },
    name: {
      type: String,
      required: true,
      trim: true,
      maxlength: 120,
    },
    ipAddress: {
      type: String,
      trim: true,
      default: null,
    },
    certFingerprint: {
      type: String,
      unique: true,
      sparse: true, // Allows multiple null/undefined values during PENDING_ENROLLMENT
      trim: true,
      lowercase: true,
      match: [/^[a-f0-9]{64}$/, 'Certificate fingerprint must be a 64-character lowercase SHA-256 hex string'],
      default: null,
    },
    lifecycleStatus: {
      type: String,
      enum: Object.values(NodeLifecycleStatus),
      default: NodeLifecycleStatus.PENDING_ENROLLMENT,
      index: true,
    },
    connectivityStatus: {
      type: String,
      enum: Object.values(NodeConnectivityStatus),
      default: NodeConnectivityStatus.OFFLINE,
      index: true,
    },
    activeModelVersion: {
      type: String,
      trim: true,
      default: 'v1.0.0',
    },
    metrics: {
      type: nodeMetricsSchema,
      default: () => ({}),
    },
    lastHeartbeatAt: {
      type: Date,
      default: null,
    },
    lastSeenAt: {
      type: Date,
      default: null,
    },
    enrolledAt: {
      type: Date,
      default: null,
    },
    enrolledBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
    decommissionedBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    lifecycleReason: {
      type: String,
      trim: true,
      default: null,
      maxlength: 500,
    },
    tags: {
      type: [String],
      default: [],
    },
  },
  {
    timestamps: true,
  }
);

// Compound index for administrative filtering & queries
nodeSchema.index({ lifecycleStatus: 1, connectivityStatus: 1 });
nodeSchema.index({ createdAt: -1, _id: -1 });
```

---

## 4. Lifecycle Transition Machine & Service-Layer Enforcement

### 4.1 Permitted Lifecycle State Transition Matrix

The table below defines every allowable and forbidden state transition for `lifecycleStatus`:

| Current State | Target State | Invocation Context | Allowed? | Enforcement & Rules |
| :--- | :--- | :--- | :---: | :--- |
| `PENDING_ENROLLMENT` | `ACTIVE` | Admin `PATCH /lifecycle` | **FORBIDDEN** | **Enrollment Bypass Guard**: A pre-provisioned node cannot be activated via administrative PATCH. Activation occurs exclusively upon CSR signing & certificate binding in Milestone 3.2. |
| `PENDING_ENROLLMENT` | `ACTIVE` | Milestone 3.2 CA Callback | **Allowed** | Requires valid `certFingerprint` bound from Private CA. |
| `PENDING_ENROLLMENT` | `SUSPENDED` | Any | **FORBIDDEN** | Unenrolled nodes have never been active; cannot be suspended. |
| `PENDING_ENROLLMENT` | `REVOKED` | Admin `PATCH /lifecycle` or `DELETE` | **Allowed** | Admin cancels registration; sets `connectivityStatus = OFFLINE`, records `revokedAt`. |
| `ACTIVE` | `SUSPENDED` | Admin `PATCH /lifecycle` | **Allowed** | Admin suspends node (e.g. anomalous traffic). Requires reason. Sets `connectivityStatus = OFFLINE`. Node ingress rejected with 403. |
| `ACTIVE` | `REVOKED` | Admin `PATCH /lifecycle` or `DELETE` | **Allowed** | Soft decommission. Sets `connectivityStatus = OFFLINE`, records `revokedAt`. Irreversible. |
| `ACTIVE` | `PENDING_ENROLLMENT` | Any | **FORBIDDEN** | Active nodes cannot regress to pending enrollment. |
| `SUSPENDED` | `ACTIVE` | Admin `PATCH /lifecycle` | **Allowed** | **Explicit Admin Action Only**: Re-activates suspended node. Requires audit reason. (Heartbeats/reconnections CANNOT re-activate). |
| `SUSPENDED` | `REVOKED` | Admin `PATCH /lifecycle` or `DELETE` | **Allowed** | Soft decommission. Sets `revokedAt`. Irreversible. |
| `SUSPENDED` | `PENDING_ENROLLMENT`| Any | **FORBIDDEN** | Cannot regress to pending enrollment. |
| `REVOKED` | `ACTIVE` | Any (Admin or Machine) | **STRICTLY FORBIDDEN** | **Terminal State**: Revocation is permanent. Rejected with 409 Conflict. |
| `REVOKED` | `SUSPENDED` | Any | **STRICTLY FORBIDDEN** | Terminal State. Rejected with 409 Conflict. |
| `REVOKED` | `PENDING_ENROLLMENT`| Any | **STRICTLY FORBIDDEN** | Terminal State. Rejected with 409 Conflict. |
| `REVOKED` | `REVOKED` | Admin `DELETE` | **Allowed (Idempotent)** | Returns 200 OK with decommissioned node DTO; no side effects. |

### 4.2 State Transition Diagram

```mermaid
stateDiagram-v2
    [*] --> PENDING_ENROLLMENT: Admin Pre-provisions Node
    
    state "Enrollment Boundary (Milestone 3.2)" as EnrollmentBoundary {
        PENDING_ENROLLMENT --> ACTIVE: CSR Signed & Fingerprint Bound
    }
    
    PENDING_ENROLLMENT --> REVOKED: Admin Cancels Pre-provisioning (PATCH/DELETE)
    
    ACTIVE --> SUSPENDED: Admin Suspends (PATCH /lifecycle)
    SUSPENDED --> ACTIVE: Explicit Admin Reactivation (PATCH /lifecycle + Reason)
    
    ACTIVE --> REVOKED: Admin Soft-Decommissions (PATCH/DELETE)
    SUSPENDED --> REVOKED: Admin Soft-Decommissions (PATCH/DELETE)
    
    REVOKED --> [*]: Terminal State (Immutable & Permanent)
```

### 4.3 Service-Layer Enforcement Implementation Logic (`node.service.ts`)

Request validation (Zod) checks syntax and enum membership, but the **Service Layer** authoritatively enforces transition validity:

```typescript
export async function updateNodeLifecycle(
  id: string,
  targetStatus: NodeLifecycleStatus,
  reason: string | undefined,
  adminUserId: string
): Promise<NodePublicDto> {
  const node = await findNodeByIdOrNodeId(id);
  if (!node) {
    throw ApiError.notFound('Node not found');
  }

  const currentStatus = node.lifecycleStatus;

  // 1. Terminal state check
  if (currentStatus === NodeLifecycleStatus.REVOKED) {
    throw ApiError.conflict('Node is permanently revoked and cannot transition to another lifecycle state');
  }

  // 2. No-op check
  if (currentStatus === targetStatus) {
    return toPublicNode(node);
  }

  // 3. Enrollment bypass guard
  if (currentStatus === NodeLifecycleStatus.PENDING_ENROLLMENT && targetStatus === NodeLifecycleStatus.ACTIVE) {
    throw ApiError.badRequest(
      'Cannot activate a node in PENDING_ENROLLMENT via administrative API. Node must complete CSR enrollment and certificate issuance (Milestone 3.2).'
    );
  }

  // 4. Validate transition from PENDING_ENROLLMENT
  if (currentStatus === NodeLifecycleStatus.PENDING_ENROLLMENT && targetStatus === NodeLifecycleStatus.SUSPENDED) {
    throw ApiError.badRequest('Cannot suspend a node that has not completed enrollment');
  }

  // Apply state update
  node.lifecycleStatus = targetStatus;
  node.lifecycleReason = reason || null;

  // If node is suspended or revoked, immediately disconnect
  if (targetStatus === NodeLifecycleStatus.SUSPENDED || targetStatus === NodeLifecycleStatus.REVOKED) {
    node.connectivityStatus = NodeConnectivityStatus.OFFLINE;
  }

  if (targetStatus === NodeLifecycleStatus.REVOKED) {
    node.revokedAt = new Date();
    node.decommissionedBy = adminUserId;
  }

  await node.save();
  return toPublicNode(node);
}
```

### 4.4 Non-Reactivation Enforcement Invariant (Q40–Q42, Q65–Q67)

When machine ingress endpoints (heartbeats, WebSockets) are implemented in Milestone 3.3, they will consume this service invariant:

```typescript
/**
 * NON-REACTIVATION INVARIANT (Q40–Q42, Q65–Q67):
 * Reconnections and heartbeats from nodes in SUSPENDED or REVOKED state
 * must NEVER alter lifecycleStatus to ACTIVE or connectivityStatus to ONLINE.
 */
if (node.lifecycleStatus === NodeLifecycleStatus.SUSPENDED || 
    node.lifecycleStatus === NodeLifecycleStatus.REVOKED) {
  node.connectivityStatus = NodeConnectivityStatus.OFFLINE;
  await node.save();
  throw ApiError.forbidden(`Node is ${node.lifecycleStatus.toLowerCase()} and cannot connect`);
}
```

---

## 5. Administrative API Endpoints Specification (Milestone 3.1)

All endpoints are mounted on `app.ts` under `/api/v1/nodes`. In production, this router is accessible **exclusively on the Human API Host** (`admin.fids.internal` / `api.fids.internal`) via Nginx.

### 5.1 RBAC Authorization Matrix

| Endpoint | Method | Path | Required Role | Unauthenticated | Analyst Role | Admin Role |
| :--- | :---: | :--- | :--- | :---: | :---: | :---: |
| List Nodes | `GET` | `/api/v1/nodes` | `SECURITY_ADMIN` or `SECURITY_ANALYST` | 401 | **200 OK** | **200 OK** |
| Get Node | `GET` | `/api/v1/nodes/:id` | `SECURITY_ADMIN` or `SECURITY_ANALYST` | 401 | **200 OK** | **200 OK** |
| Pre-Provision Node | `POST` | `/api/v1/nodes` | `SECURITY_ADMIN` only | 401 | **403 Forbidden** | **201 Created** |
| Update Lifecycle | `PATCH` | `/api/v1/nodes/:id/lifecycle` | `SECURITY_ADMIN` only | 401 | **403 Forbidden** | **200 OK** |
| Soft Decommission | `DELETE`| `/api/v1/nodes/:id` | `SECURITY_ADMIN` only | 401 | **403 Forbidden** | **200 OK** |

### 5.2 Endpoint Details & Request/Response Contracts

#### 1. `GET /api/v1/nodes` (List Nodes with Bounded Pagination)
- **Middleware**: `authenticate`, `requireRole([UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST])`, `validateQuery(nodeQuerySchema)`.
- **Query Parameters**:
  - `page`: integer (min 1, default 1).
  - `limit`: integer (min 1, max 100, default 10).
  - `lifecycleStatus`: optional enum (`PENDING_ENROLLMENT`, `ACTIVE`, `SUSPENDED`, `REVOKED`).
  - `connectivityStatus`: optional enum (`OFFLINE`, `ONLINE`, `DEGRADED`).
  - `search`: optional string (searches `nodeId`, `hostname`, `name`).
- **Response (`200 OK`)**:
  ```json
  {
    "success": true,
    "statusCode": 200,
    "message": "Nodes retrieved successfully",
    "data": {
      "nodes": [ /* NodePublicDto[] */ ],
      "pagination": {
        "page": 1,
        "limit": 10,
        "totalItems": 1,
        "totalPages": 1,
        "hasNextPage": false,
        "hasPrevPage": false
      }
    }
  }
  ```

#### 2. `GET /api/v1/nodes/:id` (Retrieve Single Node)
- **Middleware**: `authenticate`, `requireRole([UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST])`, `validateParams(nodeIdParamSchema)`.
- **Path Parameter**: `id` (MongoDB ObjectId or unique `nodeId` string).
- **Response (`200 OK`)**: Returns `{ success: true, statusCode: 200, data: NodePublicDto }`.
- **Errors**: `400 Bad Request` (invalid identifier format), `404 Not Found` (node does not exist).

#### 3. `POST /api/v1/nodes` (Pre-Provision Node Profile)
- **Middleware**: `authenticate`, `requireRole([UserRole.SECURITY_ADMIN])`, `validateBody(createNodeSchema)`.
- **Request Body (Zod `.strict()` enforced)**:
  ```json
  {
    "nodeId": "edge-sensor-east-01",
    "hostname": "sensor-east-01.fids.internal",
    "name": "East Perimeter Snort Sensor",
    "ipAddress": "10.0.12.50",
    "tags": ["perimeter", "snort", "datacenter-east"]
  }
  ```
- **Validation**:
  - `nodeId`: 3–64 chars, regex `^[a-zA-Z0-9_-]+$`.
  - `hostname`: 3–255 chars, valid hostname format.
  - `name`: 1–120 chars, trimmed.
  - `ipAddress`: optional IPv4 or IPv6 string.
  - `tags`: optional array of strings (max 20 items, max 30 chars each).
  - Extra or server-managed fields (`certFingerprint`, `lifecycleStatus`, `connectivityStatus`): **Rejected with 400**.
- **Behavior**:
  - Creates document with `lifecycleStatus = 'PENDING_ENROLLMENT'`, `connectivityStatus = 'OFFLINE'`, `certFingerprint = null`.
  - Sets `enrolledBy = req.user.id`.
- **Response (`201 Created`)**: Returns `{ success: true, statusCode: 201, data: NodePublicDto }`.
- **Errors**: `409 Conflict` (duplicate `nodeId`), `400 Bad Request` (validation error).

#### 4. `PATCH /api/v1/nodes/:id/lifecycle` (Administrative Lifecycle State Change)
- **Middleware**: `authenticate`, `requireRole([UserRole.SECURITY_ADMIN])`, `validateParams(nodeIdParamSchema)`, `validateBody(updateNodeLifecycleSchema)`.
- **Request Body (Zod `.strict()` enforced)**:
  ```json
  {
    "lifecycleStatus": "SUSPENDED",
    "reason": "Anomalous telemetry spike detected during audit"
  }
  ```
- **Validation & Service Logic**:
  - `lifecycleStatus`: enum (`ACTIVE`, `SUSPENDED`, `REVOKED`).
  - `reason`: optional string (max 500 chars).
  - Transition rules enforced via Section 4.3 (terminal `REVOKED` check, enrollment bypass guard).
- **Response (`200 OK`)**: Returns updated `NodePublicDto`.
- **Errors**: `400 Bad Request` (invalid transition attempt), `409 Conflict` (attempting transition on revoked node), `404 Not Found`.

#### 5. `DELETE /api/v1/nodes/:id` (Soft-Decommission Node)
- **Middleware**: `authenticate`, `requireRole([UserRole.SECURITY_ADMIN])`, `validateParams(nodeIdParamSchema)`.
- **Behavior**:
  - Performs an **idempotent soft decommission**:
    - Sets `lifecycleStatus = 'REVOKED'`.
    - Sets `connectivityStatus = 'OFFLINE'`.
    - Sets `revokedAt = new Date()`.
    - Sets `decommissionedBy = req.user.id`.
    - Sets `lifecycleReason = "Decommissioned by administrator"`.
  - **Idempotence**: If the node is already `REVOKED`, returns `200 OK` with the decommissioned DTO without error.
  - **Audit & Record Preservation**: Document is **never deleted from MongoDB**. Historical telemetry, attack logs, and audit logs are preserved (Q24, Q25).
- **Response (`200 OK`)**:
  ```json
  {
    "success": true,
    "statusCode": 200,
    "message": "Node decommissioned successfully",
    "data": { /* NodePublicDto with lifecycleStatus: 'REVOKED' */ }
  }
  ```
- **Errors**: `404 Not Found` (node does not exist).

---

## 6. Implementation Plan & Target Files

### Files to Create in Milestone 3.1:
1. `backend/src/modules/node/node.types.ts`:
   - Enums (`NodeLifecycleStatus`, `NodeConnectivityStatus`).
   - Interfaces (`INodeMetrics`, `INode`, `NodePublicDto`, input DTOs).
2. `backend/src/modules/node/node.model.ts`:
   - Mongoose schema, bounded metrics schema, unique index on `nodeId`, sparse unique index on `certFingerprint`, compound index on `{ lifecycleStatus: 1, connectivityStatus: 1 }`.
   - `toPublicNode(doc)` projection helper.
3. `backend/src/modules/node/node.validator.ts`:
   - `nodeIdParamSchema`: checks ObjectId format or valid `nodeId` string format.
   - `createNodeSchema`: `.strict()` schema for pre-provisioning input.
   - `updateNodeLifecycleSchema`: `.strict()` schema for lifecycle transitions.
   - `nodeQuerySchema`: pagination bounds (`page >= 1`, `limit` 1–100) and status filters.
4. `backend/src/modules/node/node.service.ts`:
   - `listNodes`: bounded pagination, filters, deterministic sorting (`createdAt: -1, _id: -1`).
   - `getNodeByIdOrNodeId`: single node retrieval.
   - `preProvisionNode`: profile creation in `PENDING_ENROLLMENT`.
   - `updateNodeLifecycle`: transition matrix enforcement (terminal check, enrollment bypass guard).
   - `decommissionNode`: idempotent soft decommission.
5. `backend/src/modules/node/node.controller.ts`:
   - Express route handlers with standardized `ApiResponse` and `asyncHandler`.
6. `backend/src/modules/node/node.routes.ts`:
   - Router definition mounted with `authenticate`, `requireRole`, and validator middlewares.
7. `backend/tests/unit/node.model.test.ts`:
   - Schema defaults (`PENDING_ENROLLMENT`, `OFFLINE`, `certFingerprint: null`).
   - Sparse index behavior and duplicate `nodeId` rejection.
   - Metrics boundaries (0–100 bounds).
8. `backend/tests/unit/node.validator.test.ts`:
   - Rejection of server-managed fields (`certFingerprint`, `connectivityStatus`) in creation payloads.
   - Pagination limit clamping and invalid regex checks.
9. `backend/tests/unit/node.service.test.ts`:
   - Bounded pagination and deterministic sorting.
   - Service-layer enforcement: rejection of `PENDING_ENROLLMENT` -> `ACTIVE`.
   - Service-layer enforcement: terminal `REVOKED` state (rejection with 409).
   - Idempotent soft decommissioning.
10. `backend/tests/integration/node.routes.test.ts`:
    - Full HTTP integration tests via Supertest.
    - RBAC matrix: 401 unauthenticated, 403 Analyst on POST/PATCH/DELETE, 200 Analyst on GET.
    - Bounded pagination query tests.
    - Clean DTO response verification (no `__v`, no internal secrets).

### Existing Files to Modify in Milestone 3.1:
1. `backend/src/app.ts`:
   - Import `nodeRoutes` and mount on `/api/v1/nodes`.
2. `docs/architecture/IMPLEMENTATION_STATUS.md`:
   - Record Milestone 3.1 delivery.

### Files Intentionally UNTOUCHED in Milestone 3.1:
- `backend/src/configs/env.config.ts`: No new environment variables required.
- `backend/package.json`: No new dependencies.
- `backend/src/server.ts`: Unchanged (mTLS termination is handled at Nginx).
- `backend/src/modules/auth/*`, `backend/src/modules/user/*`: Unchanged.

---

## 7. Post-Implementation Verification Commands

Upon completion of Milestone 3.1 implementation, the following commands will be executed to guarantee 100% build health and test integrity:

```powershell
# 1. Typecheck & Compilation
npm run build --prefix backend

# 2. Sandboxed Unit Tests (all unit suites including new node unit tests)
npm test --prefix backend -- tests/unit

# 3. Integration Tests (outside sandbox for loopback socket binding)
npm test --prefix backend -- tests/integration

# 4. Full Test Suite Execution
npm test --prefix backend

# 5. Git Diff & Line Ending Hygiene
git diff --check
```

---

## 8. Final Preflight Checklist

- [x] **Transition Matrix Complete**: Permitted and forbidden transitions fully documented and enforced in service layer.
- [x] **Terminal Revocation**: `REVOKED` state is permanent; transitions out of revoked are rejected with 409 Conflict.
- [x] **Enrollment Bypass Prevented**: `PENDING_ENROLLMENT` cannot be activated via administrative API; requires certificate binding in M3.2.
- [x] **Non-Reactivation Invariant**: Heartbeats and reconnections can NEVER reactivate suspended or revoked nodes.
- [x] **Pre-Provisioning Guarded**: Created nodes are `PENDING_ENROLLMENT` and cannot authenticate; `certFingerprint` is rejected on creation.
- [x] **Idempotent Soft Decommission**: `DELETE` performs soft decommission to `REVOKED`, preserving security history and audit logs.
- [x] **Field Ownership Segregated**: Admin-writable fields separated from server-managed attributes via Zod `.strict()`.
- [x] **RBAC Matrix Defined**: Full access matrix documented (`SECURITY_ADMIN` vs `SECURITY_ANALYST`).
- [x] **Host Separation Documented**: Host-level segregation enforced at Nginx perimeter (`admin.fids.internal` vs `nodes.fids.internal`).
- [x] **Zero Application Code Modified**: Review is documentation-only; `backend/src/` is untouched.
- [ ] **AWAITING USER APPROVAL**: Stop and wait for user's explicit authorization before implementing Milestone 3.1.
