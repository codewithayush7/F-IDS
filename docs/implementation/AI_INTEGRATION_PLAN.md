# F-IDS: Python AI & ML Service Integration Plan

## Document Metadata
- **Document Version**: `1.0.0`
- **Source Contract**: `api contract and implementaion fids.pdf` (Version `v1.0.0`, OpenAPI 3.1.0)
- **Target Subsystem**: FL-IDS Python Intelligence Service (FastAPI)
- **Status**: **Analysis & Planning Only** (Pending Architectural Approval)
- **Authoring Date**: October 2026

---

## 1. Executive Summary

This document provides a comprehensive technical review of the official Python FastAPI ML Service contract (`api contract and implementaion fids.pdf`), evaluates its compatibility against the existing Node.js/TypeScript backend architecture, resolves 12 critical security and reliability questions, and establishes a phased implementation plan.

> [!IMPORTANT]
> **Governance Notice**: This plan is documentation-only. No application source code, dependencies, or environment configurations are modified during this milestone. Implementation will begin only after explicit review and approval of the decisions outlined herein.

---

## 2. Contract Extraction & API Inventory

The Python intelligence service provides five distinct functional endpoint categories over HTTP REST:

### 2.1 Global Standards & Transport

- **Service Base URLs**:
  - Live Production: `https://fids-ml-service.onrender.com`
  - Local Development: `http://localhost:8000`
- **Global Headers**:
  ```http
  Content-Type: application/json
  X-API-Key: <ML_INTERNAL_API_KEY>
  X-Request-ID: <UUID-v4-Correlation-ID>
  ```
  *(Note: If `ML_INTERNAL_API_KEY` is empty or unset in the ML service environment, key validation is automatically bypassed).*
- **Correlation ID**: The backend generates a UUID v4 as `X-Request-ID`. The ML service returns this identifier in response headers and error objects.
- **Global Error Schema**:
  ```json
  {
    "error": {
      "code": "VALIDATION_ERROR | ROUND_NOT_FOUND | UNAUTHORIZED | INTERNAL_ERROR",
      "message": "Human readable error description",
      "details": [ ... ],
      "request_id": "c62b487e-e21e-450f-90db-2b509bc923a1"
    }
  }
  ```

---

### 2.2 Endpoint Specifications

#### 1. `GET /api/v1/health/ready` (Health & Readiness Probe)
- **Purpose**: Verify that all ML internal model adapters and pipelines are loaded.
- **Headers**: `Accept: application/json`
- **Status Codes**:
  - `200 OK`: All adapters loaded and ready.
  - `503 Service Unavailable`: One or more subsystems failed initialization.
- **Response Payload (`200 OK`)**:
  ```json
  {
    "status": "ok",
    "service": "fl-ids-ml-service",
    "version": "0.1.0",
    "checks": {
      "prediction": "ok",
      "explanation": "ok",
      "summarization": "ok",
      "training": "ok",
      "models": "ok",
      "federated": "ok",
      "datasets": "ok",
      "experiments": "ok"
    }
  }
  ```

#### 2. `POST /api/v1/predictions` (Real-Time Ingress Prediction)
- **Purpose**: Evaluate network/HTTP request telemetry to detect attack classes (SQLi, XSS, Brute Force).
- **Execution Model**: Synchronous HTTP call.
- **Timeout**: `500ms` recommended Axios timeout.
- **Failure Policy**: **Fail-Open** (if ML service fails or times out, allow request through with a warning).
- **Request Payload (`PredictionRequest`)**:
  ```json
  {
    "event_id": "evt_d3f9a81c",
    "node_id": "edge_client_01",
    "model_version": null,
    "request": {
      "method": "POST",
      "url": "/api/users/login?redirect=admin",
      "headers": {
        "user-agent": "Mozilla/5.0 ...",
        "content-type": "application/json"
      },
      "body": "{\"username\":\"admin' OR '1'='1\",\"password\":\"secret\"}",
      "source_ip": "192.168.1.105",
      "request_rate": 14.5,
      "failed_login_count": 3
    }
  }
  ```
- **Response Payload (`200 OK`)**:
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
- **Attack Classes Enum (`prediction`)**: `"Normal"`, `"SQL Injection"`, `"XSS"`, `"Brute Force"`, `"Other/Anomaly"`.
- **Status Codes**: `200 OK`, `422 Unprocessable Entity`, `503 Service Unavailable`.

#### 3. `POST /api/v1/ai/explanations` (AI Threat Explanation)
- **Purpose**: Generative AI threat analysis via Google Gemini (`gemini-3.5-flash-lite`).
- **Execution Model**: Asynchronous background path via BullMQ queue.
- **Timeout**: `15000ms` (15 seconds).
- **Caching**: Automatically cached for 24 hours in Upstash Cloud Redis by the Python service.
- **Request Payload (`ExplainRequest`)**:
  ```json
  {
    "event_id": "evt_d3f9a81c",
    "prediction": "SQL Injection",
    "confidence": 0.9811,
    "model_version": "logistic_regression_v1.0.0",
    "features": {
      "url_length": 38.0,
      "sql_keyword_score": 1.0,
      "payload_entropy": 4.3925
    }
  }
  ```
- **Response Payload (`200 OK`)**:
  ```json
  {
    "explanation": "**Detection Summary**\nThe logistic regression model flagged this request as a SQL Injection attack...",
    "recommendations": [
      "Enforce parameterized queries (prepared statements) for all database queries.",
      "Validate and sanitize input using strict allow-lists."
    ],
    "provider": "gemini",
    "degraded": false
  }
  ```
- **Status Codes**: `200 OK`, `422 Unprocessable Entity`, `500 Internal Server Error`.

#### 4. `POST /api/v1/ai/summaries` (Security Log Summarization)
- **Purpose**: Batch executive intelligence summary of the last $N$ security logs.
- **Execution Model**: Administrative batch request.
- **Timeout**: `30000ms` (30 seconds).
- **Request Payload (`SummarizeRequest`)**:
  ```json
  {
    "logs": [
      "2026-10-29T05:10:00Z IP=192.168.1.100 METHOD=POST URL=/login STATUS=401 ATTEMPT=1",
      "2026-10-29T05:12:15Z IP=10.0.0.5 METHOD=GET URL=/products?cat=1%27%20UNION%20SELECT%20NULL-- STATUS=200"
    ],
    "focus": "Credential stuffing and SQL injection activity in the past hour"
  }
  ```
- **Response Payload (`200 OK`)**:
  ```json
  {
    "summary": "Observed targeted credential brute-forcing against /login from 192.168.1.100...",
    "key_findings": [
      "Rapid consecutive failed logins indicative of automated brute force attack.",
      "Union-based SQL injection targeting product catalog."
    ],
    "records_processed": 4,
    "provider": "gemini",
    "degraded": false
  }
  ```

#### 5. Federated Learning Round Management Endpoints
- **5.1 Create Round**: `POST /api/v1/federated/rounds`
  - Ingress: `{ "round_number": 1, "num_clients": 3, "strategy": "fedavg", "min_client_fraction": 1.0 }`
  - Egress (`201 Created`): `{ "round_id": "round_001", "status": "running", "base_model_version": "v1.0.0", "participating_clients": 3, "completed_clients": 0 }`
- **5.2 Submit Client Local Updates**: `POST /api/v1/federated/rounds/{round_id}/updates`
  - Ingress: `{ "round_id": "round_001", "client_id": "client_alpha", "base_model_version": "v1.0.0", "parameters": { "coef": [[...]], "intercept": [...] }, "num_examples": 250, "metrics": { "accuracy": 0.94, "loss": 0.12 } }`
  - Egress (`202 Accepted`): `{ "client_id": "client_alpha", "round_id": "round_001", "accepted": true }`
- **5.3 Trigger FedAvg Aggregation**: `POST /api/v1/federated/rounds/{round_id}/aggregate`
  - Ingress: `{ "force": false }`
  - Egress (`200 OK`): `{ "round_id": "round_001", "status": "completed", "base_model_version": "v1.0.0", "resulting_model_version": "v1.1.0", "participating_clients": 3, "completed_clients": 3 }`

---

## 3. Security, Reliability, & Architectural Analysis

The following section answers the 12 critical security and reliability questions mandated for this review:

### Question 1: Request-Body Redaction Policy
- **Problem**: The PDF's sample code (Page 11) deletes `authorization`, `cookie`, and `x-api-key` from headers, but passes `JSON.stringify(context.body)` directly in `request.body`. If an incoming request targets `/api/v1/auth/login` or `/api/v1/users`, **plaintext passwords and session tokens are transmitted across the network to Render**.
- **Architectural Policy**: Header sanitization alone is completely insufficient. The Node.js backend must enforce **deep body redaction** before any payload leaves the backend.
  - A recursive scrubber must redact sensitive keys: `password`, `passwordHash`, `refreshToken`, `token`, `secret`, `creditCard`, `authorization`, `cookie`.
  - For authentication endpoints (`/auth/login`), the `password` field must be masked to `[REDACTED]`, leaving username/email structure intact for injection inspection.
  - The raw string size of `request.body` must be capped (e.g. 10KB) to prevent Denial of Service via memory exhaustion during outbound JSON serialization.

### Question 2: API-Key Enforcement in Production
- **Problem**: The PDF notes: *"If `ML_INTERNAL_API_KEY` is not set or empty in the ML service environment, key validation is automatically bypassed."*
- **Architectural Policy**: In `production`, key validation must **never** be bypassed.
  - `backend/src/configs/env.config.ts` must be updated to enforce `ML_INTERNAL_API_KEY` as a required string (min 32 characters) when `NODE_ENV === 'production'`.
  - The client in `src/services/ml.service.ts` must always send `X-API-Key: <ML_INTERNAL_API_KEY>`.
  - If the ML service returns HTTP 401/403 `UNAUTHORIZED`, the backend must log a critical alert indicating pre-shared key mismatch.

### Question 3: Correlation ID Generation, Propagation, & Logging
- **Problem**: Distributed tracing across Node.js and FastAPI requires an immutable correlation token.
- **Architectural Policy**:
  - The backend already attaches `req.id` via `requestLog.middleware.ts` (reusing incoming `X-Request-Id` or generating a UUID v4).
  - Outbound Axios requests in `ml.service.ts` must forward `X-Request-ID: req.id`.
  - The sample code's practice of creating a separate `uuidv4()` inside `predict()` that discards `req.id` and truncates to 8 characters (`evt_${requestId.substring(0, 8)}`) must be rejected. The full `req.id` must be propagated to preserve end-to-end tracing in Winston and FastAPI logs.

### Question 4: Redis Telemetry Lookup Failures & Time Budgets
- **Problem**: The PDF sample code executes `await redisService.getRequestRate(clientIp)` and `await redisService.getFailedLoginCount(clientIp)` synchronously in middleware without error boundaries or timeouts.
- **Architectural Policy**:
  - Redis lookups must never block the HTTP request pipeline.
  - All Redis telemetry reads must be wrapped in a strict timeout budget (e.g. `25ms`).
  - If Redis is disconnected, degraded, or exceeds the 25ms budget, the lookup must catch the exception, log a debug warning, and default to `request_rate: null` and `failed_login_count: null`. The request must proceed without failing.

### Question 5: Scope of Fail-Open Policy
- **Problem**: If the system fails open, what constitutes the boundary?
- **Architectural Policy**:
  - **Fail-Open applies strictly to the ML prediction step**, NOT to the core backend authentication, RBAC, or database persistence logic.
  - If `mlService.predict()` times out (500ms) or returns 503, the request continues downstream to route controllers.
  - However, if the downstream route handler requires authentication (e.g. `auth.middleware.ts`) and the user presents an invalid JWT, the request must fail with 401 Unauthorized. Fail-open in ML must never bypass RBAC or data validation.

### Question 6: Preventing IDS Node Impersonation via Untrusted `node_id`
- **Problem**: The PDF request payload contains `"node_id": "edge_client_01"`. If accepted from client JSON without verification, an attacker can spoof any sensor on the network.
- **Architectural Policy**:
  - The backend **must never trust client-supplied `node_id` in request bodies**.
  - For traffic originating from edge IDS nodes, `node_id` must be extracted from the verified X.509 client certificate (e.g. Certificate Subject Common Name `CN` or verified thumbprint) established during mTLS termination (ADR-008).
  - For central ingress inspection middleware, `node_id` represents the central ingress gateway itself (e.g. `central_ingress_01`), not an arbitrary client header.

### Question 7: Safe Retry Policies for Prediction vs. Explanation
- **Problem**: Uncontrolled retries on real-time traffic cause latency amplification.
- **Architectural Policy**:
  - **Real-Time Prediction (`POST /api/v1/predictions`)**: **Zero retries (0 retries)**. Because this is on the critical HTTP ingress path with a 500ms timeout, attempting a retry would push latency to 1000ms+, degrading user experience. Upon failure/timeout, fail open immediately.
  - **Threat Explanation (`POST /api/v1/ai/explanations`)**: **3 retries with exponential backoff** (e.g. 2s, 4s, 8s). Because this executes asynchronously inside a BullMQ worker process, retries do not degrade user latency.
  - **Log Summarization (`POST /api/v1/ai/summaries`)**: **1 retry** after 2 seconds before returning a structured 504 error to the admin dashboard.

### Question 8: Handling Duplicate Events & Duplicate Queue Jobs
- **Problem**: Network retries or rapid telemetry resubmission can produce duplicate BullMQ jobs and redundant LLM billing.
- **Architectural Policy**:
  - **Deterministic Job IDs**: When enqueuing explanation jobs to BullMQ, set `jobId: event_id`. BullMQ will deduplicate jobs with identical IDs within the queue window.
  - **Redis Cache Utilization**: The Python service caches explanations in Upstash Redis for 24 hours keyed by prediction features. Even if duplicate jobs execute, the second job hits the 24h cache.

### Question 9: Handling 422, 503, Malformed Data, & Unexpected Prediction Classes
- **Problem**: The ML service may return schema errors (422), pipeline failures (503), or non-standard attack strings.
- **Architectural Policy**:
  - **422 Unprocessable Entity**: Indicates a schema mismatch between Node.js and FastAPI. The backend must catch 422, log the `error.details` with high severity, and fail open.
  - **503 Service Unavailable**: Indicates the model is unloading or uninitialized. Fail open and increment an internal circuit breaker counter.
  - **Unexpected Prediction Classes**: The backend must validate the response via Zod. If `prediction` is not in `["Normal", "SQL Injection", "XSS", "Brute Force", "Other/Anomaly"]`, the backend must treat it safely as `"Other/Anomaly"` and log a contract deviation warning.

### Question 10: Operational & Security Risks of Blocking Mode (`IDS_BLOCK_MODE="true"`)
- **Problem**: The PDF sample code blocks traffic with HTTP 403 when `confidence >= 0.85` if `IDS_BLOCK_MODE === "true"`.
- **Architectural Risks**:
  1. **False-Positive Denial of Service**: A legitimate administrator submitting SQL-like queries (e.g. database maintenance, regex search) could be blocked from managing the system.
  2. **Asymmetric Ingress Latency**: Every legitimate request incurs 500ms of latency before reaching business logic.
  3. **Bypass via ML Degradation**: If an attacker floods the ML service with random requests, the ML service times out, triggers fail-open, and allows malicious payloads through uninspected.
- **Recommendation**: In early production, `IDS_BLOCK_MODE` must default to `"false"` (passive monitoring / alerting mode). Blocking mode must only be enabled after extensive baseline tuning and false-positive calibration.

### Question 11: Timeout Budget: 500ms Service Timeout vs. Complete Request Budget
- **Problem**: The PDF specifies `timeout: 500ms` for Axios. However, total ingress processing includes Redis lookups, body parsing, TLS handshake, and downstream routing.
- **Architectural Policy**:
  - The `500ms` is strictly an **outbound HTTP client timeout** (`AxiosRequestConfig.timeout = 500`).
  - Total ingress budget must be capped: Redis lookup (25ms max) + ML call (500ms max) + overhead = ~550ms maximum latency overhead. If total ingress overhead exceeds 600ms, the middleware must abort ML inspection and pass the request downstream.

### Question 12: Scope Prioritization: Immediate Integration vs. Future Work
- **Immediate Integration Candidates**:
  1. `GET /api/v1/health/ready` (Integrated into `/health/ready` or dedicated ML readiness probe).
  2. `src/services/ml.service.ts` client wrapper with Zod response parsing, Axios timeouts, and log redaction.
- **Milestone 4 Integration**:
  3. `POST /api/v1/predictions` (Telemetry evaluation on attack ingestion).
- **Milestone 5 Integration**:
  4. `POST /api/v1/ai/explanations` (Asynchronous BullMQ worker for security alerts).
  5. `POST /api/v1/ai/summaries` (Admin dashboard log intelligence).
- **Milestone 6 Integration**:
  6. Federated learning round management endpoints (`/api/v1/federated/rounds/*`).

---

## 4. Contract Discrepancies & Code Template Flaws

The PDF sample code (Pages 10–14) contains several bugs, anti-patterns, and architectural violations that **must not be copied into production**:

| Item | PDF Sample Code Pattern | Architectural Violation / Bug | Production Requirement |
| :--- | :--- | :--- | :--- |
| **Password Leakage** | `JSON.stringify(context.body)` sent directly to Render | Critical security vulnerability: leaks plaintext passwords and auth payloads to external service. | Implement recursive body scrubbing to redact `password`, `token`, `secret`. |
| **Correlation ID Truncation** | Creates new `uuidv4()` and slices to 8 chars: `evt_${requestId.substring(0, 8)}` | Breaks distributed tracing: drops existing `req.id` from `requestLog.middleware.ts` and increases collision risk. | Re-use existing `req.id` as `X-Request-ID` and generate full UUID for `event_id`. |
| **Node Spoofing** | Untrusted `node_id: "edge_client_01"` in JSON | Client can impersonate any edge node. | Derive `node_id` from mTLS client certificate; do not accept unverified JSON field. |
| **Unhandled Redis Errors** | `await redisService.getRequestRate(...)` in middleware | Unhandled Redis failure causes 500 crashes on incoming traffic. | Wrap in try/catch with tight timeout (`25ms`) and default to `null`. |
| **Console Logging** | Uses `console.warn(...)` and `console.error(...)` | Violates project logging standard; bypasses Winston sanitization filters. | Use centralized Winston `logger.warn` and `logger.error` with metadata redaction. |
| **UUID Library Missing** | `import { v4 as uuidv4 } from "uuid";` | `uuid` is not in `package.json` dependencies. | Use Node.js native `node:crypto.randomUUID()`. Zero added dependencies. |
| **Module Import Paths** | Relative imports without `.js` extension (e.g. `from "./ml.service"`) | Breaks NodeNext ESM compilation. | Use exact `.js` ESM relative imports: `from './ml.service.js'`. |

---

## 5. Proposed Implementation Phases

```mermaid
flowchart TD
    subgraph Phase1["Phase 1: Foundation Client (Target: Milestone 3.2 / 4.0)"]
        P1A["Define Zod Schemas for ML Contract in src/services/ml.types.ts"]
        P1B["Implement src/services/ml.service.ts with Axios & Fail-Open"]
        P1C["Update src/configs/env.config.ts for ML_SERVICE_TIMEOUT_MS & ML_INTERNAL_API_KEY"]
        P1D["Unit Tests with Mocked Axios (Contract Verification)"]
    end

    subgraph Phase2["Phase 2: Ingress & Telemetry Ingestion (Target: Milestone 4.0)"]
        P2A["Implement Body Sanitizer to Strip Passwords/Secrets"]
        P2B["Integrate Predict Call in Attack Ingestion Pipeline"]
        P2C["Safe Redis Telemetry Lookup with 25ms Timeout Budget"]
    end

    subgraph Phase3["Phase 3: Asynchronous AI Explanations (Target: Milestone 5.0)"]
        P3A["Configure BullMQ alert.queue.ts with Deterministic Job IDs"]
        P3B["Implement alert.processor.ts Calling /api/v1/ai/explanations"]
        P3C["Socket.IO Alert Broadcast with Enriched AI Recommendations"]
    end

    subgraph Phase4["Phase 4: Federated Learning Orchestration (Target: Milestone 6.0)"]
        P4A["Implement Federated Round Controller & Model Checkpoint Service"]
        P4B["Integrate /api/v1/federated/rounds API Calls"]
    end

    Phase1 --> Phase2
    Phase2 --> Phase3
    Phase3 --> Phase4
```

---

## 6. Required Environment Variables

When implementation begins, `backend/src/configs/env.config.ts` and `backend/.env.example` must be updated to validate the following configuration:

```env
# ==============================================================================
# Python AI Intelligence Service Configuration
# ==============================================================================
ML_SERVICE_URL=https://fids-ml-service.onrender.com
ML_SERVICE_TIMEOUT_MS=500
ML_INTERNAL_API_KEY=
IDS_BLOCK_MODE=false
```

### Zod Validation Specifications:
- `ML_SERVICE_URL`: Valid URL string, defaulting to `http://localhost:8000`.
- `ML_SERVICE_TIMEOUT_MS`: Positive integer, default `500`, minimum `100`, maximum `5000`.
- `ML_INTERNAL_API_KEY`: Optional string for local development; required in production.
- `IDS_BLOCK_MODE`: Boolean-like string (`'true'` / `'false'`), defaulting to `false`.

---

## 7. Open Questions for the AI Pipeline Owner

The following questions require clarification and sign-off from the AI Service Owner:

1. **Password Exposure in Request Body**: Does the ML URL/payload inspection model require the raw `request.body` of login attempts (`username`/`password`), or does it only inspect URLs, headers, and non-auth bodies? Can the model operate effectively if `password` fields are scrubbed to `[REDACTED]`?
2. **Cold-Start Latency on Render**: The live service is hosted on Render free/starter tier (`https://fids-ml-service.onrender.com`). Render spin-up cold starts can take 30–60 seconds. On cold start, every synchronous prediction will hit the 500ms timeout and fail open. Will a dedicated persistent instance be deployed for production?
3. **Payload Size Limit on Prediction Endpoint**: What is the maximum HTTP body size accepted by `/api/v1/predictions` before returning HTTP 413 or 422?
4. **Federated Parameter Weights Encoding**: In `/api/v1/federated/rounds/{round_id}/updates`, parameters are represented as `{ "coef": [[...]], "intercept": [...] }`. What are the expected matrix dimensions, precision, and serialization constraints for deep neural network weights when upgrading from logistic regression?

---

## 8. Material Decisions Requiring User Approval Prior to Implementation

Before implementing any code for this integration, explicit user approval is required on:

1. **ADR-015: Synchronous Ingress Inspection vs. Asynchronous Attack Evaluation**:
   - *Option A*: Intercept all inbound HTTP traffic on the Express gateway and call `/api/v1/predictions` synchronously (adds 50-500ms latency per request; risks false-positive lockout).
   - *Option B (Recommended)*: Reserve synchronous inspection for public perimeter routes only, while routing edge node telemetry through asynchronous attack queues (`POST /api/v1/attacks` -> BullMQ -> ML).
2. **ADR-016: Deep Request-Body Redaction Policy**:
   - Approve the mandatory scrubbing of sensitive fields (`password`, `token`, `secret`, `cookie`) before outbound transmission to the ML service.
3. **Blocking Mode Policy (`IDS_BLOCK_MODE`)**:
   - Approve setting `IDS_BLOCK_MODE=false` (passive monitoring and alerting mode) until false-positive thresholds have been calibrated in staging.

