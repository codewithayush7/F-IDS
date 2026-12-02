# F-IDS Architecture: System Overview

## 1. Executive Summary & Purpose

The **Federated Intrusion Detection System (F-IDS)** is a distributed cyber-defense platform designed to detect network-level intrusions across disparate infrastructure nodes without centralizing raw network telemetry. F-IDS utilizes **Federated Learning (FL)** to collaboratively train anomaly detection models across edge intrusion detection systems (IDS nodes) while preserving data privacy and minimizing telemetry bandwidth.

The central F-IDS backend acts as the authoritative orchestration hub, providing:
1. **Administrative & Analyst API**: Human RBAC management, node telemetry monitoring, and alert dispatch.
2. **Node Management & Telemetry Ingestion (Planned)**: Secure enrollment, health monitoring, and attack report ingestion from edge IDS nodes.
3. **Queueing & Event Orchestration (Planned)**: Asynchronous alert processing, notification routing, and federated learning coordination using Redis and BullMQ.
4. **Integration with Python AI Service (Planned)**: Interface with an external Python ML service responsible for federated aggregation (FedAvg), global model versioning, and drift detection.

---

## 2. System Boundaries & Component Taxonomy

F-IDS is divided into distinct infrastructure and security tiers with strict host-level segregation:

```mermaid
flowchart TB
    subgraph EdgeTier["Edge Sensor Tier (Network Perimeters)"]
        IDS1["Edge IDS Node Alpha<br/>(Local Sniffing & Local Inference)"]
        IDS2["Edge IDS Node Beta<br/>(Local Sniffing & Local Inference)"]
    end

    subgraph IngressGateway["Perimeter Ingress Gateway (Nginx)"]
        HumanHost["Human API Host (api.fids.internal)<br/>Terminates HTTPS, No mTLS"]
        NodeHost["Node API Host (nodes.fids.internal)<br/>Terminates mTLS with Internal CA"]
    end

    subgraph PKITier["PKI Infrastructure (Separate Service)"]
        PrivateCA["Private CA Service<br/>(Signs CSRs with One-Time Tokens)"]
    end

    subgraph CentralBackendTier["Central Platform Tier (Node.js / Express Monolith)"]
        API["Express API Server<br/>(Internal Controlled Proxy Path)"]
        Worker["BullMQ Worker Process<br/>(Background Async Jobs)"]
    end

    subgraph DataTier["Data & Cache Tier"]
        Mongo[("MongoDB Atlas / Local<br/>(Operational Persistence)")]
        Redis[("Redis / Upstash<br/>(Queue Broker & Cache)")]
    end

    subgraph MLTier["AI / Machine Learning Tier (Python FastAPI)"]
        MLService["Python ML Service<br/>(FedAvg, Global Aggregation, Drift)"]
    end

    subgraph ClientTier["Human Interface Tier"]
        Dashboard["Security Analyst & Admin UI<br/>(React / Vite Web Dashboard)"]
    end

    Dashboard -->|"HTTPS (JWT Cookie + Bearer)"| HumanHost
    HumanHost -->|"Internal Proxy Path"| API

    IDS1 -->|"CSR + One-Time Token"| PrivateCA
    IDS1 -->|"mTLS (X.509 Client Cert)"| NodeHost
    IDS2 -->|"mTLS (X.509 Client Cert)"| NodeHost
    NodeHost -->|"Internal Proxy Path + Verified Headers"| API

    API --> Mongo
    API --> Redis
    Worker --> Redis
    Worker --> Mongo
    API -. "HTTP / REST (Internal VPC)" .-> MLService
    Worker -. "HTTP / REST (Internal VPC)" .-> MLService
```

---

## 3. Separation of Concerns: Backend vs. AI Service

A core architectural principle of F-IDS is the strict division of responsibility between the central Node.js backend and the Python ML service.

| Capability / Concern | Central Backend (Node.js / TypeScript) | AI Pipeline (Python Service) | Rationale |
| :--- | :---: | :---: | :--- |
| **Human Authentication & RBAC** | **Authoritative Owner** | Not Involved | Centralized security policy, JWT validation, and session lifecycle. |
| **User & Tenant Management** | **Authoritative Owner** | Not Involved | Relational operational data in MongoDB. |
| **Node Enrollment & Identity** | **Authoritative Owner** | Not Involved | mTLS certificate verification and node lifecycle tracking. |
| **Telemetry Ingestion & Storage** | **Authoritative Owner** | Not Involved | Validates, normalizes, and persists attack logs and node metrics. |
| **Alert Routing & WebSockets** | **Authoritative Owner** | Not Involved | Low-latency event dispatch to connected human clients. |
| **Asynchronous Job Queuing** | **Authoritative Owner** (BullMQ) | Not Involved | Reliable retry loops, backoff, and dead-letter queues. |
| **Local Model Training** | Explicitly Prohibited | Edge IDS Nodes | Edge training preserves packet privacy and minimizes ingress load. |
| **Federated Aggregation (FedAvg)**| Explicitly Prohibited | **Authoritative Owner** | Heavy numeric/tensor operations belong in Python (PyTorch/TensorFlow). |
| **Model Weight Evaluation & Drift**| Explicitly Prohibited | **Authoritative Owner** | Statistical drift calculation and global model checkpointing. |
| **Inference on Raw Flows** | Explicitly Prohibited | Edge IDS Nodes | Low-latency edge filtering; backend does not parse raw PCAP. |

> [!IMPORTANT]
> **Non-Negotiable Backend Boundary**: The Node.js backend **never** performs ML model training, tensor transformations, local gradient calculation, or FedAvg aggregation. The backend only manages model metadata, dispatches training round triggers, and serves compiled model artifacts to nodes.

---

## 4. Module Taxonomy & Dependency Structure

The backend is built as a **modular monolith** within `backend/src/`. Modules are feature-sliced, isolating their controllers, services, models, routes, and validation schemas.

```mermaid
flowchart TD
    subgraph Infrastructure["Infrastructure & Cross-Cutting"]
        Config["src/configs/<br/>env, db, redis"]
        Utils["src/utils/<br/>logger, apiError, apiResponse, generateToken"]
        Middlewares["src/middlewares/<br/>requestLog, error, validate, auth, role"]
        Constants["src/constants/<br/>role.constants, attack.constants"]
    end

    subgraph ImplementedModules["Implemented Modules (Milestones 1 – 2.6)"]
        AuthModule["src/modules/auth/<br/>User model, Session model, login, refresh, logout"]
        UserModule["src/modules/user/<br/>User CRUD, RBAC, self-lockout, last-admin guard"]
    end

    subgraph PlannedModules["Planned Modules (Milestone 3+)"]
        NodeModule["src/modules/node/<br/>Node registration, heartbeat, mTLS identity"]
        AttackModule["src/modules/attack/<br/>Attack ingestion, storage, outbox"]
        AlertModule["src/modules/alert/<br/>Alert generation, aggregation, notifications"]
        ModelModule["src/modules/model/<br/>Model metadata, federated round orchestration"]
        Workers["src/workers/<br/>BullMQ queue processors for alerts and model jobs"]
        Services["src/services/<br/>Socket.io, metrics, ML client"]
    end

    Config --> Utils
    Utils --> Middlewares
    Constants --> Middlewares
    Middlewares --> AuthModule
    Middlewares --> UserModule
    AuthModule --> UserModule
    Middlewares -.-> NodeModule
    Middlewares -.-> AttackModule
    Middlewares -.-> AlertModule
    Middlewares -.-> ModelModule
    Workers -.-> AlertModule
    Workers -.-> ModelModule
```

---

## 5. Implementation Status Matrix

| Module / Component | Implementation Status | Milestone | Verification Evidence |
| :--- | :---: | :---: | :--- |
| **Configuration & Env Validation** | **Implemented** | 1 | `src/configs/env.config.ts` (Zod), Unit tests |
| **MongoDB Connection & Health** | **Implemented** | 1 | `src/configs/db.config.ts`, Health integration tests |
| **Redis Connection & TLS** | **Implemented** | 1 | `src/configs/redis.config.ts`, Health integration tests |
| **Logging & Correlation IDs** | **Implemented** | 1 | `src/middlewares/requestLog.middleware.ts`, `logger.ts` |
| **Centralized Error Handling** | **Implemented** | 1 | `src/middlewares/error.middleware.ts`, `apiError.ts` |
| **User Persistence & Roles** | **Implemented** | 2.1 | `src/modules/auth/auth.model.ts`, `role.constants.ts` |
| **Password Hashing & JWT Utils** | **Implemented** | 2.2 | `password.util.ts` (bcrypt 12), `generateToken.ts` |
| **Session Model & Primitives** | **Implemented** | 2.3 | `session.model.ts`, `auth.service.ts` |
| **Login / Refresh / Logout APIs** | **Implemented** | 2.4 | `auth.controller.ts`, `auth.routes.ts`, atomic rotation |
| **Auth & RBAC Middlewares** | **Implemented** | 2.5 | `auth.middleware.ts`, `role.middleware.ts` |
| **User Management APIs** | **Implemented** | 2.6 | `src/modules/user/*` (CRUD, guards, session revocation) |
| **Node Management (mTLS)** | *Planned* | 3.1 | Empty placeholders in `src/modules/node/` |
| **Attack Telemetry Ingestion** | *Planned* | 4.x | Empty placeholders in `src/modules/attack/` |
| **Alert Processing & Queues** | *Planned* | 5.x | Empty placeholders in `src/modules/alert/`, `src/workers/` |
| **Model Metadata & FL Rounds** | *Planned* | 6.x | Empty placeholders in `src/modules/model/` |
| **Python ML Service Client** | *Planned* (Contract Reviewed) | 4.x / 6.x | `src/services/ml.service.ts`, `docs/implementation/AI_INTEGRATION_PLAN.md` |
| **Socket.IO Telemetry Stream** | *Planned* | 5.x | Empty placeholder `src/services/socket.service.ts` |

