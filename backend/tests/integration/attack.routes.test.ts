import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/app.js';
import { User } from '../../src/modules/auth/auth.model.js';
import { Node } from '../../src/modules/node/node.model.js';
import { Attack } from '../../src/modules/attack/attack.model.js';
import { OutboxEvent } from '../../src/modules/attack/outbox.model.js';
import { AuditLog } from '../../src/modules/audit/audit.model.js';
import { UserRole } from '../../src/constants/role.constants.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import {
  AttackType,
  AttackSeverity,
  AttackInvestigationStatus,
} from '../../src/constants/attack.constants.js';
import { signAccessToken } from '../../src/utils/generateToken.js';
import * as dbConfig from '../../src/configs/db.config.js';
import * as redisConfig from '../../src/configs/redis.config.js';
import * as rateLimitMiddleware from '../../src/middlewares/rateLimit.middleware.js';
import { envConfig } from '../../src/configs/env.config.js';

describe('Attack Routes Integration (attack.routes.ts)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const analystId = new mongoose.Types.ObjectId().toString();
  const testFingerprint = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  const testNodeId = 'sensor-node-alpha';

  let adminToken: string;
  let analystToken: string;
  let testNodeObjectId: mongoose.Types.ObjectId;

  const app = createApp({
    checkMongoHealth: async () => ({
      status: 'up',
      connected: true,
      readyState: 1,
      supportsTransactions: true,
    }),
    checkRedisHealth: async () => ({
      status: 'up',
      connected: true,
    }),
  });

  beforeAll(async () => {
    // Generate valid JWT tokens for human users
    adminToken = signAccessToken({
      userId: adminId,
      role: UserRole.SECURITY_ADMIN,
    });

    analystToken = signAccessToken({
      userId: analystId,
      role: UserRole.SECURITY_ANALYST,
    });
  });

  beforeEach(async () => {
    jest.restoreAllMocks();
    rateLimitMiddleware.resetLocalRateLimiterState();
    dbConfig.resetTransactionSupportCache();

    // Mock probeTransactionSupport to true for integration route tests
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);

    // Mock User lookups for human auth middleware
    jest.spyOn(User, 'findById').mockImplementation((id: any) => {
      const idStr = String(id);
      if (idStr === adminId) {
        return {
          _id: new mongoose.Types.ObjectId(adminId),
          id: adminId,
          email: 'admin@fids.internal',
          role: UserRole.SECURITY_ADMIN,
          isActive: true,
        } as any;
      }
      if (idStr === analystId) {
        return {
          _id: new mongoose.Types.ObjectId(analystId),
          id: analystId,
          email: 'analyst@fids.internal',
          role: UserRole.SECURITY_ANALYST,
          isActive: true,
        } as any;
      }
      return null as any;
    });

    // Mock Redis client for rate limiting middleware
    const mockRedisClient = {
      eval: jest.fn().mockResolvedValue([1, 99, 0]),
    };
    jest.spyOn(redisConfig, 'getRedisClient').mockReturnValue(mockRedisClient as any);

    // Mock Node lookup for mTLS middleware
    testNodeObjectId = new mongoose.Types.ObjectId();
    const mockNodeRecord = {
      _id: testNodeObjectId,
      nodeId: testNodeId,
      hostname: 'sensor-01.fids.internal',
      ipAddress: '192.168.1.100',
      certFingerprint: testFingerprint,
      lifecycleStatus: NodeLifecycleStatus.ACTIVE,
      connectivityStatus: NodeConnectivityStatus.ONLINE,
    };

    jest.spyOn(Node, 'findOne').mockImplementation((query: any) => {
      if (query?.certFingerprint === testFingerprint) {
        return Promise.resolve(mockNodeRecord) as any;
      }
      return Promise.resolve(null) as any;
    });
  });

  describe('Machine Attack Ingestion Boundary (POST /api/v1/attacks)', () => {
    const validPayload = {
      eventId: 'evt_int_test_001',
      attackType: AttackType.SQL_INJECTION,
      severity: AttackSeverity.HIGH,
      confidence: 0.985,
      modelVersion: 'logistic_regression_v1.0.0',
      sourceIp: '192.168.1.105',
      destinationIp: '10.0.0.10',
      destinationPort: 443,
      protocol: 'TCP',
      detectedAt: '2026-10-29T20:30:00.000Z',
      payloadSummary: {
        uri: '/api/users/login?redirect=admin',
        method: 'POST',
        matchedRule: 'SQLI_UNION',
        entropy: 4.5,
      },
      flowMetrics: {
        flowDurationMs: 120,
        packetCount: 15,
        byteCount: 2048,
        packetDropRatio: 0.0,
      },
    };

    it('successfully ingests attack telemetry from an authenticated edge sensor (201 Created)', async () => {
      const mockAttackDoc = {
        _id: new mongoose.Types.ObjectId(),
        eventId: validPayload.eventId,
        nodeId: testNodeId,
        attackType: validPayload.attackType,
        severity: validPayload.severity,
        confidence: validPayload.confidence,
        modelVersion: validPayload.modelVersion,
        sourceIp: validPayload.sourceIp,
        investigationStatus: AttackInvestigationStatus.DETECTED,
        detectedAt: new Date(validPayload.detectedAt),
        createdAt: new Date(),
        toObject: () => mockAttackDoc,
      };

      jest.spyOn(Attack, 'findOne').mockReturnValue({
        lean: jest.fn().mockResolvedValue(null),
        session: jest.fn().mockResolvedValue(null),
      } as any);

      jest.spyOn(Attack, 'create').mockResolvedValue([mockAttackDoc] as any);
      jest.spyOn(OutboxEvent, 'create').mockResolvedValue([
        { _id: new mongoose.Types.ObjectId(), eventId: validPayload.eventId },
      ] as any);

      const mockSession = {
        withTransaction: jest.fn().mockImplementation(async (cb) => {
          await cb();
        }),
        endSession: jest.fn().mockResolvedValue(undefined),
      };
      jest.spyOn(mongoose, 'startSession').mockResolvedValue(mockSession as any);

      const res = await request(app)
        .post('/api/v1/attacks')
        .set('Host', 'nodes.fids.internal')
        .set('X-SSL-Client-Verify', 'SUCCESS')
        .set('X-SSL-Client-SHA256', testFingerprint)
        .send(validPayload);

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.data.nodeId).toBe(testNodeId);
      expect(res.body.data.eventId).toBe(validPayload.eventId);
      expect(res.body.data.investigationStatus).toBe(AttackInvestigationStatus.DETECTED);
      expect(res.headers['x-ratelimit-limit']).toBeDefined();
    });

    it('returns HTTP 200 with isDuplicate on idempotent re-submission of the same event', async () => {
      const existingAttack = {
        _id: new mongoose.Types.ObjectId(),
        eventId: validPayload.eventId,
        nodeId: testNodeId,
        attackType: validPayload.attackType,
        severity: validPayload.severity,
        confidence: validPayload.confidence,
        modelVersion: validPayload.modelVersion,
        sourceIp: validPayload.sourceIp,
        investigationStatus: AttackInvestigationStatus.DETECTED,
        detectedAt: new Date(validPayload.detectedAt),
        createdAt: new Date(),
      };

      jest.spyOn(Attack, 'findOne').mockReturnValue({
        lean: jest.fn().mockResolvedValue(existingAttack),
      } as any);

      const res = await request(app)
        .post('/api/v1/attacks')
        .set('Host', 'nodes.fids.internal')
        .set('X-SSL-Client-Verify', 'SUCCESS')
        .set('X-SSL-Client-SHA256', testFingerprint)
        .send(validPayload);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.message).toContain('idempotent duplicate');
      expect(res.body.data.eventId).toBe(validPayload.eventId);
    });

    it('rejects duplicate eventId when associated with conflicting attackType payload (409 Conflict)', async () => {
      const existingAttack = {
        _id: new mongoose.Types.ObjectId(),
        eventId: validPayload.eventId,
        nodeId: testNodeId,
        attackType: AttackType.BRUTE_FORCE, // Conflict
        sourceIp: validPayload.sourceIp,
      };

      jest.spyOn(Attack, 'findOne').mockReturnValue({
        lean: jest.fn().mockResolvedValue(existingAttack),
      } as any);

      const res = await request(app)
        .post('/api/v1/attacks')
        .set('Host', 'nodes.fids.internal')
        .set('X-SSL-Client-Verify', 'SUCCESS')
        .set('X-SSL-Client-SHA256', testFingerprint)
        .send(validPayload);

      expect(res.status).toBe(409);
      expect(res.body.success).toBe(false);
      expect(res.body.details).toBe('EVENT_ID_CONFLICT');
    });

    it('rejects request with HTTP 403 when body nodeId does not match authenticated mTLS identity', async () => {
      const res = await request(app)
        .post('/api/v1/attacks')
        .set('Host', 'nodes.fids.internal')
        .set('X-SSL-Client-Verify', 'SUCCESS')
        .set('X-SSL-Client-SHA256', testFingerprint)
        .send({ ...validPayload, nodeId: 'spoofed-attacker-node' });

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toContain('does not match authenticated certificate identity');
    });

    it('rejects request with HTTP 401 when mTLS client headers are missing', async () => {
      const res = await request(app)
        .post('/api/v1/attacks')
        .set('Host', 'nodes.fids.internal')
        .send(validPayload);

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('rejects request with HTTP 401 when mTLS client verification failed', async () => {
      const res = await request(app)
        .post('/api/v1/attacks')
        .set('Host', 'nodes.fids.internal')
        .set('X-SSL-Client-Verify', 'FAILED: certificate expired')
        .set('X-SSL-Client-SHA256', testFingerprint)
        .send(validPayload);

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('enforces rate limiting and returns HTTP 429 when quota is exceeded', async () => {
      const mockExhaustedRedis = {
        eval: jest.fn().mockResolvedValue([0, 0, 8]), // quota exhausted, retry-after 8s
      };
      jest.spyOn(redisConfig, 'getRedisClient').mockReturnValue(mockExhaustedRedis as any);

      const resBlocked = await request(app)
        .post('/api/v1/attacks')
        .set('Host', 'nodes.fids.internal')
        .set('X-SSL-Client-Verify', 'SUCCESS')
        .set('X-SSL-Client-SHA256', testFingerprint)
        .send({ ...validPayload, eventId: 'evt_rl_02' });

      expect(resBlocked.status).toBe(429);
      expect(resBlocked.headers['retry-after']).toBe('8');
      expect(resBlocked.body.details.code).toBe('RATE_LIMIT_EXCEEDED');
      expect(resBlocked.body.details.retryAfter).toBe(8);
    });
  });

  describe('Human Attack Management Boundary (GET & PATCH /api/v1/attacks)', () => {
    it('allows Security Analyst to list attacks with query filters and pagination (200 OK)', async () => {
      const mockItems = [
        {
          _id: new mongoose.Types.ObjectId(),
          eventId: 'evt_list_01',
          nodeId: testNodeId,
          attackType: AttackType.SQL_INJECTION,
          severity: AttackSeverity.HIGH,
          confidence: 0.98,
          detectedAt: new Date(),
          investigationStatus: AttackInvestigationStatus.DETECTED,
        },
      ];

      jest.spyOn(Attack, 'find').mockReturnValue({
        sort: jest.fn().mockReturnThis(),
        limit: jest.fn().mockReturnThis(),
        lean: jest.fn().mockResolvedValue(mockItems),
      } as any);

      const res = await request(app)
        .get('/api/v1/attacks')
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${analystToken}`)
        .query({
          attackType: AttackType.SQL_INJECTION,
          severity: AttackSeverity.HIGH,
          limit: 10,
        });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.items.length).toBe(1);
      expect(res.body.data.hasMore).toBe(false);
    });

    it('allows Security Admin to retrieve a single attack record by ID (200 OK)', async () => {
      const validId = new mongoose.Types.ObjectId().toString();
      const mockAttack = {
        _id: validId,
        eventId: 'evt_get_01',
        nodeId: testNodeId,
        attackType: AttackType.BRUTE_FORCE,
        severity: AttackSeverity.CRITICAL,
        detectedAt: new Date(),
      };

      jest.spyOn(Attack, 'findById').mockReturnValue({
        lean: jest.fn().mockResolvedValue(mockAttack),
      } as any);

      const res = await request(app)
        .get(`/api/v1/attacks/${validId}`)
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.eventId).toBe('evt_get_01');
    });

    it('rejects human queries without Authorization header (401 Unauthorized)', async () => {
      const res = await request(app)
        .get('/api/v1/attacks')
        .set('Host', 'admin.fids.internal');

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('rejects query with invalid date range where startDate > endDate (400 Bad Request)', async () => {
      const res = await request(app)
        .get('/api/v1/attacks')
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${analystToken}`)
        .query({
          startDate: '2026-10-30T00:00:00.000Z',
          endDate: '2026-10-01T00:00:00.000Z',
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('allows Security Analyst to update investigation status with valid transition and reason', async () => {
      const attackId = new mongoose.Types.ObjectId().toString();

      const mockAttackDoc = {
        _id: new mongoose.Types.ObjectId(attackId),
        investigationStatus: AttackInvestigationStatus.DETECTED,
        save: jest.fn().mockResolvedValue(true),
        toObject: () => ({
          _id: attackId,
          investigationStatus: AttackInvestigationStatus.INVESTIGATING,
        }),
      };

      jest.spyOn(Attack, 'findById').mockReturnValue({
        session: jest.fn().mockResolvedValue(mockAttackDoc),
      } as any);

      const auditSpy = jest.spyOn(AuditLog, 'create').mockResolvedValue([
        { _id: new mongoose.Types.ObjectId() },
      ] as any);

      const mockSession = {
        withTransaction: jest.fn().mockImplementation(async (cb) => {
          await cb();
        }),
        endSession: jest.fn().mockResolvedValue(undefined),
      };
      jest.spyOn(mongoose, 'startSession').mockResolvedValue(mockSession as any);

      const res = await request(app)
        .patch(`/api/v1/attacks/${attackId}/investigation`)
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${analystToken}`)
        .send({
          status: AttackInvestigationStatus.INVESTIGATING,
          reason: 'Beginning forensic analysis of ingress attack payload.',
          notes: 'Flagged for IP blacklist verification.',
        });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.investigationStatus).toBe(AttackInvestigationStatus.INVESTIGATING);
      expect(auditSpy).toHaveBeenCalled();
    });

    it('rejects invalid investigation transition from DETECTED directly to CLOSED (400 Bad Request)', async () => {
      const attackId = new mongoose.Types.ObjectId().toString();

      const mockAttackDoc = {
        _id: new mongoose.Types.ObjectId(attackId),
        investigationStatus: AttackInvestigationStatus.DETECTED,
      };

      jest.spyOn(Attack, 'findById').mockReturnValue({
        session: jest.fn().mockResolvedValue(mockAttackDoc),
      } as any);

      const mockSession = {
        withTransaction: jest.fn().mockImplementation(async (cb) => {
          await cb();
        }),
        endSession: jest.fn().mockResolvedValue(undefined),
      };
      jest.spyOn(mongoose, 'startSession').mockResolvedValue(mockSession as any);

      const res = await request(app)
        .patch(`/api/v1/attacks/${attackId}/investigation`)
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${analystToken}`)
        .send({
          status: AttackInvestigationStatus.CLOSED,
          reason: 'Skipping investigation straight to closure.',
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.details).toBe('INVALID_STATUS_TRANSITION');
    });

    it('rejects investigation update with reason shorter than 5 characters (400 Bad Request)', async () => {
      const attackId = new mongoose.Types.ObjectId().toString();

      const res = await request(app)
        .patch(`/api/v1/attacks/${attackId}/investigation`)
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${analystToken}`)
        .send({
          status: AttackInvestigationStatus.INVESTIGATING,
          reason: 'done', // Less than 5 characters
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });
  });

  describe('Dead-Letter Outbox Retry Endpoint (POST /api/v1/attacks/outbox/dead-letter/:id/retry)', () => {
    const outboxId = new mongoose.Types.ObjectId().toString();

    it('rejects unauthenticated request (401 Unauthorized)', async () => {
      const res = await request(app)
        .post(`/api/v1/attacks/outbox/dead-letter/${outboxId}/retry`)
        .set('Host', 'admin.fids.internal');

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('rejects SECURITY_ANALYST role (403 Forbidden — Security Admin required)', async () => {
      const res = await request(app)
        .post(`/api/v1/attacks/outbox/dead-letter/${outboxId}/retry`)
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${analystToken}`);

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
    });

    it('fails closed with 404 when unapproved Host header is used with ENFORCE_HOST_SEPARATION', async () => {
      const originalSeparation = envConfig.ENFORCE_HOST_SEPARATION;
      (envConfig as any).ENFORCE_HOST_SEPARATION = true;

      try {
        const res = await request(app)
          .post(`/api/v1/attacks/outbox/dead-letter/${outboxId}/retry`)
          .set('Host', 'unauthorized.external.com')
          .set('Authorization', `Bearer ${adminToken}`);

        expect(res.status).toBe(404);
        expect(res.body.message).toBe('Endpoint not found');
      } finally {
        (envConfig as any).ENFORCE_HOST_SEPARATION = originalSeparation;
      }
    });

    it('rejects invalid ObjectId route parameter (400 Bad Request)', async () => {
      const res = await request(app)
        .post('/api/v1/attacks/outbox/dead-letter/not-a-valid-hex-id/retry')
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('successfully resets DEAD_LETTER event to PENDING when requested by SECURITY_ADMIN (200 OK)', async () => {
      const mockOutboxDoc = {
        _id: new mongoose.Types.ObjectId(outboxId),
        eventId: 'evt_dlq_test_100',
        status: 'DEAD_LETTER',
        retryCount: 5,
        lastError: 'Fatal connection failure',
        nextRetryAt: new Date(),
        save: jest.fn().mockResolvedValue(undefined),
      };

      jest.spyOn(OutboxEvent, 'findById').mockImplementation((id: any) => {
        return {
          session: jest.fn().mockResolvedValue(mockOutboxDoc),
          ...mockOutboxDoc,
        } as any;
      });

      const auditSpy = jest.spyOn(AuditLog, 'create').mockResolvedValue([
        {
          _id: new mongoose.Types.ObjectId(),
          action: 'DLQ_RETRIED',
        },
      ] as any);

      const mockSession = {
        withTransaction: jest.fn().mockImplementation(async (cb) => {
          await cb();
        }),
        endSession: jest.fn().mockResolvedValue(undefined),
      };
      jest.spyOn(mongoose, 'startSession').mockResolvedValue(mockSession as any);

      const res = await request(app)
        .post(`/api/v1/attacks/outbox/dead-letter/${outboxId}/retry`)
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.message).toBe('Dead-letter outbox event reset for retry');
      expect(auditSpy).toHaveBeenCalled();
    });

    it('rejects retry when event is not in DEAD_LETTER status (400 Bad Request)', async () => {
      const mockOutboxDoc = {
        _id: new mongoose.Types.ObjectId(outboxId),
        eventId: 'evt_dlq_test_101',
        status: 'PROCESSED',
      };

      jest.spyOn(OutboxEvent, 'findById').mockResolvedValue(mockOutboxDoc as any);

      const res = await request(app)
        .post(`/api/v1/attacks/outbox/dead-letter/${outboxId}/retry`)
        .set('Host', 'admin.fids.internal')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.details).toBe('INVALID_STATUS');
    });
  });
});
