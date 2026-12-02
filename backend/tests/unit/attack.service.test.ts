import mongoose from 'mongoose';
import {
  ingestAttackWithOutbox,
  listAttacksWithCursor,
  getAttackById,
  updateInvestigationStatus,
} from '../../src/modules/attack/attack.service.js';
import { Attack } from '../../src/modules/attack/attack.model.js';
import { OutboxEvent } from '../../src/modules/attack/outbox.model.js';
import { AuditLog } from '../../src/modules/audit/audit.model.js';
import * as dbConfig from '../../src/configs/db.config.js';
import {
  AttackType,
  AttackSeverity,
  AttackInvestigationStatus,
  OutboxStatus,
  OutboxEventType,
} from '../../src/constants/attack.constants.js';
import { ApiError } from '../../src/utils/apiError.js';
import { encodeCursor } from '../../src/modules/attack/attack.validator.js';

describe('Attack Service — Atomic Ingestion & Outbox (attack.service.ts)', () => {
  const sampleInput = {
    eventId: 'evt_sample_001',
    attackType: AttackType.SQL_INJECTION,
    severity: AttackSeverity.HIGH,
    confidence: 0.98,
    modelVersion: 'logistic_regression_v1.0.0',
    sourceIp: '192.168.1.100',
    destinationIp: '10.0.0.5',
    destinationPort: 443,
    protocol: 'TCP',
    detectedAt: '2026-10-29T20:00:00.000Z',
  };

  afterEach(() => {
    jest.restoreAllMocks();
    dbConfig.resetTransactionSupportCache();
  });

  it('should reject requests where client-supplied body nodeId does not match authenticated certificate nodeId', async () => {
    await expect(
      ingestAttackWithOutbox(
        { ...sampleInput, nodeId: 'spoofed-node-id' },
        'legitimate-node-id'
      )
    ).rejects.toThrow(ApiError);

    try {
      await ingestAttackWithOutbox(
        { ...sampleInput, nodeId: 'spoofed-node-id' },
        'legitimate-node-id'
      );
    } catch (err: unknown) {
      const apiErr = err as ApiError;
      expect(apiErr.statusCode).toBe(403);
      expect(apiErr.details).toBe('FORBIDDEN');
    }
  });

  it('must fail safely with HTTP 503 DB_TRANSACTIONS_UNAVAILABLE when database transactions are unsupported', async () => {
    // Simulate standalone MongoDB deployment without replica set/transactions
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(false);

    await expect(
      ingestAttackWithOutbox(sampleInput, 'node-sensor-01')
    ).rejects.toThrow(ApiError);

    try {
      await ingestAttackWithOutbox(sampleInput, 'node-sensor-01');
    } catch (err: unknown) {
      const apiErr = err as ApiError;
      expect(apiErr.statusCode).toBe(503);
      expect(apiErr.details).toBe('DB_TRANSACTIONS_UNAVAILABLE');
    }
  });

  it('should atomically create Attack and OutboxEvent inside a MongoDB transaction', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);
    jest.spyOn(Attack, 'findOne').mockReturnValue({
      lean: jest.fn().mockResolvedValue(null),
      session: jest.fn().mockResolvedValue(null),
    } as any);

    const mockAttackDoc = {
      _id: new mongoose.Types.ObjectId(),
      eventId: sampleInput.eventId,
      nodeId: 'node-sensor-01',
      attackType: sampleInput.attackType,
      severity: sampleInput.severity,
      confidence: sampleInput.confidence,
      modelVersion: sampleInput.modelVersion,
      sourceIp: sampleInput.sourceIp,
      detectedAt: new Date(sampleInput.detectedAt),
      investigationStatus: AttackInvestigationStatus.DETECTED,
      toObject: () => mockAttackDoc,
    };

    jest.spyOn(Attack, 'create').mockResolvedValue([mockAttackDoc] as any);
    const outboxSpy = jest.spyOn(OutboxEvent, 'create').mockResolvedValue([
      {
        _id: new mongoose.Types.ObjectId(),
        eventId: sampleInput.eventId,
      },
    ] as any);

    const mockSession = {
      withTransaction: jest.fn().mockImplementation(async (cb) => {
        await cb();
      }),
      endSession: jest.fn().mockResolvedValue(undefined),
    };
    jest.spyOn(mongoose, 'startSession').mockResolvedValue(mockSession as any);

    const result = await ingestAttackWithOutbox(sampleInput, 'node-sensor-01');

    expect(result.isDuplicate).toBe(false);
    expect(result.attack.eventId).toBe(sampleInput.eventId);
    expect(mockSession.withTransaction).toHaveBeenCalled();
    expect(outboxSpy).toHaveBeenCalledWith(
      expect.arrayContaining([
        expect.objectContaining({
          eventId: sampleInput.eventId,
          eventType: OutboxEventType.ATTACK_INGESTED,
          status: OutboxStatus.PENDING,
          retryCount: 0,
          maxRetries: 5,
        }),
      ]),
      expect.objectContaining({ session: mockSession })
    );
  });

  it('should roll back when either write fails inside transaction', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);
    jest.spyOn(Attack, 'findOne').mockReturnValue({
      lean: jest.fn().mockResolvedValue(null),
      session: jest.fn().mockResolvedValue(null),
    } as any);

    const mockAttackDoc = {
      _id: new mongoose.Types.ObjectId(),
      eventId: sampleInput.eventId,
      nodeId: 'node-sensor-01',
      toObject: () => mockAttackDoc,
    };
    jest.spyOn(Attack, 'create').mockResolvedValue([mockAttackDoc] as any);

    // Outbox creation fails
    jest.spyOn(OutboxEvent, 'create').mockRejectedValue(new Error('Outbox write disk failure'));

    const mockSession = {
      withTransaction: jest.fn().mockImplementation(async (cb) => {
        await cb();
      }),
      endSession: jest.fn().mockResolvedValue(undefined),
    };
    jest.spyOn(mongoose, 'startSession').mockResolvedValue(mockSession as any);

    await expect(
      ingestAttackWithOutbox(sampleInput, 'node-sensor-01')
    ).rejects.toThrow(ApiError);

    expect(mockSession.endSession).toHaveBeenCalled();
  });

  it('should return existing attack with isDuplicate: true on idempotent duplicate from same node', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);

    const existingAttack = {
      _id: new mongoose.Types.ObjectId(),
      eventId: sampleInput.eventId,
      nodeId: 'node-sensor-01',
      attackType: sampleInput.attackType,
      sourceIp: sampleInput.sourceIp,
      detectedAt: new Date(sampleInput.detectedAt),
      investigationStatus: AttackInvestigationStatus.DETECTED,
    };

    jest.spyOn(Attack, 'findOne').mockReturnValue({
      lean: jest.fn().mockResolvedValue(existingAttack),
    } as any);

    const sessionSpy = jest.spyOn(mongoose, 'startSession');

    const result = await ingestAttackWithOutbox(sampleInput, 'node-sensor-01');

    expect(result.isDuplicate).toBe(true);
    expect(result.attack.eventId).toBe(sampleInput.eventId);
    expect(sessionSpy).not.toHaveBeenCalled(); // Fast-path returned before transaction
  });

  it('should reject duplicate eventId if associated with a different node identity (409 Conflict)', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);

    const existingAttack = {
      _id: new mongoose.Types.ObjectId(),
      eventId: sampleInput.eventId,
      nodeId: 'different-node-02', // Mismatched node
      attackType: sampleInput.attackType,
      sourceIp: sampleInput.sourceIp,
    };

    jest.spyOn(Attack, 'findOne').mockReturnValue({
      lean: jest.fn().mockResolvedValue(existingAttack),
    } as any);

    try {
      await ingestAttackWithOutbox(sampleInput, 'node-sensor-01');
      throw new Error('Should have thrown 409 Conflict');
    } catch (err: unknown) {
      const apiErr = err as ApiError;
      expect(apiErr.statusCode).toBe(409);
      expect(apiErr.details).toBe('EVENT_ID_CONFLICT');
    }
  });

  it('should reject duplicate eventId if associated with a different attackType payload (409 Conflict)', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);

    const existingAttack = {
      _id: new mongoose.Types.ObjectId(),
      eventId: sampleInput.eventId,
      nodeId: 'node-sensor-01',
      attackType: AttackType.BRUTE_FORCE, // Mismatched attack type
      sourceIp: sampleInput.sourceIp,
    };

    jest.spyOn(Attack, 'findOne').mockReturnValue({
      lean: jest.fn().mockResolvedValue(existingAttack),
    } as any);

    try {
      await ingestAttackWithOutbox(sampleInput, 'node-sensor-01');
      throw new Error('Should have thrown 409 Conflict');
    } catch (err: unknown) {
      const apiErr = err as ApiError;
      expect(apiErr.statusCode).toBe(409);
      expect(apiErr.details).toBe('EVENT_ID_CONFLICT');
    }
  });

  it('should handle MongoDB duplicate key errors (11000) during concurrent race conditions', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);

    // Initial check passes, but concurrent worker writes first, triggering 11000 in transaction
    let findCount = 0;
    const existingAttack = {
      _id: new mongoose.Types.ObjectId(),
      eventId: sampleInput.eventId,
      nodeId: 'node-sensor-01',
      attackType: sampleInput.attackType,
      sourceIp: sampleInput.sourceIp,
    };

    jest.spyOn(Attack, 'findOne').mockImplementation(() => {
      findCount++;
      return {
        lean: jest.fn().mockResolvedValue(findCount > 1 ? existingAttack : null),
        session: jest.fn().mockResolvedValue(null),
      } as any;
    });

    const mockSession = {
      withTransaction: jest.fn().mockImplementation(async (cb) => {
        const duplicateErr = new Error('E11000 duplicate key error') as any;
        duplicateErr.code = 11000;
        throw duplicateErr;
      }),
      endSession: jest.fn().mockResolvedValue(undefined),
    };
    jest.spyOn(mongoose, 'startSession').mockResolvedValue(mockSession as any);

    const result = await ingestAttackWithOutbox(sampleInput, 'node-sensor-01');
    expect(result.isDuplicate).toBe(true);
    expect(result.attack.eventId).toBe(sampleInput.eventId);
  });
});

describe('Attack Service — Cursor Pagination & Filtering (attack.service.ts)', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('should query attacks with deterministic cursor pagination and ties broken by _id', async () => {
    const id1 = new mongoose.Types.ObjectId();
    const id2 = new mongoose.Types.ObjectId();
    const sharedTimestamp = new Date('2026-10-29T20:00:00.000Z');

    const mockAttacks = [
      {
        _id: id1,
        eventId: 'evt_001',
        nodeId: 'sensor-01',
        attackType: AttackType.SQL_INJECTION,
        severity: AttackSeverity.HIGH,
        detectedAt: sharedTimestamp,
      },
      {
        _id: id2,
        eventId: 'evt_002',
        nodeId: 'sensor-01',
        attackType: AttackType.SQL_INJECTION,
        severity: AttackSeverity.HIGH,
        detectedAt: sharedTimestamp,
      },
    ];

    const sortMock = jest.fn().mockReturnThis();
    const limitMock = jest.fn().mockReturnThis();
    const leanMock = jest.fn().mockResolvedValue(mockAttacks);

    jest.spyOn(Attack, 'find').mockReturnValue({
      sort: sortMock,
      limit: limitMock,
      lean: leanMock,
    } as any);

    const result = await listAttacksWithCursor({
      limit: 2,
      sort: 'desc',
    });

    expect(sortMock).toHaveBeenCalledWith({ detectedAt: -1, _id: -1 });
    expect(limitMock).toHaveBeenCalledWith(3); // limit + 1
    expect(result.items.length).toBe(2);
    expect(result.hasMore).toBe(false);
  });

  it('should generate nextCursor when additional items exist', async () => {
    const mockItems = Array.from({ length: 4 }).map((_, idx) => ({
      _id: new mongoose.Types.ObjectId(),
      eventId: `evt_${idx}`,
      detectedAt: new Date(Date.now() - idx * 1000),
    }));

    jest.spyOn(Attack, 'find').mockReturnValue({
      sort: jest.fn().mockReturnThis(),
      limit: jest.fn().mockReturnThis(),
      lean: jest.fn().mockResolvedValue(mockItems), // 4 items returned for limit of 3
    } as any);

    const result = await listAttacksWithCursor({
      limit: 3,
      sort: 'desc',
    });

    expect(result.hasMore).toBe(true);
    expect(result.items.length).toBe(3);
    expect(result.nextCursor).toBeDefined();
    expect(typeof result.nextCursor).toBe('string');
  });

  it('should apply filters for nodeId, attackType, severity, and date ranges', async () => {
    const findSpy = jest.spyOn(Attack, 'find').mockReturnValue({
      sort: jest.fn().mockReturnThis(),
      limit: jest.fn().mockReturnThis(),
      lean: jest.fn().mockResolvedValue([]),
    } as any);

    await listAttacksWithCursor({
      nodeId: 'node-sensor-99',
      attackType: AttackType.BRUTE_FORCE,
      severity: AttackSeverity.CRITICAL,
      investigationStatus: AttackInvestigationStatus.INVESTIGATING,
      startDate: new Date('2026-10-01T00:00:00.000Z'),
      endDate: new Date('2026-10-29T00:00:00.000Z'),
      limit: 10,
      sort: 'asc',
    });

    expect(findSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        nodeId: 'node-sensor-99',
        attackType: AttackType.BRUTE_FORCE,
        severity: AttackSeverity.CRITICAL,
        investigationStatus: AttackInvestigationStatus.INVESTIGATING,
        detectedAt: {
          $gte: new Date('2026-10-01T00:00:00.000Z'),
          $lte: new Date('2026-10-29T00:00:00.000Z'),
        },
      })
    );
  });
});

describe('Attack Service — Investigation Workflow & Auditing (attack.service.ts)', () => {
  const attackId = new mongoose.Types.ObjectId().toString();
  const actor = { id: new mongoose.Types.ObjectId().toString(), role: 'SECURITY_ADMIN' };

  afterEach(() => {
    jest.restoreAllMocks();
    dbConfig.resetTransactionSupportCache();
  });

  it('should atomically update status and persist audit log record', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);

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

    const result = await updateInvestigationStatus(
      attackId,
      {
        status: AttackInvestigationStatus.INVESTIGATING,
        reason: 'Initiating deep forensic packet analysis on suspicious SQL queries.',
      },
      actor
    );

    expect(mockAttackDoc.investigationStatus).toBe(AttackInvestigationStatus.INVESTIGATING);
    expect(mockAttackDoc.save).toHaveBeenCalled();
    expect(auditSpy).toHaveBeenCalledWith(
      expect.arrayContaining([
        expect.objectContaining({
          action: 'ATTACK_INVESTIGATION_UPDATED',
          actorId: actor.id,
          actorRole: actor.role,
          resourceId: attackId,
          details: expect.objectContaining({
            previousStatus: AttackInvestigationStatus.DETECTED,
            newStatus: AttackInvestigationStatus.INVESTIGATING,
          }),
        }),
      ]),
      expect.objectContaining({ session: mockSession })
    );
  });

  it('should reject invalid state transitions according to the state machine (Q6)', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);

    const mockAttackDoc = {
      _id: new mongoose.Types.ObjectId(attackId),
      investigationStatus: AttackInvestigationStatus.DETECTED, // DETECTED cannot jump directly to CLOSED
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

    await expect(
      updateInvestigationStatus(
        attackId,
        {
          status: AttackInvestigationStatus.CLOSED,
          reason: 'Attempting invalid direct closure.',
        },
        actor
      )
    ).rejects.toThrow(ApiError);

    try {
      await updateInvestigationStatus(
        attackId,
        {
          status: AttackInvestigationStatus.CLOSED,
          reason: 'Attempting invalid direct closure.',
        },
        actor
      );
    } catch (err: unknown) {
      const apiErr = err as ApiError;
      expect(apiErr.statusCode).toBe(400);
      expect(apiErr.details).toBe('INVALID_STATUS_TRANSITION');
    }
  });

  it('should fail with HTTP 503 if transactions are unavailable for atomic audit logging', async () => {
    jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(false);

    await expect(
      updateInvestigationStatus(
        attackId,
        {
          status: AttackInvestigationStatus.INVESTIGATING,
          reason: 'Valid reason exceeding 5 characters.',
        },
        actor
      )
    ).rejects.toThrow(ApiError);

    try {
      await updateInvestigationStatus(
        attackId,
        {
          status: AttackInvestigationStatus.INVESTIGATING,
          reason: 'Valid reason exceeding 5 characters.',
        },
        actor
      );
    } catch (err: unknown) {
      const apiErr = err as ApiError;
      expect(apiErr.statusCode).toBe(503);
      expect(apiErr.details).toBe('DB_TRANSACTIONS_UNAVAILABLE');
    }
  });
});

describe('Attack Service — getAttackById (attack.service.ts)', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('should return the attack when found', async () => {
    const validId = new mongoose.Types.ObjectId().toString();
    const mockAttack = {
      _id: validId,
      eventId: 'evt_find_01',
      attackType: AttackType.SQL_INJECTION,
    };

    jest.spyOn(Attack, 'findById').mockReturnValue({
      lean: jest.fn().mockResolvedValue(mockAttack),
    } as any);

    const result = await getAttackById(validId);
    expect(result._id).toBe(validId);
  });

  it('should throw 400 INVALID_ID for malformed IDs', async () => {
    await expect(getAttackById('malformed-not-hex-id')).rejects.toThrow(ApiError);
  });

  it('should throw 404 NOT_FOUND when attack does not exist', async () => {
    const validId = new mongoose.Types.ObjectId().toString();
    jest.spyOn(Attack, 'findById').mockReturnValue({
      lean: jest.fn().mockResolvedValue(null),
    } as any);

    await expect(getAttackById(validId)).rejects.toThrow(ApiError);
  });
});
