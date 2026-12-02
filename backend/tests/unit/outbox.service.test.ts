import mongoose from 'mongoose';
import {
  claimPendingOutboxEvents,
  releaseWorkerLeases,
  relayOutboxEvent,
  processOutboxSweep,
  startOutboxPoller,
  retryDeadLetterEvent,
  sanitizeErrorMessage,
} from '../../src/modules/attack/outbox.service.js';
import { OutboxEvent } from '../../src/modules/attack/outbox.model.js';
import { AuditLog } from '../../src/modules/audit/audit.model.js';
import {
  OutboxStatus,
  OutboxEventType,
} from '../../src/constants/attack.constants.js';
import * as dbConfig from '../../src/configs/db.config.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('Outbox Service — Durable Relay & Worker Integration (outbox.service.ts)', () => {
  afterEach(() => {
    jest.restoreAllMocks();
    dbConfig.resetTransactionSupportCache();
  });

  describe('sanitizeErrorMessage', () => {
    it('should redact passwords, tokens, secrets, and MongoDB credentials', () => {
      const errorWithMongoUri = new Error(
        'Failed to connect to mongodb+srv://admin_user:SuperSecret123@cluster0.mongodb.net/fids'
      );
      const sanitizedUri = sanitizeErrorMessage(errorWithMongoUri);
      expect(sanitizedUri).not.toContain('SuperSecret123');
      expect(sanitizedUri).toContain('mongodb://[REDACTED_AUTH]@[HOST]');

      const errorWithPassword = new Error('Invalid authentication: password: SecretPass123! token=jwt_token_abc');
      const sanitizedPass = sanitizeErrorMessage(errorWithPassword);
      expect(sanitizedPass).not.toContain('SecretPass123!');
      expect(sanitizedPass).not.toContain('jwt_token_abc');
      expect(sanitizedPass).toContain('password=[REDACTED]');
      expect(sanitizedPass).toContain('token=[REDACTED]');
    });

    it('should return default message for null or undefined errors', () => {
      expect(sanitizeErrorMessage(null)).toBe('Unknown error');
      expect(sanitizeErrorMessage(undefined)).toBe('Unknown error');
    });
  });

  describe('claimPendingOutboxEvents', () => {
    it('should atomically claim eligible events using findOneAndUpdate with lease and worker ID', async () => {
      const mockDoc = {
        _id: new mongoose.Types.ObjectId(),
        eventId: 'evt_001',
        status: OutboxStatus.CLAIMED,
        lockedBy: 'worker-node-1',
        lockedUntil: new Date(Date.now() + 30000),
      };

      const findOneAndUpdateSpy = jest
        .spyOn(OutboxEvent, 'findOneAndUpdate')
        .mockResolvedValueOnce(mockDoc as any)
        .mockResolvedValueOnce(null as any);

      const claimed = await claimPendingOutboxEvents(10, 30000, 'worker-node-1');

      expect(claimed).toHaveLength(1);
      expect(claimed[0].eventId).toBe('evt_001');
      expect(findOneAndUpdateSpy).toHaveBeenCalledTimes(2);

      const queryFilter = findOneAndUpdateSpy.mock.calls[0][0] as any;
      expect(queryFilter.status.$in).toEqual([OutboxStatus.PENDING, OutboxStatus.FAILED]);
      expect(queryFilter.$or).toBeDefined();
    });

    it('should stop querying once findOneAndUpdate returns null', async () => {
      jest.spyOn(OutboxEvent, 'findOneAndUpdate').mockResolvedValue(null);

      const claimed = await claimPendingOutboxEvents(20, 30000, 'worker-node-2');
      expect(claimed).toEqual([]);
      expect(OutboxEvent.findOneAndUpdate).toHaveBeenCalledTimes(1);
    });
  });

  describe('releaseWorkerLeases', () => {
    it('should reset CLAIMED events for the specified worker to PENDING', async () => {
      jest.spyOn(OutboxEvent, 'updateMany').mockResolvedValue({
        acknowledged: true,
        matchedCount: 3,
        modifiedCount: 3,
        upsertedCount: 0,
        upsertedId: null,
      } as any);

      const releasedCount = await releaseWorkerLeases('worker-to-stop');
      expect(releasedCount).toBe(3);
      expect(OutboxEvent.updateMany).toHaveBeenCalledWith(
        {
          lockedBy: 'worker-to-stop',
          status: OutboxStatus.CLAIMED,
        },
        {
          $set: { status: OutboxStatus.PENDING },
          $unset: { lockedUntil: 1, lockedBy: 1 },
        }
      );
    });
  });

  describe('relayOutboxEvent', () => {
    const createMockEventDoc = (overrides?: Partial<any>): any => ({
      _id: new mongoose.Types.ObjectId(),
      eventId: 'evt_relay_100',
      aggregateType: 'ATTACK',
      aggregateId: new mongoose.Types.ObjectId().toString(),
      eventType: OutboxEventType.ATTACK_INGESTED,
      payload: { attackId: 'atk_123', eventId: 'evt_relay_100' },
      status: OutboxStatus.CLAIMED,
      retryCount: 0,
      maxRetries: 5,
      nextRetryAt: new Date(),
      lockedUntil: new Date(Date.now() + 30000),
      lockedBy: 'worker-test',
      lastError: undefined,
      processedAt: undefined,
      save: jest.fn().mockResolvedValue(undefined),
      ...overrides,
    });

    it('should enqueue job into BullMQ with stable jobId and transition status to PROCESSED on success', async () => {
      const mockEvent = createMockEventDoc();
      const mockQueue = {
        add: jest.fn().mockResolvedValue({ id: 'evt_relay_100' }),
      } as any;

      const outcome = await relayOutboxEvent(mockEvent, mockQueue);

      expect(outcome).toBe('PROCESSED');
      expect(mockQueue.add).toHaveBeenCalledWith(
        'attack-event',
        mockEvent.payload,
        { jobId: 'evt_relay_100' }
      );
      expect(mockEvent.status).toBe(OutboxStatus.PROCESSED);
      expect(mockEvent.processedAt).toBeInstanceOf(Date);
      expect(mockEvent.lockedUntil).toBeUndefined();
      expect(mockEvent.lockedBy).toBeUndefined();
      expect(mockEvent.save).toHaveBeenCalled();
    });

    it('should increment retryCount and schedule exponential backoff when BullMQ enqueue fails and retries remain', async () => {
      const mockEvent = createMockEventDoc({ retryCount: 1, maxRetries: 5 });
      const mockQueue = {
        add: jest.fn().mockRejectedValue(new Error('Redis connection refused: password=secret123')),
      } as any;

      const before = Date.now();
      const outcome = await relayOutboxEvent(mockEvent, mockQueue);

      expect(outcome).toBe('RETRY_SCHEDULED');
      expect(mockEvent.retryCount).toBe(2);
      expect(mockEvent.status).toBe(OutboxStatus.FAILED);
      // Exponential backoff: 2^2 * 1000 = 4000ms
      expect(mockEvent.nextRetryAt.getTime()).toBeGreaterThanOrEqual(before + 3900);
      expect(mockEvent.lastError).toContain('password=[REDACTED]');
      expect(mockEvent.lockedUntil).toBeUndefined();
      expect(mockEvent.lockedBy).toBeUndefined();
      expect(mockEvent.save).toHaveBeenCalled();
    });

    it('should transition to DEAD_LETTER when retries are exhausted (retryCount >= maxRetries)', async () => {
      const mockEvent = createMockEventDoc({ retryCount: 4, maxRetries: 5 });
      const mockQueue = {
        add: jest.fn().mockRejectedValue(new Error('BullMQ fatal enqueue error')),
      } as any;

      const outcome = await relayOutboxEvent(mockEvent, mockQueue);

      expect(outcome).toBe('DEAD_LETTER');
      expect(mockEvent.retryCount).toBe(5);
      expect(mockEvent.status).toBe(OutboxStatus.DEAD_LETTER);
      expect(mockEvent.lastError).toBe('BullMQ fatal enqueue error');
      expect(mockEvent.save).toHaveBeenCalled();
    });
  });

  describe('processOutboxSweep', () => {
    it('should sweep claimed events and return processed, retried, and deadLetter counts', async () => {
      const mockEvent1 = {
        eventId: 'evt_sweep_1',
        payload: { sample: 1 },
        status: OutboxStatus.CLAIMED,
        retryCount: 0,
        maxRetries: 5,
        save: jest.fn().mockResolvedValue(undefined),
      };
      const mockEvent2 = {
        eventId: 'evt_sweep_2',
        payload: { sample: 2 },
        status: OutboxStatus.CLAIMED,
        retryCount: 4,
        maxRetries: 5,
        save: jest.fn().mockResolvedValue(undefined),
      };

      jest
        .spyOn(OutboxEvent, 'findOneAndUpdate')
        .mockResolvedValueOnce(mockEvent1 as any)
        .mockResolvedValueOnce(mockEvent2 as any)
        .mockResolvedValueOnce(null as any);

      const mockQueue = {
        add: jest
          .fn()
          .mockResolvedValueOnce({ id: 'evt_sweep_1' }) // mockEvent1 succeeds
          .mockRejectedValueOnce(new Error('Enqueue failed')), // mockEvent2 fails -> DEAD_LETTER
      } as any;

      const result = await processOutboxSweep({
        batchSize: 10,
        leaseDurationMs: 15000,
        workerId: 'worker-sweep-1',
        queue: mockQueue,
      });

      expect(result.processed).toBe(1);
      expect(result.deadLetter).toBe(1);
      expect(result.retried).toBe(0);
    });
  });

  describe('startOutboxPoller', () => {
    it('should initialize and release worker leases on stop()', async () => {
      const updateManySpy = jest.spyOn(OutboxEvent, 'updateMany').mockResolvedValue({
        acknowledged: true,
        matchedCount: 0,
        modifiedCount: 0,
        upsertedCount: 0,
        upsertedId: null,
      } as any);

      const mockQueue = {
        add: jest.fn().mockResolvedValue({ id: 'evt_test' }),
      } as any;

      const poller = startOutboxPoller({
        pollIntervalMs: 50000,
        workerId: 'test-poller-worker',
        queue: mockQueue,
      });

      await poller.stop();

      expect(updateManySpy).toHaveBeenCalledWith(
        {
          lockedBy: 'test-poller-worker',
          status: OutboxStatus.CLAIMED,
        },
        expect.any(Object)
      );
    });
  });

  describe('retryDeadLetterEvent', () => {
    const validOutboxId = new mongoose.Types.ObjectId().toString();
    const mockActor = { id: 'admin-user-01', role: 'SECURITY_ADMIN' };

    it('should reject invalid MongoDB ObjectId format with 400 INVALID_ID', async () => {
      await expect(
        retryDeadLetterEvent('invalid-mongo-id', mockActor)
      ).rejects.toThrow(ApiError);

      try {
        await retryDeadLetterEvent('invalid-mongo-id', mockActor);
      } catch (err: unknown) {
        const apiErr = err as ApiError;
        expect(apiErr.statusCode).toBe(400);
        expect(apiErr.details).toBe('INVALID_ID');
      }
    });

    it('should reject when outbox event does not exist with 404 NOT_FOUND', async () => {
      jest.spyOn(OutboxEvent, 'findById').mockResolvedValue(null);

      await expect(
        retryDeadLetterEvent(validOutboxId, mockActor)
      ).rejects.toThrow(ApiError);

      try {
        await retryDeadLetterEvent(validOutboxId, mockActor);
      } catch (err: unknown) {
        const apiErr = err as ApiError;
        expect(apiErr.statusCode).toBe(404);
        expect(apiErr.details).toBe('NOT_FOUND');
      }
    });

    it('should reject when outbox event is not in DEAD_LETTER status with 400 INVALID_STATUS', async () => {
      const mockEvent = {
        _id: new mongoose.Types.ObjectId(validOutboxId),
        eventId: 'evt_dlq_001',
        status: OutboxStatus.PROCESSED,
      };
      jest.spyOn(OutboxEvent, 'findById').mockResolvedValue(mockEvent as any);

      await expect(
        retryDeadLetterEvent(validOutboxId, mockActor)
      ).rejects.toThrow(ApiError);

      try {
        await retryDeadLetterEvent(validOutboxId, mockActor);
      } catch (err: unknown) {
        const apiErr = err as ApiError;
        expect(apiErr.statusCode).toBe(400);
        expect(apiErr.details).toBe('INVALID_STATUS');
      }
    });

    it('should fail with HTTP 503 DB_TRANSACTIONS_UNAVAILABLE when database transactions are unsupported', async () => {
      const mockEvent = {
        _id: new mongoose.Types.ObjectId(validOutboxId),
        eventId: 'evt_dlq_001',
        status: OutboxStatus.DEAD_LETTER,
      };
      jest.spyOn(OutboxEvent, 'findById').mockResolvedValue(mockEvent as any);
      jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(false);

      await expect(
        retryDeadLetterEvent(validOutboxId, mockActor)
      ).rejects.toThrow(ApiError);

      try {
        await retryDeadLetterEvent(validOutboxId, mockActor);
      } catch (err: unknown) {
        const apiErr = err as ApiError;
        expect(apiErr.statusCode).toBe(503);
        expect(apiErr.details).toBe('DB_TRANSACTIONS_UNAVAILABLE');
      }
    });

    it('should atomically reset event to PENDING and write an immutable AuditLog entry', async () => {
      const mockEvent: any = {
        _id: new mongoose.Types.ObjectId(validOutboxId),
        eventId: 'evt_dlq_001',
        status: OutboxStatus.DEAD_LETTER,
        retryCount: 5,
        lastError: 'Exhausted 5 retries',
        nextRetryAt: new Date(),
        save: jest.fn().mockResolvedValue(undefined),
      };

      jest.spyOn(dbConfig, 'probeTransactionSupport').mockResolvedValue(true);
      jest.spyOn(OutboxEvent, 'findById').mockImplementation((id: any) => {
        return {
          session: jest.fn().mockResolvedValue(mockEvent),
          ...mockEvent,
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

      const retried = await retryDeadLetterEvent(validOutboxId, mockActor);

      expect(mockSession.withTransaction).toHaveBeenCalled();
      expect(mockEvent.status).toBe(OutboxStatus.PENDING);
      expect(mockEvent.retryCount).toBe(0);
      expect(mockEvent.nextRetryAt).toBeInstanceOf(Date);
      expect(mockEvent.save).toHaveBeenCalled();

      expect(auditSpy).toHaveBeenCalledWith(
        [
          expect.objectContaining({
            action: 'DLQ_RETRIED',
            actorId: mockActor.id,
            actorRole: mockActor.role,
            resourceType: 'OUTBOX_EVENT',
            resourceId: validOutboxId,
            details: expect.objectContaining({
              eventId: 'evt_dlq_001',
              previousStatus: OutboxStatus.DEAD_LETTER,
              previousRetryCount: 5,
              previousLastError: 'Exhausted 5 retries',
            }),
          }),
        ],
        { session: mockSession }
      );
      expect(retried.status).toBe(OutboxStatus.PENDING);
    });
  });
});
