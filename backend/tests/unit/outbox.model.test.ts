import mongoose from 'mongoose';
import { OutboxEvent } from '../../src/modules/attack/outbox.model.js';
import {
  OutboxStatus,
  OutboxEventType,
} from '../../src/constants/attack.constants.js';

describe('Outbox Model Schema & Invariants (outbox.model.ts)', () => {
  it('should enforce a unique index on eventId', () => {
    const indexes = OutboxEvent.schema.indexes();
    const eventIdIndex = indexes.find(
      ([fields, options]) => fields.eventId === 1 && options?.unique === true
    );
    expect(eventIdIndex).toBeDefined();
  });

  it('should define compound indexes for worker polling, retry scheduling, and lease recovery', () => {
    const indexes = OutboxEvent.schema.indexes();

    const hasPollingIndex = indexes.some(
      ([fields]) =>
        fields.status === 1 && fields.nextRetryAt === 1 && fields.lockedUntil === 1
    );
    expect(hasPollingIndex).toBe(true);

    const hasLeaseRecoveryIndex = indexes.some(
      ([fields]) => fields.lockedBy === 1 && fields.lockedUntil === 1
    );
    expect(hasLeaseRecoveryIndex).toBe(true);
  });

  it('must NOT define automatic TTL deletion on pending, processing, failed, or dead-letter events', () => {
    const indexes = OutboxEvent.schema.indexes();
    const hasTtlIndex = indexes.some(
      ([, options]) => options && typeof options.expireAfterSeconds === 'number'
    );
    // Defer TTL activation pending formal compliance retention approval
    expect(hasTtlIndex).toBe(false);
  });

  it('should validate required fields and set default values for status and retryCount', () => {
    const outboxDoc = new OutboxEvent({
      eventId: 'evt_outbox_001',
      aggregateId: new mongoose.Types.ObjectId(),
      payload: { test: 'payload' },
    });

    const error = outboxDoc.validateSync();
    expect(error).toBeUndefined();
    expect(outboxDoc.aggregateType).toBe('ATTACK');
    expect(outboxDoc.eventType).toBe(OutboxEventType.ATTACK_INGESTED);
    expect(outboxDoc.status).toBe(OutboxStatus.PENDING);
    expect(outboxDoc.retryCount).toBe(0);
    expect(outboxDoc.maxRetries).toBe(5);
    expect(outboxDoc.nextRetryAt).toBeInstanceOf(Date);
  });
});

