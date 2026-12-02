import { randomUUID } from 'node:crypto';
import mongoose from 'mongoose';
import type { Queue } from 'bullmq';
import { OutboxEvent, type OutboxEventDocument } from './outbox.model.js';
import { AuditLog } from '../audit/audit.model.js';
import { OutboxStatus } from '../../constants/attack.constants.js';
import { getAlertQueue } from '../../workers/queues/alert.queue.js';
import { ApiError } from '../../utils/apiError.js';
import { probeTransactionSupport } from '../../configs/db.config.js';
import { logger } from '../../utils/logger.js';

export interface OutboxSweepOptions {
  batchSize?: number;
  leaseDurationMs?: number;
  workerId?: string;
  queue?: Queue;
}

export interface OutboxPollerOptions extends OutboxSweepOptions {
  pollIntervalMs?: number;
}

/**
 * Sanitizes error messages to ensure credentials, secrets, or raw connection strings
 * are never recorded in database fields or logs (Q49, Q74).
 */
export const sanitizeErrorMessage = (err: unknown): string => {
  if (!err) return 'Unknown error';

  let raw = err instanceof Error ? err.message : String(err);

  // Redact MongoDB connection strings
  raw = raw.replace(/mongodb(\+srv)?:\/\/[^@\s]+@[^\s]+/gi, 'mongodb://[REDACTED_AUTH]@[HOST]');

  // Redact passwords, secrets, tokens
  raw = raw.replace(/(password|secret|token|key|pwd)\s*[:=]\s*["']?[^"',\s}]+/gi, '$1=[REDACTED]');

  return raw.slice(0, 1000).trim();
};

/**
 * Concurrency-safe atomic claim of pending or retry-due outbox events using a lease (Q18, Q20, Q21).
 * Uses findOneAndUpdate per document to ensure that competing workers cannot claim the same event.
 * Recovers expired leases automatically if a previous worker crashed.
 */
export const claimPendingOutboxEvents = async (
  batchSize = 20,
  leaseDurationMs = 30000,
  workerId: string = `worker-${randomUUID()}`
): Promise<OutboxEventDocument[]> => {
  const now = new Date();
  const claimedDocs: OutboxEventDocument[] = [];

  for (let i = 0; i < batchSize; i++) {
    const doc = await OutboxEvent.findOneAndUpdate(
      {
        status: { $in: [OutboxStatus.PENDING, OutboxStatus.FAILED] },
        nextRetryAt: { $lte: now },
        $or: [
          { lockedUntil: { $exists: false } },
          { lockedUntil: null },
          { lockedUntil: { $lte: now } }, // Expired lease recovery
        ],
      },
      {
        $set: {
          status: OutboxStatus.CLAIMED,
          lockedUntil: new Date(now.getTime() + leaseDurationMs),
          lockedBy: workerId,
        },
      },
      { new: true, sort: { createdAt: 1 } }
    );

    if (!doc) {
      break; // No further eligible events matching criteria
    }

    claimedDocs.push(doc);
  }

  return claimedDocs;
};

/**
 * Releases active leases held by a worker instance upon graceful shutdown.
 */
export const releaseWorkerLeases = async (workerId: string): Promise<number> => {
  const result = await OutboxEvent.updateMany(
    {
      lockedBy: workerId,
      status: OutboxStatus.CLAIMED,
    },
    {
      $set: {
        status: OutboxStatus.PENDING,
      },
      $unset: {
        lockedUntil: 1,
        lockedBy: 1,
      },
    }
  );

  return result.modifiedCount;
};

/**
 * Relays a single claimed outbox event to BullMQ with exponential backoff and dead-letter handling.
 * Enforces stable jobId derived from eventId for duplicate-safe publication.
 */
export const relayOutboxEvent = async (
  event: OutboxEventDocument,
  queue: Queue
): Promise<'PROCESSED' | 'RETRY_SCHEDULED' | 'DEAD_LETTER'> => {
  try {
    // 1. Publish job into BullMQ using stable jobId derived from eventId
    await queue.add(
      'attack-event',
      event.payload,
      {
        jobId: event.eventId,
      }
    );

    // 2. Mark event as PROCESSED in MongoDB only after enqueue succeeds
    event.status = OutboxStatus.PROCESSED;
    event.processedAt = new Date();
    event.lockedUntil = undefined;
    event.lockedBy = undefined;
    event.lastError = undefined;
    await event.save();

    return 'PROCESSED';
  } catch (err: unknown) {
    const sanitizedError = sanitizeErrorMessage(err);
    const newRetryCount = event.retryCount + 1;

    event.retryCount = newRetryCount;
    event.lastError = sanitizedError;
    event.lockedUntil = undefined;
    event.lockedBy = undefined;

    if (newRetryCount >= event.maxRetries) {
      // Retry limit exhausted: move to DEAD_LETTER
      event.status = OutboxStatus.DEAD_LETTER;
      await event.save();

      logger.error('Outbox event exhausted all retries, moved to DEAD_LETTER', {
        eventId: event.eventId,
        aggregateId: event.aggregateId,
        retries: newRetryCount,
        error: sanitizedError,
      });

      return 'DEAD_LETTER';
    } else {
      // Exponential backoff: 2s, 4s, 8s, 16s...
      event.status = OutboxStatus.FAILED;
      const delayMs = Math.pow(2, newRetryCount) * 1000;
      event.nextRetryAt = new Date(Date.now() + delayMs);
      await event.save();

      logger.warn('Outbox relay failed, retry scheduled with exponential backoff', {
        eventId: event.eventId,
        retries: newRetryCount,
        nextRetryAt: event.nextRetryAt.toISOString(),
        error: sanitizedError,
      });

      return 'RETRY_SCHEDULED';
    }
  }
};

/**
 * Executes a single sweep of the outbox table.
 */
export const processOutboxSweep = async (
  options?: OutboxSweepOptions
): Promise<{ processed: number; retried: number; deadLetter: number }> => {
  const batchSize = options?.batchSize ?? 20;
  const leaseDurationMs = options?.leaseDurationMs ?? 30000;
  const workerId = options?.workerId ?? `worker-${randomUUID()}`;
  const queue = options?.queue ?? getAlertQueue();

  const claimedEvents = await claimPendingOutboxEvents(batchSize, leaseDurationMs, workerId);

  let processedCount = 0;
  let retriedCount = 0;
  let deadLetterCount = 0;

  for (const event of claimedEvents) {
    const outcome = await relayOutboxEvent(event, queue);
    if (outcome === 'PROCESSED') {
      processedCount++;
    } else if (outcome === 'RETRY_SCHEDULED') {
      retriedCount++;
    } else if (outcome === 'DEAD_LETTER') {
      deadLetterCount++;
    }
  }

  return {
    processed: processedCount,
    retried: retriedCount,
    deadLetter: deadLetterCount,
  };
};

/**
 * Background outbox poller loop integrated into the dedicated worker process (worker.ts).
 */
export const startOutboxPoller = (
  options?: OutboxPollerOptions
): { stop: () => Promise<void> } => {
  const pollIntervalMs = options?.pollIntervalMs ?? 5000;
  const workerId = options?.workerId ?? `worker-${randomUUID()}`;
  const queue = options?.queue ?? getAlertQueue();

  let isRunning = true;
  let timer: NodeJS.Timeout | null = null;
  let isSweepActive = false;

  const runSweep = async (): Promise<void> => {
    if (!isRunning || isSweepActive) return;
    isSweepActive = true;

    try {
      await processOutboxSweep({
        batchSize: options?.batchSize,
        leaseDurationMs: options?.leaseDurationMs,
        workerId,
        queue,
      });
    } catch (err) {
      logger.error('Unexpected error during outbox sweep', {
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      isSweepActive = false;
      if (isRunning) {
        timer = setTimeout(() => void runSweep(), pollIntervalMs);
        if (typeof timer.unref === 'function') {
          timer.unref();
        }
      }
    }
  };

  // Kick off initial sweep
  timer = setTimeout(() => void runSweep(), 100);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }

  return {
    stop: async (): Promise<void> => {
      isRunning = false;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }

      try {
        const released = await releaseWorkerLeases(workerId);
        if (released > 0) {
          logger.info(`Released ${released} active outbox leases for worker ${workerId}`);
        }
      } catch (err) {
        logger.error('Failed to release worker leases on shutdown', {
          workerId,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    },
  };
};

/**
 * Manually retries a dead-letter outbox event with auditing (Q22, Q23).
 * Restricted strictly to Security Administrators.
 */
export const retryDeadLetterEvent = async (
  outboxId: string,
  actor: { id: string; role: string }
): Promise<OutboxEventDocument> => {
  if (!mongoose.Types.ObjectId.isValid(outboxId)) {
    throw new ApiError(400, 'Invalid outbox event ID format: must be 24-char hex string', 'INVALID_ID');
  }

  const event = await OutboxEvent.findById(outboxId);
  if (!event) {
    throw new ApiError(404, 'Outbox event not found', 'NOT_FOUND');
  }

  if (event.status !== OutboxStatus.DEAD_LETTER) {
    throw new ApiError(
      400,
      `Only events in DEAD_LETTER status can be manually retried; current status is ${event.status}`,
      'INVALID_STATUS'
    );
  }

  const previousRetryCount = event.retryCount;
  const previousLastError = event.lastError;

  const canTransact = await probeTransactionSupport();
  if (canTransact) {
    const session = await mongoose.startSession();
    try {
      let updatedEvent: OutboxEventDocument | null = null;

      await session.withTransaction(async () => {
        const inTxEvent = await OutboxEvent.findById(outboxId).session(session);
        if (!inTxEvent || inTxEvent.status !== OutboxStatus.DEAD_LETTER) {
          throw new ApiError(
            400,
            'Event is no longer in DEAD_LETTER status',
            'INVALID_STATUS'
          );
        }

        inTxEvent.status = OutboxStatus.PENDING;
        inTxEvent.retryCount = 0;
        inTxEvent.nextRetryAt = new Date();
        inTxEvent.lockedUntil = undefined;
        inTxEvent.lockedBy = undefined;
        await inTxEvent.save({ session });

        await AuditLog.create(
          [
            {
              action: 'DLQ_RETRIED',
              actorId: actor.id,
              actorRole: actor.role,
              resourceType: 'OUTBOX_EVENT',
              resourceId: outboxId,
              details: {
                eventId: inTxEvent.eventId,
                previousStatus: OutboxStatus.DEAD_LETTER,
                previousRetryCount,
                previousLastError,
              },
              timestamp: new Date(),
            },
          ],
          { session }
        );

        updatedEvent = inTxEvent;
      });

      return updatedEvent!;
    } finally {
      await session.endSession();
    }
  } else {
    throw new ApiError(
      503,
      'Database transactions are unavailable; atomic dead-letter retry and audit logging cannot be guaranteed',
      'DB_TRANSACTIONS_UNAVAILABLE'
    );
  }
};

