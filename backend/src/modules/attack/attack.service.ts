import mongoose from 'mongoose';
import { Attack, type AttackDocument } from './attack.model.js';
import { OutboxEvent } from './outbox.model.js';
import { AuditLog } from '../audit/audit.model.js';
import {
  AttackInvestigationStatus,
  OutboxStatus,
  OutboxEventType,
  isValidInvestigationTransition,
} from '../../constants/attack.constants.js';
import type {
  AttackIngestInput,
  IAttack,
  AttackQueryFilters,
  PaginatedAttacksResult,
  InvestigationUpdateInput,
  PayloadSummary,
} from './attack.types.js';
import { encodeCursor, decodeCursor } from './attack.validator.js';
import { ApiError } from '../../utils/apiError.js';
import { probeTransactionSupport } from '../../configs/db.config.js';
import { logger } from '../../utils/logger.js';

/**
 * Sanitizes payload summary fields to prevent storing credentials, passwords, or raw tokens.
 */
export const sanitizePayloadSummary = (
  summary?: PayloadSummary
): PayloadSummary | undefined => {
  if (!summary) return undefined;

  const sanitized = { ...summary };

  // Scrub password/auth tokens from URIs
  if (sanitized.uri) {
    sanitized.uri = sanitized.uri.replace(
      /(password|token|secret|key)=[^&]+/gi,
      '$1=[REDACTED]'
    );
  }

  // Scrub password/auth tokens from rawSampleSnippet (both key: value and "key": "value")
  if (sanitized.rawSampleSnippet) {
    sanitized.rawSampleSnippet = sanitized.rawSampleSnippet.replace(
      /(["']?(?:password|passwordHash|token|secret|creditCard|cookie)["']?\s*[:=]\s*)["']?[^"',\s}]+["']?/gi,
      '$1"[REDACTED]"'
    );
  }

  return sanitized;
};

/**
 * Atomically ingests an attack detection and creates a corresponding OutboxEvent
 * inside a single MongoDB transaction (Q17, Q18, Q19).
 *
 * Strict Invariant: Never falls back to non-atomic writes. If transactions are
 * unavailable on the configured database, fails safely with HTTP 503.
 */
export const ingestAttackWithOutbox = async (
  input: AttackIngestInput,
  authenticatedNodeId: string
): Promise<{ attack: IAttack; isDuplicate: boolean }> => {
  // 1. Strict Identity Check: Reject if body nodeId does not match authenticated certificate
  if (input.nodeId && input.nodeId !== authenticatedNodeId) {
    throw new ApiError(
      403,
      'Client-supplied nodeId does not match authenticated certificate identity',
      'FORBIDDEN'
    );
  }

  // 2. Active Transaction Capability Verification
  const canTransact = await probeTransactionSupport();
  if (!canTransact) {
    logger.error('Attack ingestion rejected: MongoDB deployment does not support transactions', {
      eventId: input.eventId,
      nodeId: authenticatedNodeId,
    });
    throw new ApiError(
      503,
      'Database transactions are unavailable; atomic attack and outbox persistence cannot be guaranteed',
      'DB_TRANSACTIONS_UNAVAILABLE'
    );
  }

  // 3. Pre-transaction Idempotency & Conflict Check
  const existing = await Attack.findOne({ eventId: input.eventId }).lean();
  if (existing) {
    const isSameNode = existing.nodeId === authenticatedNodeId;
    const isSameType = existing.attackType === input.attackType;
    const isSameSourceIp = existing.sourceIp === input.sourceIp;

    if (isSameNode && isSameType && isSameSourceIp) {
      return { attack: existing as unknown as IAttack, isDuplicate: true };
    }

    throw new ApiError(
      409,
      'Event ID conflict: eventId is already associated with a different node or payload',
      'EVENT_ID_CONFLICT'
    );
  }

  // 4. Atomic Multi-Document Transaction with Bounded Retries for Transient Errors
  let attempts = 0;
  const maxAttempts = 3;

  while (attempts < maxAttempts) {
    attempts++;
    const session = await mongoose.startSession();

    try {
      let resultAttack: IAttack | null = null;
      let isDuplicate = false;

      await session.withTransaction(async () => {
        // Double-check inside transaction boundary to avoid concurrent insert race conditions
        const inTxExisting = await Attack.findOne({ eventId: input.eventId }).session(session);
        if (inTxExisting) {
          const isSameNode = inTxExisting.nodeId === authenticatedNodeId;
          const isSameType = inTxExisting.attackType === input.attackType;
          const isSameSourceIp = inTxExisting.sourceIp === input.sourceIp;

          if (isSameNode && isSameType && isSameSourceIp) {
            resultAttack = inTxExisting.toObject();
            isDuplicate = true;
            return;
          }

          throw new ApiError(
            409,
            'Event ID conflict: eventId is already associated with a different node or payload',
            'EVENT_ID_CONFLICT'
          );
        }

        const [createdAttack] = await Attack.create(
          [
            {
              eventId: input.eventId,
              nodeId: authenticatedNodeId,
              attackType: input.attackType,
              severity: input.severity,
              confidence: input.confidence,
              modelVersion: input.modelVersion,
              sourceIp: input.sourceIp,
              destinationIp: input.destinationIp,
              destinationPort: input.destinationPort,
              protocol: input.protocol,
              detectedAt: new Date(input.detectedAt),
              investigationStatus: AttackInvestigationStatus.DETECTED,
              payloadSummary: sanitizePayloadSummary(input.payloadSummary),
              flowMetrics: input.flowMetrics,
            },
          ],
          { session }
        );

        await OutboxEvent.create(
          [
            {
              eventId: input.eventId,
              aggregateType: 'ATTACK',
              aggregateId: createdAttack._id,
              eventType: OutboxEventType.ATTACK_INGESTED,
              payload: {
                attackId: createdAttack._id.toString(),
                eventId: createdAttack.eventId,
                nodeId: createdAttack.nodeId,
                attackType: createdAttack.attackType,
                severity: createdAttack.severity,
                confidence: createdAttack.confidence,
                modelVersion: createdAttack.modelVersion,
                sourceIp: createdAttack.sourceIp,
                detectedAt: createdAttack.detectedAt.toISOString(),
              },
              status: OutboxStatus.PENDING,
              retryCount: 0,
              maxRetries: 5,
              nextRetryAt: new Date(),
            },
          ],
          { session }
        );

        resultAttack = createdAttack.toObject();
      });

      if (resultAttack) {
        return { attack: resultAttack, isDuplicate };
      }
    } catch (err: unknown) {
      if (err instanceof ApiError) {
        throw err;
      }

      const mongoErr = err as { code?: number; hasErrorLabel?: (l: string) => boolean; message?: string };

      // Handle concurrent duplicate-key collision (11000)
      if (mongoErr.code === 11000) {
        const raceExisting = await Attack.findOne({ eventId: input.eventId }).lean();
        if (raceExisting) {
          const isSameNode = raceExisting.nodeId === authenticatedNodeId;
          const isSameType = raceExisting.attackType === input.attackType;
          const isSameSourceIp = raceExisting.sourceIp === input.sourceIp;

          if (isSameNode && isSameType && isSameSourceIp) {
            return { attack: raceExisting as unknown as IAttack, isDuplicate: true };
          }

          throw new ApiError(
            409,
            'Event ID conflict: eventId is already associated with a different node or payload',
            'EVENT_ID_CONFLICT'
          );
        }
      }

      // Check for transient transaction errors
      const isTransient =
        typeof mongoErr.hasErrorLabel === 'function' &&
        (mongoErr.hasErrorLabel('TransientTransactionError') ||
          mongoErr.hasErrorLabel('UnknownTransactionCommitResult'));

      if (isTransient && attempts < maxAttempts) {
        logger.warn(`Transient transaction error during attack ingestion, retrying attempt ${attempts}`, {
          eventId: input.eventId,
          error: mongoErr.message,
        });
        continue;
      }

      logger.error('Failed to atomically ingest attack and outbox event', {
        eventId: input.eventId,
        error: mongoErr.message,
      });

      throw new ApiError(500, 'Failed to persist attack telemetry', 'PERSISTENCE_FAILED');
    } finally {
      await session.endSession();
    }
  }

  throw new ApiError(503, 'Database unavailable during attack ingestion after retries', 'DB_UNAVAILABLE');
};

/**
 * Lists attacks using deterministic cursor pagination and approved filters (Q11, Q12).
 * Cursor sorting uses (detectedAt, _id) as the stable tie-breaker.
 */
export const listAttacksWithCursor = async (
  filters: AttackQueryFilters
): Promise<PaginatedAttacksResult> => {
  const query: Record<string, unknown> = {};

  if (filters.nodeId) {
    query.nodeId = filters.nodeId;
  }
  if (filters.attackType) {
    query.attackType = filters.attackType;
  }
  if (filters.severity) {
    query.severity = filters.severity;
  }
  if (filters.investigationStatus) {
    query.investigationStatus = filters.investigationStatus;
  }

  if (filters.startDate || filters.endDate) {
    query.detectedAt = {};
    if (filters.startDate) {
      (query.detectedAt as Record<string, unknown>).$gte = new Date(filters.startDate);
    }
    if (filters.endDate) {
      (query.detectedAt as Record<string, unknown>).$lte = new Date(filters.endDate);
    }
  }

  // Handle cursor pagination
  if (filters.cursor) {
    const cursor = decodeCursor(filters.cursor);
    const cursorDate = new Date(cursor.detectedAt);
    const cursorObjectId = new mongoose.Types.ObjectId(cursor.id);

    if (filters.sort === 'asc') {
      query.$or = [
        { detectedAt: { $gt: cursorDate } },
        { detectedAt: cursorDate, _id: { $gt: cursorObjectId } },
      ];
    } else {
      query.$or = [
        { detectedAt: { $lt: cursorDate } },
        { detectedAt: cursorDate, _id: { $lt: cursorObjectId } },
      ];
    }
  }

  const sortDirection = filters.sort === 'asc' ? 1 : -1;
  const sortObj: Record<string, 1 | -1> = {
    detectedAt: sortDirection,
    _id: sortDirection,
  };

  const limit = Math.min(Math.max(filters.limit || 20, 1), 100);
  const rawItems = await Attack.find(query).sort(sortObj).limit(limit + 1).lean();

  const hasMore = rawItems.length > limit;
  const items = hasMore ? rawItems.slice(0, limit) : rawItems;

  let nextCursor: string | undefined = undefined;
  if (hasMore && items.length > 0) {
    const lastItem = items[items.length - 1];
    nextCursor = encodeCursor({
      id: lastItem._id.toString(),
      detectedAt: lastItem.detectedAt.toISOString(),
    });
  }

  return {
    items: items as unknown as IAttack[],
    nextCursor,
    hasMore,
  };
};

/**
 * Retrieves a single attack record by its MongoDB ObjectId.
 */
export const getAttackById = async (id: string): Promise<IAttack> => {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new ApiError(400, 'Invalid attack ID: must be a 24-character hex string', 'INVALID_ID');
  }

  const attack = await Attack.findById(id).lean();
  if (!attack) {
    throw new ApiError(404, 'Attack record not found', 'NOT_FOUND');
  }

  return attack as unknown as IAttack;
};

/**
 * Updates an attack investigation status according to the authoritative state machine (Q6).
 * Atomically writes the investigation update and an audit log record in a MongoDB transaction.
 */
export const updateInvestigationStatus = async (
  id: string,
  input: InvestigationUpdateInput,
  actor: { id: string; role: string }
): Promise<IAttack> => {
  if (!mongoose.Types.ObjectId.isValid(id)) {
    throw new ApiError(400, 'Invalid attack ID: must be a 24-character hex string', 'INVALID_ID');
  }

  if (!input.reason || input.reason.trim().length < 5) {
    throw new ApiError(
      400,
      'A reason of at least 5 characters is required for audit logging',
      'VALIDATION_ERROR'
    );
  }

  const canTransact = await probeTransactionSupport();
  if (!canTransact) {
    throw new ApiError(
      503,
      'Database transactions are unavailable; atomic investigation update and audit logging cannot be guaranteed',
      'DB_TRANSACTIONS_UNAVAILABLE'
    );
  }

  const session = await mongoose.startSession();

  try {
    let updatedResult: IAttack | null = null;

    await session.withTransaction(async () => {
      const attackDoc = await Attack.findById(id).session(session);
      if (!attackDoc) {
        throw new ApiError(404, 'Attack record not found', 'NOT_FOUND');
      }

      if (!isValidInvestigationTransition(attackDoc.investigationStatus, input.status)) {
        throw new ApiError(
          400,
          `Invalid investigation status transition from ${attackDoc.investigationStatus} to ${input.status}`,
          'INVALID_STATUS_TRANSITION'
        );
      }

      const previousStatus = attackDoc.investigationStatus;
      attackDoc.investigationStatus = input.status;
      attackDoc.investigationNotes = input.notes?.trim();
      attackDoc.investigatedBy = new mongoose.Types.ObjectId(actor.id);
      attackDoc.investigatedAt = new Date();
      await attackDoc.save({ session });

      await AuditLog.create(
        [
          {
            action: 'ATTACK_INVESTIGATION_UPDATED',
            actorId: actor.id,
            actorRole: actor.role,
            resourceType: 'ATTACK',
            resourceId: id,
            details: {
              previousStatus,
              newStatus: input.status,
              reason: input.reason.trim(),
              notes: input.notes?.trim(),
            },
            timestamp: new Date(),
          },
        ],
        { session }
      );

      updatedResult = attackDoc.toObject();
    });

    return updatedResult!;
  } finally {
    await session.endSession();
  }
};
