import mongoose, { Schema, type Document, type Types } from 'mongoose';
import {
  OutboxStatus,
  OutboxEventType,
} from '../../constants/attack.constants.js';

export interface IOutboxEvent {
  _id: Types.ObjectId;
  eventId: string;
  aggregateType: string;
  aggregateId: Types.ObjectId;
  eventType: OutboxEventType;
  payload: Record<string, unknown>;
  status: OutboxStatus;
  retryCount: number;
  maxRetries: number;
  nextRetryAt: Date;
  lastError?: string;
  lockedUntil?: Date;
  lockedBy?: string;
  processedAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

export interface OutboxEventDocument extends Omit<IOutboxEvent, '_id'>, Document {}

const outboxEventSchema = new Schema<OutboxEventDocument>(
  {
    eventId: {
      type: String,
      required: [true, 'eventId is required'],
      unique: true,
      trim: true,
      index: true,
    },
    aggregateType: {
      type: String,
      required: true,
      default: 'ATTACK',
      trim: true,
    },
    aggregateId: {
      type: Schema.Types.ObjectId,
      ref: 'Attack',
      required: [true, 'aggregateId referencing Attack is required'],
      index: true,
    },
    eventType: {
      type: String,
      required: true,
      enum: Object.values(OutboxEventType),
      default: OutboxEventType.ATTACK_INGESTED,
    },
    payload: {
      type: Schema.Types.Mixed,
      required: [true, 'Outbox event payload is required'],
    },
    status: {
      type: String,
      required: true,
      enum: Object.values(OutboxStatus),
      default: OutboxStatus.PENDING,
      index: true,
    },
    retryCount: {
      type: Number,
      required: true,
      default: 0,
      min: 0,
    },
    maxRetries: {
      type: Number,
      required: true,
      default: 5,
      min: 1,
    },
    nextRetryAt: {
      type: Date,
      required: true,
      default: Date.now,
      index: true,
    },
    lastError: {
      type: String,
      trim: true,
    },
    lockedUntil: {
      type: Date,
    },
    lockedBy: {
      type: String,
      trim: true,
    },
    processedAt: {
      type: Date,
    },
  },
  {
    collection: 'outboxEvents',
    timestamps: true,
  }
);

/**
 * Compound indexes for outbox worker polling, retry scheduling, and lease recovery (Q20, Q21).
 */
outboxEventSchema.index({ status: 1, nextRetryAt: 1, lockedUntil: 1 });
outboxEventSchema.index({ lockedBy: 1, lockedUntil: 1 });

/**
 * RETENTION POLICY NOTE:
 * Automatic TTL cleanup on processed records is DEFERRED pending formal compliance approval
 * (tracked in docs/architecture/OPEN_QUESTIONS.md #10).
 * Under NO circumstances should pending, claimed, failed, or dead-letter events be purged.
 */

export const OutboxEvent = mongoose.model<OutboxEventDocument>(
  'OutboxEvent',
  outboxEventSchema
);

