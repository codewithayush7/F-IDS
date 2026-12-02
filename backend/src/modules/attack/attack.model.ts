import mongoose, { Schema, type Document } from 'mongoose';
import {
  AttackType,
  AttackSeverity,
  AttackInvestigationStatus,
} from '../../constants/attack.constants.js';
import type { IAttack, PayloadSummary, FlowMetrics } from './attack.types.js';

export interface AttackDocument extends Omit<IAttack, '_id'>, Document {}

const payloadSummarySchema = new Schema<PayloadSummary>(
  {
    uri: { type: String, trim: true },
    method: { type: String, trim: true },
    matchedRule: { type: String, trim: true },
    entropy: { type: Number, min: 0, max: 8 },
    rawSampleSnippet: { type: String, trim: true },
  },
  { _id: false }
);

const flowMetricsSchema = new Schema<FlowMetrics>(
  {
    flowDurationMs: { type: Number, min: 0 },
    packetCount: { type: Number, min: 0 },
    byteCount: { type: Number, min: 0 },
    packetDropRatio: { type: Number, min: 0, max: 1 },
  },
  { _id: false }
);

const attackSchema = new Schema<AttackDocument>(
  {
    eventId: {
      type: String,
      required: [true, 'eventId is required'],
      unique: true,
      trim: true,
      index: true,
    },
    nodeId: {
      type: String,
      required: [true, 'nodeId is required'],
      trim: true,
    },
    attackType: {
      type: String,
      required: [true, 'attackType is required'],
      enum: Object.values(AttackType),
    },
    severity: {
      type: String,
      required: [true, 'severity is required'],
      enum: Object.values(AttackSeverity),
    },
    confidence: {
      type: Number,
      required: [true, 'confidence score is required'],
      min: 0,
      max: 1,
    },
    modelVersion: {
      type: String,
      required: [true, 'modelVersion is required'],
      trim: true,
    },
    sourceIp: {
      type: String,
      required: [true, 'sourceIp is required'],
      trim: true,
    },
    destinationIp: {
      type: String,
      trim: true,
    },
    destinationPort: {
      type: Number,
      min: 1,
      max: 65535,
    },
    protocol: {
      type: String,
      trim: true,
    },
    detectedAt: {
      type: Date,
      required: [true, 'detectedAt timestamp is required'],
    },
    investigationStatus: {
      type: String,
      required: true,
      enum: Object.values(AttackInvestigationStatus),
      default: AttackInvestigationStatus.DETECTED,
    },
    investigationNotes: {
      type: String,
      trim: true,
    },
    investigatedBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
    },
    investigatedAt: {
      type: Date,
    },
    payloadSummary: {
      type: payloadSummarySchema,
      default: undefined,
    },
    flowMetrics: {
      type: flowMetricsSchema,
      default: undefined,
    },
  },
  {
    collection: 'attacks',
    timestamps: true,
  }
);

/**
 * Compound indexes for cursor pagination and approved query filters (Q11, Q12).
 * Cursor pagination uses (detectedAt, _id) as the stable tie-breaker.
 */
attackSchema.index({ detectedAt: -1, _id: -1 });
attackSchema.index({ nodeId: 1, detectedAt: -1, _id: -1 });
attackSchema.index({ attackType: 1, detectedAt: -1, _id: -1 });
attackSchema.index({ severity: 1, detectedAt: -1, _id: -1 });
attackSchema.index({ investigationStatus: 1, detectedAt: -1, _id: -1 });

/**
 * Invariant: Do NOT add automatic TTL deletion to the attacks collection.
 * Attacks represent authoritative security telemetry and forensic evidence.
 */

export const Attack = mongoose.model<AttackDocument>('Attack', attackSchema);
