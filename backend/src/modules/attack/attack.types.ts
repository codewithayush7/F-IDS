import type { Types } from 'mongoose';
import {
  AttackType,
  AttackSeverity,
  AttackInvestigationStatus,
  OutboxStatus,
  OutboxEventType,
} from '../../constants/attack.constants.js';

export {
  AttackType,
  AttackSeverity,
  AttackInvestigationStatus,
  OutboxStatus,
  OutboxEventType,
};

export interface PayloadSummary {
  uri?: string;
  method?: string;
  matchedRule?: string;
  entropy?: number;
  rawSampleSnippet?: string;
}

export interface FlowMetrics {
  flowDurationMs?: number;
  packetCount?: number;
  byteCount?: number;
  packetDropRatio?: number;
}

export interface AttackIngestInput {
  eventId: string;
  attackType: AttackType;
  severity: AttackSeverity;
  confidence: number;
  modelVersion: string;
  sourceIp: string;
  destinationIp?: string;
  destinationPort?: number;
  protocol?: string;
  detectedAt: string;
  nodeId?: string; // If supplied in client body, must match authenticated cert nodeId
  payloadSummary?: PayloadSummary;
  flowMetrics?: FlowMetrics;
}

export interface IAttack {
  _id: Types.ObjectId;
  eventId: string;
  nodeId: string;
  attackType: AttackType;
  severity: AttackSeverity;
  confidence: number;
  modelVersion: string;
  sourceIp: string;
  destinationIp?: string;
  destinationPort?: number;
  protocol?: string;
  detectedAt: Date;
  investigationStatus: AttackInvestigationStatus;
  investigationNotes?: string;
  investigatedBy?: Types.ObjectId;
  investigatedAt?: Date;
  payloadSummary?: PayloadSummary;
  flowMetrics?: FlowMetrics;
  createdAt: Date;
  updatedAt: Date;
}

export interface AttackQueryFilters {
  nodeId?: string;
  attackType?: AttackType;
  severity?: AttackSeverity;
  investigationStatus?: AttackInvestigationStatus;
  startDate?: Date;
  endDate?: Date;
  cursor?: string;
  limit: number;
  sort: 'asc' | 'desc';
}

export interface AttackCursorPayload {
  id: string;
  detectedAt: string;
}

export interface PaginatedAttacksResult {
  items: IAttack[];
  nextCursor?: string;
  hasMore: boolean;
}

export interface InvestigationUpdateInput {
  status: AttackInvestigationStatus;
  reason: string;
  notes?: string;
}

