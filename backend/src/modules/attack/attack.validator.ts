import { z } from 'zod';
import {
  AttackType,
  AttackSeverity,
  AttackInvestigationStatus,
} from '../../constants/attack.constants.js';
import type { AttackCursorPayload } from './attack.types.js';

/**
 * Strict ingestion validation schema for edge sensor attack reports (Q1, Q2, Q45, Q70).
 * Matches the authorized 5-class baseline (Normal, SQL Injection, XSS, Brute Force, Other/Anomaly).
 */
export const attackIngestSchema = z
  .object({
    eventId: z
      .string()
      .trim()
      .min(3, 'eventId must be at least 3 characters')
      .max(128, 'eventId must be at most 128 characters'),
    attackType: z.nativeEnum(AttackType, {
      errorMap: () => ({
        message: `attackType must be one of: ${Object.values(AttackType).join(', ')}`,
      }),
    }),
    severity: z.nativeEnum(AttackSeverity, {
      errorMap: () => ({
        message: `severity must be one of: ${Object.values(AttackSeverity).join(', ')}`,
      }),
    }),
    confidence: z
      .number()
      .min(0, 'confidence must be between 0.0 and 1.0')
      .max(1, 'confidence must be between 0.0 and 1.0'),
    modelVersion: z
      .string()
      .trim()
      .min(1, 'modelVersion is required')
      .max(64, 'modelVersion must be at most 64 characters'),
    sourceIp: z.string().trim().ip({ message: 'sourceIp must be a valid IPv4 or IPv6 address' }),
    destinationIp: z
      .string()
      .trim()
      .ip({ message: 'destinationIp must be a valid IPv4 or IPv6 address' })
      .optional(),
    destinationPort: z
      .number()
      .int()
      .min(1, 'destinationPort must be between 1 and 65535')
      .max(65535, 'destinationPort must be between 1 and 65535')
      .optional(),
    protocol: z
      .enum(['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'OTHER'], {
        errorMap: () => ({
          message: 'protocol must be one of TCP, UDP, ICMP, HTTP, HTTPS, OTHER',
        }),
      })
      .optional(),
    detectedAt: z.string().datetime({
      message: 'detectedAt must be a valid ISO 8601 datetime string',
    }),
    nodeId: z
      .string()
      .trim()
      .min(1)
      .max(128)
      .optional(),
    payloadSummary: z
      .object({
        uri: z.string().max(2048).optional(),
        method: z.string().max(16).optional(),
        matchedRule: z.string().max(256).optional(),
        entropy: z.number().min(0).max(8).optional(),
        rawSampleSnippet: z.string().max(4096).optional(),
      })
      .strict()
      .optional(),
    flowMetrics: z
      .object({
        flowDurationMs: z.number().min(0).optional(),
        packetCount: z.number().int().min(0).optional(),
        byteCount: z.number().int().min(0).optional(),
        packetDropRatio: z.number().min(0).max(1).optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export type AttackIngestSchemaType = z.infer<typeof attackIngestSchema>;

/**
 * Query filters validation schema for human analyst attack listing (Q11, Q12).
 * Strictly bounds pagination limits and enforces valid date range constraints.
 */
export const attackQuerySchema = z
  .object({
    nodeId: z.string().trim().min(1).max(128).optional(),
    attackType: z.nativeEnum(AttackType).optional(),
    severity: z.nativeEnum(AttackSeverity).optional(),
    investigationStatus: z.nativeEnum(AttackInvestigationStatus).optional(),
    startDate: z.string().datetime().optional(),
    endDate: z.string().datetime().optional(),
    cursor: z.string().trim().min(1).max(512).optional(),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    sort: z.enum(['asc', 'desc']).default('desc'),
  })
  .refine(
    (data) => {
      if (data.startDate && data.endDate) {
        return new Date(data.startDate).getTime() <= new Date(data.endDate).getTime();
      }
      return true;
    },
    {
      message: 'startDate must be before or equal to endDate',
      path: ['startDate'],
    }
  );

export type AttackQuerySchemaType = z.infer<typeof attackQuerySchema>;

/**
 * Route parameter validation schema for 24-character hexadecimal MongoDB ObjectIds.
 */
export const attackIdParamSchema = z
  .object({
    id: z
      .string()
      .trim()
      .regex(/^[0-9a-fA-F]{24}$/, 'Invalid attack ID: must be a 24-character hex string'),
  })
  .strict();

export type AttackIdParamSchemaType = z.infer<typeof attackIdParamSchema>;

/**
 * Investigation status update validation schema (Q6).
 * Requires explicit reason for auditability.
 */
export const investigationUpdateSchema = z
  .object({
    status: z.nativeEnum(AttackInvestigationStatus, {
      errorMap: () => ({
        message: `status must be one of: ${Object.values(AttackInvestigationStatus).join(', ')}`,
      }),
    }),
    reason: z
      .string()
      .trim()
      .min(5, 'A reason of at least 5 characters is required for audit logging')
      .max(500, 'reason must not exceed 500 characters'),
    notes: z.string().trim().max(2000, 'notes must not exceed 2000 characters').optional(),
  })
  .strict();

export type InvestigationUpdateSchemaType = z.infer<typeof investigationUpdateSchema>;

/**
 * Outbox dead-letter retry route parameter schema.
 */
export const outboxIdParamSchema = z
  .object({
    id: z
      .string()
      .trim()
      .regex(/^[0-9a-fA-F]{24}$/, 'Invalid outbox event ID: must be a 24-character hex string'),
  })
  .strict();

export type OutboxIdParamSchemaType = z.infer<typeof outboxIdParamSchema>;

/**
 * Encodes an attack cursor payload into an opaque base64 string.
 */
export const encodeCursor = (payload: AttackCursorPayload): string => {
  const jsonStr = JSON.stringify(payload);
  return Buffer.from(jsonStr, 'utf-8').toString('base64url');
};

/**
 * Decodes and validates an opaque base64 cursor string into an AttackCursorPayload.
 * Throws a ZodError or ValidationError if the decoded structure is invalid.
 */
export const decodeCursor = (cursor: string): AttackCursorPayload => {
  try {
    const jsonStr = Buffer.from(cursor, 'base64url').toString('utf-8');
    const parsed = JSON.parse(jsonStr);

    const schema = z.object({
      id: z.string().regex(/^[0-9a-fA-F]{24}$/),
      detectedAt: z.string().datetime(),
    });

    return schema.parse(parsed);
  } catch {
    throw new Error('Invalid pagination cursor');
  }
};
