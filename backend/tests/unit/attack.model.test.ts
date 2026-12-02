import mongoose from 'mongoose';
import { Attack } from '../../src/modules/attack/attack.model.js';
import {
  AttackType,
  AttackSeverity,
  AttackInvestigationStatus,
} from '../../src/constants/attack.constants.js';
import { sanitizePayloadSummary } from '../../src/modules/attack/attack.service.js';

describe('Attack Model Schema & Invariants (attack.model.ts)', () => {
  it('should define a unique index on eventId', () => {
    const indexes = Attack.schema.indexes();
    const eventIdIndex = indexes.find(
      ([fields, options]) => fields.eventId === 1 && options?.unique === true
    );
    expect(eventIdIndex).toBeDefined();
  });

  it('should define justified compound indexes for cursor pagination and query filters', () => {
    const indexes = Attack.schema.indexes();

    const hasCursorIndex = indexes.some(
      ([fields]) => fields.detectedAt === -1 && fields._id === -1
    );
    expect(hasCursorIndex).toBe(true);

    const hasNodeFilterIndex = indexes.some(
      ([fields]) => fields.nodeId === 1 && fields.detectedAt === -1 && fields._id === -1
    );
    expect(hasNodeFilterIndex).toBe(true);

    const hasTypeFilterIndex = indexes.some(
      ([fields]) => fields.attackType === 1 && fields.detectedAt === -1 && fields._id === -1
    );
    expect(hasTypeFilterIndex).toBe(true);

    const hasSeverityFilterIndex = indexes.some(
      ([fields]) => fields.severity === 1 && fields.detectedAt === -1 && fields._id === -1
    );
    expect(hasSeverityFilterIndex).toBe(true);

    const hasStatusFilterIndex = indexes.some(
      ([fields]) => fields.investigationStatus === 1 && fields.detectedAt === -1 && fields._id === -1
    );
    expect(hasStatusFilterIndex).toBe(true);
  });

  it('must NOT define any automatic TTL index on the attacks collection', () => {
    const indexes = Attack.schema.indexes();
    const hasTtlIndex = indexes.some(
      ([, options]) => options && typeof options.expireAfterSeconds === 'number'
    );
    expect(hasTtlIndex).toBe(false);
  });

  it('should validate all required fields and default investigationStatus to DETECTED', () => {
    const attackDoc = new Attack({
      eventId: 'evt_test_001',
      nodeId: 'node-edge-01',
      attackType: AttackType.SQL_INJECTION,
      severity: AttackSeverity.CRITICAL,
      confidence: 0.99,
      modelVersion: 'v1.0.0',
      sourceIp: '192.168.1.50',
      detectedAt: new Date(),
    });

    const error = attackDoc.validateSync();
    expect(error).toBeUndefined();
    expect(attackDoc.investigationStatus).toBe(AttackInvestigationStatus.DETECTED);
  });

  it('should reject unapproved attack classification values in Mongoose validation', () => {
    const invalidDoc = new Attack({
      eventId: 'evt_test_002',
      nodeId: 'node-edge-01',
      attackType: 'DOS_FLOOD' as unknown as AttackType,
      severity: AttackSeverity.HIGH,
      confidence: 0.95,
      modelVersion: 'v1.0.0',
      sourceIp: '192.168.1.50',
      detectedAt: new Date(),
    });

    const error = invalidDoc.validateSync();
    expect(error).toBeDefined();
    expect(error?.errors.attackType).toBeDefined();
  });

  it('should sanitize credentials and passwords from payloadSummary before persistence', () => {
    const rawSummary = {
      uri: '/api/login?user=admin&password=SuperSecretPassword123&token=abc123token',
      method: 'POST',
      matchedRule: 'SQLI_UNION',
      entropy: 4.5,
      rawSampleSnippet: '{"username":"admin", "password": "PlainTextPassword"}',
    };

    const sanitized = sanitizePayloadSummary(rawSummary);
    expect(sanitized).toBeDefined();
    expect(sanitized?.uri).not.toContain('SuperSecretPassword123');
    expect(sanitized?.uri).toContain('password=[REDACTED]');
    expect(sanitized?.uri).toContain('token=[REDACTED]');
    expect(sanitized?.rawSampleSnippet).not.toContain('PlainTextPassword');
    expect(sanitized?.rawSampleSnippet).toContain('"password": "[REDACTED]"');
  });
});
