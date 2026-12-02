import {
  AttackType,
  AttackSeverity,
  AttackInvestigationStatus,
  OutboxStatus,
  ALLOWED_INVESTIGATION_TRANSITIONS,
  isValidInvestigationTransition,
} from '../../src/constants/attack.constants.js';
import {
  attackIngestSchema,
  attackQuerySchema,
  attackIdParamSchema,
  investigationUpdateSchema,
  outboxIdParamSchema,
  encodeCursor,
  decodeCursor,
} from '../../src/modules/attack/attack.validator.js';

describe('Attack Constants & Investigation State Machine', () => {
  it('should define the authoritative 5-class baseline enum values', () => {
    expect(AttackType.NORMAL).toBe('NORMAL');
    expect(AttackType.SQL_INJECTION).toBe('SQL_INJECTION');
    expect(AttackType.XSS).toBe('XSS');
    expect(AttackType.BRUTE_FORCE).toBe('BRUTE_FORCE');
    expect(AttackType.OTHER_ANOMALY).toBe('OTHER_ANOMALY');

    // Verify unapproved types are NOT part of the enum
    const values = Object.values(AttackType) as string[];
    expect(values).not.toContain('DOS_FLOOD');
    expect(values).not.toContain('PORT_SCAN');
  });

  it('should enforce allowed investigation transitions strictly (Q6)', () => {
    expect(
      isValidInvestigationTransition(
        AttackInvestigationStatus.DETECTED,
        AttackInvestigationStatus.INVESTIGATING
      )
    ).toBe(true);

    expect(
      isValidInvestigationTransition(
        AttackInvestigationStatus.INVESTIGATING,
        AttackInvestigationStatus.CONFIRMED
      )
    ).toBe(true);

    expect(
      isValidInvestigationTransition(
        AttackInvestigationStatus.INVESTIGATING,
        AttackInvestigationStatus.FALSE_POSITIVE
      )
    ).toBe(true);

    expect(
      isValidInvestigationTransition(
        AttackInvestigationStatus.CONFIRMED,
        AttackInvestigationStatus.CLOSED
      )
    ).toBe(true);

    expect(
      isValidInvestigationTransition(
        AttackInvestigationStatus.FALSE_POSITIVE,
        AttackInvestigationStatus.CLOSED
      )
    ).toBe(true);

    // Disallowed jumps: DETECTED directly to CLOSED
    expect(
      isValidInvestigationTransition(
        AttackInvestigationStatus.DETECTED,
        AttackInvestigationStatus.CLOSED
      )
    ).toBe(false);

    // Disallowed transition from terminal CLOSED state
    expect(
      isValidInvestigationTransition(
        AttackInvestigationStatus.CLOSED,
        AttackInvestigationStatus.INVESTIGATING
      )
    ).toBe(false);
  });
});

describe('Attack Ingestion Validation Schema (attackIngestSchema)', () => {
  const validPayload = {
    eventId: 'evt_edge01_1717000000000_abc1',
    attackType: AttackType.SQL_INJECTION,
    severity: AttackSeverity.HIGH,
    confidence: 0.985,
    modelVersion: 'logistic_regression_v1.0.0',
    sourceIp: '192.168.1.105',
    destinationIp: '10.0.0.1',
    destinationPort: 443,
    protocol: 'TCP',
    detectedAt: '2026-10-29T20:30:00.000Z',
    payloadSummary: {
      uri: '/api/users/login?redirect=admin',
      method: 'POST',
      matchedRule: 'SQLI_TAUTOLOGY',
      entropy: 4.39,
    },
    flowMetrics: {
      flowDurationMs: 120,
      packetCount: 15,
      byteCount: 2048,
      packetDropRatio: 0.0,
    },
  };

  it('should accept a completely valid ingestion payload', () => {
    const parsed = attackIngestSchema.parse(validPayload);
    expect(parsed.eventId).toBe('evt_edge01_1717000000000_abc1');
    expect(parsed.attackType).toBe(AttackType.SQL_INJECTION);
    expect(parsed.confidence).toBe(0.985);
  });

  it('should accept an event with a legacy or older modelVersion (Q45, Q51, Q70)', () => {
    const legacyPayload = {
      ...validPayload,
      modelVersion: 'initial_model_v0.1.0-alpha',
    };
    const parsed = attackIngestSchema.parse(legacyPayload);
    expect(parsed.modelVersion).toBe('initial_model_v0.1.0-alpha');
  });

  it('should reject unapproved attack types such as DOS_FLOOD or PORT_SCAN', () => {
    const invalidTypePayload = {
      ...validPayload,
      attackType: 'DOS_FLOOD',
    };
    expect(() => attackIngestSchema.parse(invalidTypePayload)).toThrow();

    const invalidTypePayload2 = {
      ...validPayload,
      attackType: 'PORT_SCAN',
    };
    expect(() => attackIngestSchema.parse(invalidTypePayload2)).toThrow();
  });

  it('should reject invalid confidence scores (< 0 or > 1)', () => {
    expect(() =>
      attackIngestSchema.parse({ ...validPayload, confidence: 1.5 })
    ).toThrow();
    expect(() =>
      attackIngestSchema.parse({ ...validPayload, confidence: -0.1 })
    ).toThrow();
  });

  it('should reject invalid IP addresses', () => {
    expect(() =>
      attackIngestSchema.parse({ ...validPayload, sourceIp: 'invalid-ip' })
    ).toThrow();
    expect(() =>
      attackIngestSchema.parse({ ...validPayload, destinationIp: '999.999.999.999' })
    ).toThrow();
  });

  it('should reject invalid port numbers', () => {
    expect(() =>
      attackIngestSchema.parse({ ...validPayload, destinationPort: 0 })
    ).toThrow();
    expect(() =>
      attackIngestSchema.parse({ ...validPayload, destinationPort: 70000 })
    ).toThrow();
  });

  it('should reject unknown extra fields due to strict validation', () => {
    expect(() =>
      attackIngestSchema.parse({ ...validPayload, unknownField: 'malicious' })
    ).toThrow();
  });
});

describe('Attack Query Validation Schema (attackQuerySchema)', () => {
  it('should apply default limit (20) and sort (desc) when not provided', () => {
    const parsed = attackQuerySchema.parse({});
    expect(parsed.limit).toBe(20);
    expect(parsed.sort).toBe('desc');
  });

  it('should accept valid filters and pagination bounds', () => {
    const parsed = attackQuerySchema.parse({
      nodeId: 'sensor-node-01',
      attackType: AttackType.BRUTE_FORCE,
      severity: AttackSeverity.CRITICAL,
      investigationStatus: AttackInvestigationStatus.INVESTIGATING,
      startDate: '2026-10-01T00:00:00.000Z',
      endDate: '2026-10-29T23:59:59.000Z',
      limit: 50,
      sort: 'asc',
    });

    expect(parsed.nodeId).toBe('sensor-node-01');
    expect(parsed.limit).toBe(50);
    expect(parsed.sort).toBe('asc');
  });

  it('should reject startDate greater than endDate', () => {
    expect(() =>
      attackQuerySchema.parse({
        startDate: '2026-10-30T00:00:00.000Z',
        endDate: '2026-10-01T00:00:00.000Z',
      })
    ).toThrow(/startDate must be before or equal to endDate/);
  });

  it('should reject limit exceeding maximum bound (> 100)', () => {
    expect(() => attackQuerySchema.parse({ limit: 500 })).toThrow();
  });
});

describe('Attack Investigation Update Schema', () => {
  it('should accept a valid investigation update with a sufficient reason', () => {
    const parsed = investigationUpdateSchema.parse({
      status: AttackInvestigationStatus.CONFIRMED,
      reason: 'Confirmed manual SQL injection via sqlmap payload signatures in URI.',
      notes: 'Incident escalated to SOC team for IP firewall block.',
    });

    expect(parsed.status).toBe(AttackInvestigationStatus.CONFIRMED);
    expect(parsed.reason).toContain('Confirmed manual SQL injection');
  });

  it('should reject updates without a reason or with a reason shorter than 5 chars', () => {
    expect(() =>
      investigationUpdateSchema.parse({
        status: AttackInvestigationStatus.CLOSED,
        reason: 'done',
      })
    ).toThrow(/at least 5 characters/);
  });
});

describe('Cursor Encoding and Decoding (Q11)', () => {
  it('should encode and decode an attack cursor deterministically', () => {
    const rawPayload = {
      id: '653b8f1a8e2b3c4d5e6f7a8b',
      detectedAt: '2026-10-29T20:30:00.000Z',
    };

    const encoded = encodeCursor(rawPayload);
    expect(typeof encoded).toBe('string');
    expect(encoded.length).toBeGreaterThan(0);

    const decoded = decodeCursor(encoded);
    expect(decoded.id).toBe(rawPayload.id);
    expect(decoded.detectedAt).toBe(rawPayload.detectedAt);
  });

  it('should throw an error when decoding an invalid or tampered cursor', () => {
    expect(() => decodeCursor('invalid-base64-string!!')).toThrow(
      'Invalid pagination cursor'
    );

    const tamperedPayload = Buffer.from(
      JSON.stringify({ id: 'not-an-objectid', detectedAt: 'bad-date' })
    ).toString('base64url');

    expect(() => decodeCursor(tamperedPayload)).toThrow(
      'Invalid pagination cursor'
    );
  });
});

describe('ID Parameter Validation Schemas', () => {
  it('should accept a valid 24-character hexadecimal MongoDB ObjectId', () => {
    const validId = '507f1f77bcf86cd799439011';
    expect(attackIdParamSchema.parse({ id: validId })).toEqual({ id: validId });
    expect(outboxIdParamSchema.parse({ id: validId })).toEqual({ id: validId });
  });

  it('should reject invalid ObjectIds', () => {
    expect(() => attackIdParamSchema.parse({ id: 'invalid-id-too-short' })).toThrow();
    expect(() => outboxIdParamSchema.parse({ id: '507f1f77bcf86cd7994390zz' })).toThrow();
  });
});

