export enum AttackType {
  NORMAL = 'NORMAL',
  SQL_INJECTION = 'SQL_INJECTION',
  XSS = 'XSS',
  BRUTE_FORCE = 'BRUTE_FORCE',
  OTHER_ANOMALY = 'OTHER_ANOMALY',
}

export enum AttackSeverity {
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL',
}

export enum AttackInvestigationStatus {
  DETECTED = 'DETECTED',
  INVESTIGATING = 'INVESTIGATING',
  CONFIRMED = 'CONFIRMED',
  FALSE_POSITIVE = 'FALSE_POSITIVE',
  CLOSED = 'CLOSED',
}

export enum OutboxStatus {
  PENDING = 'PENDING',
  CLAIMED = 'CLAIMED',
  PROCESSED = 'PROCESSED',
  FAILED = 'FAILED',
  DEAD_LETTER = 'DEAD_LETTER',
}

export enum OutboxEventType {
  ATTACK_INGESTED = 'ATTACK_INGESTED',
}

/**
 * Authoritative investigation lifecycle state machine transitions (Q6).
 * DETECTED -> INVESTIGATING -> CONFIRMED / FALSE_POSITIVE -> CLOSED.
 */
export const ALLOWED_INVESTIGATION_TRANSITIONS: Readonly<
  Record<AttackInvestigationStatus, readonly AttackInvestigationStatus[]>
> = {
  [AttackInvestigationStatus.DETECTED]: [AttackInvestigationStatus.INVESTIGATING],
  [AttackInvestigationStatus.INVESTIGATING]: [
    AttackInvestigationStatus.CONFIRMED,
    AttackInvestigationStatus.FALSE_POSITIVE,
  ],
  [AttackInvestigationStatus.CONFIRMED]: [AttackInvestigationStatus.CLOSED],
  [AttackInvestigationStatus.FALSE_POSITIVE]: [AttackInvestigationStatus.CLOSED],
  [AttackInvestigationStatus.CLOSED]: [],
};

export const isValidInvestigationTransition = (
  current: AttackInvestigationStatus,
  target: AttackInvestigationStatus
): boolean => {
  const allowed = ALLOWED_INVESTIGATION_TRANSITIONS[current];
  return Array.isArray(allowed) && allowed.includes(target);
};
