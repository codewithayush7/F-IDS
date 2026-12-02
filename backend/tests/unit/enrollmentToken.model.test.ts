import mongoose from 'mongoose';
import {
  EnrollmentToken,
  EnrollmentTokenStatus,
} from '../../src/modules/node/enrollmentToken.model.js';

describe('EnrollmentToken Model and Schema (enrollmentToken.model.ts)', () => {
  const validObjectId = new mongoose.Types.ObjectId();
  const validAdminId = new mongoose.Types.ObjectId();

  it('validates a valid EnrollmentToken document with defaults', () => {
    const doc = new EnrollmentToken({
      tokenHash: 'a'.repeat(64),
      nodeId: 'sensor-edge-01',
      nodeObjectId: validObjectId,
      issuedBy: validAdminId,
      idempotencyKey: 'fids_ca_idem_1234567890',
      expiresAt: new Date(Date.now() + 900000),
    });

    const error = doc.validateSync();
    expect(error).toBeUndefined();
    expect(doc.status).toBe(EnrollmentTokenStatus.ISSUED);
    expect(doc.claimId).toBeNull();
    expect(doc.claimedAt).toBeNull();
    expect(doc.lockExpiresAt).toBeNull();
    expect(doc.caSubmittedAt).toBeNull();
    expect(doc.consumedAt).toBeNull();
    expect(doc.consumedByIp).toBeNull();
    expect(doc.issuedCertFingerprint).toBeNull();
    expect(doc.issuedCertSerial).toBeNull();
    expect(doc.failureReason).toBeNull();
    expect(doc.revocationPending).toBe(false);
    expect(doc.revocationError).toBeNull();
    expect(doc.revocationRetries).toBe(0);
  });

  describe('Required field validation', () => {
    it('requires tokenHash', () => {
      const doc = new EnrollmentToken({
        nodeId: 'sensor-edge-01',
        nodeObjectId: validObjectId,
        issuedBy: validAdminId,
        idempotencyKey: 'fids_ca_idem_123',
        expiresAt: new Date(),
      });
      const error = doc.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.tokenHash).toBeDefined();
    });

    it('requires nodeId', () => {
      const doc = new EnrollmentToken({
        tokenHash: 'b'.repeat(64),
        nodeObjectId: validObjectId,
        issuedBy: validAdminId,
        idempotencyKey: 'fids_ca_idem_123',
        expiresAt: new Date(),
      });
      const error = doc.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.nodeId).toBeDefined();
    });

    it('requires nodeObjectId', () => {
      const doc = new EnrollmentToken({
        tokenHash: 'c'.repeat(64),
        nodeId: 'sensor-edge-01',
        issuedBy: validAdminId,
        idempotencyKey: 'fids_ca_idem_123',
        expiresAt: new Date(),
      });
      const error = doc.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.nodeObjectId).toBeDefined();
    });

    it('requires issuedBy', () => {
      const doc = new EnrollmentToken({
        tokenHash: 'd'.repeat(64),
        nodeId: 'sensor-edge-01',
        nodeObjectId: validObjectId,
        idempotencyKey: 'fids_ca_idem_123',
        expiresAt: new Date(),
      });
      const error = doc.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.issuedBy).toBeDefined();
    });

    it('requires idempotencyKey', () => {
      const doc = new EnrollmentToken({
        tokenHash: 'e'.repeat(64),
        nodeId: 'sensor-edge-01',
        nodeObjectId: validObjectId,
        issuedBy: validAdminId,
        expiresAt: new Date(),
      });
      const error = doc.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.idempotencyKey).toBeDefined();
    });

    it('requires expiresAt', () => {
      const doc = new EnrollmentToken({
        tokenHash: 'f'.repeat(64),
        nodeId: 'sensor-edge-01',
        nodeObjectId: validObjectId,
        issuedBy: validAdminId,
        idempotencyKey: 'fids_ca_idem_123',
      });
      const error = doc.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.expiresAt).toBeDefined();
    });
  });

  describe('Status enum constraints', () => {
    it.each(Object.values(EnrollmentTokenStatus))(
      'accepts valid status: %s',
      (status) => {
        const doc = new EnrollmentToken({
          tokenHash: '1'.repeat(64),
          nodeId: 'sensor-edge-01',
          nodeObjectId: validObjectId,
          issuedBy: validAdminId,
          idempotencyKey: 'fids_ca_idem_123',
          expiresAt: new Date(),
          status,
        });
        const error = doc.validateSync();
        expect(error).toBeUndefined();
      }
    );

    it('rejects invalid status values', () => {
      const doc = new EnrollmentToken({
        tokenHash: '2'.repeat(64),
        nodeId: 'sensor-edge-01',
        nodeObjectId: validObjectId,
        issuedBy: validAdminId,
        idempotencyKey: 'fids_ca_idem_123',
        expiresAt: new Date(),
        status: 'INVALID_STATUS' as EnrollmentTokenStatus,
      });
      const error = doc.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.status).toBeDefined();
    });
  });

  describe('Index definitions & TTL Partial Filter Expression', () => {
    it('defines a partial TTL index that excludes documents with revocationPending: true', () => {
      const indexes = EnrollmentToken.schema.indexes();
      const ttlIndex = indexes.find(
        ([fields]) => (fields as any).expiresAt === 1
      );

      expect(ttlIndex).toBeDefined();
      expect(ttlIndex![1]).toEqual(
        expect.objectContaining({
          expireAfterSeconds: 86400,
          partialFilterExpression: { revocationPending: { $ne: true } },
        })
      );
    });
  });
});

