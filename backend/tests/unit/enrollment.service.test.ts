import fs from 'node:fs';
import path from 'node:path';
import mongoose from 'mongoose';
import {
  issueEnrollmentToken,
  enrollNodeWithCsr,
  reconcileNodeEnrollment,
} from '../../src/modules/node/enrollment.service.js';
import { Node } from '../../src/modules/node/node.model.js';
import {
  EnrollmentToken,
  EnrollmentTokenStatus,
} from '../../src/modules/node/enrollmentToken.model.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import {
  setCaClient,
  type ICaClient,
  HttpPrivateCaClient,
} from '../../src/services/ca.service.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('Enrollment Service (Unit: enrollment.service.ts)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const nodeObjectId = new mongoose.Types.ObjectId();
  const fixturesDir = path.resolve(__dirname, '../fixtures/pki');
  const rootPem = fs.readFileSync(path.join(fixturesDir, 'root-ca.crt'), 'utf8');
  const validLeafPem = fs.readFileSync(path.join(fixturesDir, 'valid-node-sensor.crt'), 'utf8');
  const validCsrPem = fs.readFileSync(path.join(fixturesDir, 'valid-node-sensor.csr'), 'utf8');

  let mockCaClient: jest.Mocked<ICaClient>;

  beforeEach(() => {
    jest.clearAllMocks();
    mockCaClient = {
      issueCertificate: jest.fn().mockResolvedValue({
        certificate: validLeafPem,
        caChain: rootPem,
        serialNumber: '02000000000000000000000000000002',
        fingerprintSha256: '55e89dc2b513c202cd0cd93383dbbc9da13d4fd0d27ade7e08f28673e06a3564',
        expiresAt: new Date(Date.now() + 90 * 86400000),
      }),
      getCertificateByIdempotencyKey: jest.fn().mockResolvedValue(null),
      revokeCertificate: jest.fn().mockResolvedValue({
        revoked: true,
        revokedAt: new Date(),
      }),
    };
    setCaClient(mockCaClient);
  });

  afterEach(() => {
    setCaClient(new HttpPrivateCaClient());
    jest.restoreAllMocks();
  });

  describe('issueEnrollmentToken', () => {
    it('successfully generates a one-time enrollment token for a PENDING_ENROLLMENT node', async () => {
      const mockNode = {
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
      };

      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);
      jest.spyOn(EnrollmentToken, 'updateMany').mockResolvedValue({ modifiedCount: 1 } as any);
      const createSpy = jest.spyOn(EnrollmentToken, 'create').mockResolvedValue({} as any);

      const result = await issueEnrollmentToken('edge-sensor-east-01', adminId);

      expect(result.nodeId).toBe('edge-sensor-east-01');
      expect(result.enrollmentToken).toMatch(/^fids_enr_[a-f0-9]{64}$/);
      expect(result.expiresAt.getTime()).toBeGreaterThan(Date.now());
      expect(EnrollmentToken.updateMany).toHaveBeenCalledWith(
        { nodeId: 'edge-sensor-east-01', status: EnrollmentTokenStatus.ISSUED },
        { $set: { status: EnrollmentTokenStatus.REVOKED } }
      );
      expect(createSpy).toHaveBeenCalled();
    });

    it('rejects token issuance when node is not found', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue(null);

      await expect(
        issueEnrollmentToken('non-existent-node', adminId)
      ).rejects.toThrow(ApiError);
    });

    it('rejects token issuance when node is ACTIVE', async () => {
      const mockNode = {
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);

      await expect(
        issueEnrollmentToken('edge-sensor-east-01', adminId)
      ).rejects.toThrow(ApiError);
    });

    it('rejects token issuance when node is SUSPENDED or REVOKED', async () => {
      const mockNode = {
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.REVOKED,
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);

      await expect(
        issueEnrollmentToken('edge-sensor-east-01', adminId)
      ).rejects.toThrow(ApiError);
    });
  });

  describe('enrollNodeWithCsr', () => {
    const rawToken = 'fids_enr_' + 'a'.repeat(64);

    it('successfully processes CSR, verifies certificate, binds fingerprint, and activates node', async () => {
      const mockTokenDoc = {
        _id: new mongoose.Types.ObjectId(),
        nodeId: 'edge-sensor-east-01',
        nodeObjectId,
        idempotencyKey: 'fids_ca_idem_123',
        status: EnrollmentTokenStatus.CLAIMED,
      };

      const mockNode = {
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
      };

      const updatedNode = {
        ...mockNode,
        certFingerprint: '55e89dc2b513c202cd0cd93383dbbc9da13d4fd0d27ade7e08f28673e06a3564',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        enrolledAt: new Date(),
        tags: [],
      };

      jest.spyOn(EnrollmentToken, 'findOneAndUpdate').mockResolvedValue(mockTokenDoc as any);
      jest.spyOn(EnrollmentToken, 'findOne').mockResolvedValue(mockTokenDoc as any);
      jest.spyOn(Node, 'findById').mockResolvedValue(mockNode as any);
      jest.spyOn(EnrollmentToken, 'findByIdAndUpdate').mockResolvedValue({} as any);
      jest.spyOn(Node, 'findOneAndUpdate').mockResolvedValue(updatedNode as any);

      const result = await enrollNodeWithCsr({
        enrollmentToken: rawToken,
        csr: validCsrPem,
        claimedNodeId: 'edge-sensor-east-01',
      });

      expect(result.fingerprint).toMatch(/^[a-f0-9]{64}$/);
      expect(result.node.lifecycleStatus).toBe(NodeLifecycleStatus.ACTIVE);
      expect(mockCaClient.getCertificateByIdempotencyKey).toHaveBeenCalledWith('fids_ca_idem_123');
      expect(mockCaClient.issueCertificate).toHaveBeenCalledWith(
        expect.objectContaining({
          nodeId: 'edge-sensor-east-01',
          idempotencyKey: 'fids_ca_idem_123',
        })
      );
      expect(EnrollmentToken.findOneAndUpdate).toHaveBeenCalledWith(
        expect.objectContaining({ _id: mockTokenDoc._id }),
        expect.objectContaining({
          $set: expect.objectContaining({ status: EnrollmentTokenStatus.COMPLETED }),
        })
      );
    });

    it('rejects if claimedNodeId does not match token binding', async () => {
      const mockTokenDoc = {
        _id: new mongoose.Types.ObjectId(),
        nodeId: 'edge-sensor-east-01',
        nodeObjectId,
      };

      jest.spyOn(EnrollmentToken, 'findOneAndUpdate').mockResolvedValue(mockTokenDoc as any);

      await expect(
        enrollNodeWithCsr({
          enrollmentToken: rawToken,
          csr: validCsrPem,
          claimedNodeId: 'attacker-spoofed-node',
        })
      ).rejects.toThrow(ApiError);
    });

    it('rejects if target node is not PENDING_ENROLLMENT', async () => {
      const mockTokenDoc = {
        _id: new mongoose.Types.ObjectId(),
        nodeId: 'edge-sensor-east-01',
        nodeObjectId,
      };

      const mockNode = {
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
      };

      jest.spyOn(EnrollmentToken, 'findOneAndUpdate').mockResolvedValue(mockTokenDoc as any);
      jest.spyOn(Node, 'findById').mockResolvedValue(mockNode as any);

      await expect(
        enrollNodeWithCsr({
          enrollmentToken: rawToken,
          csr: validCsrPem,
        })
      ).rejects.toThrow(ApiError);
    });

    it('rejects concurrent enrollment if an active claim lock is currently held', async () => {
      jest.spyOn(EnrollmentToken, 'findOneAndUpdate').mockResolvedValue(null);
      jest.spyOn(EnrollmentToken, 'findOne').mockResolvedValue({
        status: EnrollmentTokenStatus.CLAIMED,
        expiresAt: new Date(Date.now() + 600000),
        lockExpiresAt: new Date(Date.now() + 30000), // Active lock
      } as any);

      await expect(
        enrollNodeWithCsr({
          enrollmentToken: rawToken,
          csr: validCsrPem,
        })
      ).rejects.toThrow(ApiError);
    });

    it('handles ambiguous CA timeout by marking CA_TIMEOUT and does not blindly re-issue', async () => {
      const mockTokenDoc = {
        _id: new mongoose.Types.ObjectId(),
        nodeId: 'edge-sensor-east-01',
        nodeObjectId,
        idempotencyKey: 'fids_ca_idem_123',
        status: EnrollmentTokenStatus.CLAIMED,
      };

      const mockNode = {
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
      };

      jest.spyOn(EnrollmentToken, 'findOneAndUpdate').mockResolvedValue(mockTokenDoc as any);
      jest.spyOn(Node, 'findById').mockResolvedValue(mockNode as any);
      jest.spyOn(EnrollmentToken, 'findByIdAndUpdate').mockResolvedValue({} as any);

      mockCaClient.issueCertificate.mockRejectedValueOnce(
        ApiError.serviceUnavailable('Connection timeout')
      );

      await expect(
        enrollNodeWithCsr({
          enrollmentToken: rawToken,
          csr: validCsrPem,
        })
      ).rejects.toThrow(ApiError);

      expect(EnrollmentToken.findByIdAndUpdate).toHaveBeenCalledWith(
        mockTokenDoc._id,
        expect.objectContaining({ status: EnrollmentTokenStatus.CA_TIMEOUT })
      );
    });

    it('prevents a resumed worker holding an expired lock from revoking a newly completed certificate by a concurrent worker', async () => {
      const tokenId = new mongoose.Types.ObjectId();
      const mockTokenDoc = {
        _id: tokenId,
        nodeId: 'edge-sensor-east-01',
        nodeObjectId,
        idempotencyKey: 'fids_ca_idem_123',
        status: EnrollmentTokenStatus.CLAIMED,
      };

      // Worker A claims token initially
      jest.spyOn(EnrollmentToken, 'findOneAndUpdate').mockResolvedValue(mockTokenDoc as any);
      jest.spyOn(Node, 'findById').mockResolvedValue({
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
      } as any);

      // Simulate Worker B overtaking Worker A while Worker A was waiting on CA:
      // When Worker A calls EnrollmentToken.findOne to verify claim ownership before binding,
      // the claim has been superseded (claimId does not match)
      jest.spyOn(EnrollmentToken, 'findOne').mockResolvedValue(null);

      // Node is now ACTIVE with Worker B's bound certificate
      jest.spyOn(Node, 'findOneAndUpdate').mockResolvedValue(null);
      jest.spyOn(Node, 'findOne').mockResolvedValue({
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        certFingerprint: '55e89dc2b513c202cd0cd93383dbbc9da13d4fd0d27ade7e08f28673e06a3564',
        certSerial: '02000000000000000000000000000002',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
      } as any);

      await expect(
        enrollNodeWithCsr({
          enrollmentToken: rawToken,
          csr: validCsrPem,
        })
      ).rejects.toThrow(ApiError);

      // CRITICAL ASSERTION: Worker A must NOT invoke CA certificate revocation!
      expect(mockCaClient.revokeCertificate).not.toHaveBeenCalled();
    });
  });

  describe('reconcileNodeEnrollment', () => {
    it('returns reconciled when no pending actions exist', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue({
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
      } as any);
      jest.spyOn(EnrollmentToken, 'findOne').mockResolvedValue(null);

      const result = await reconcileNodeEnrollment('edge-sensor-east-01', adminId);
      expect(result.reconciled).toBe(true);
      expect(result.message).toContain('No pending enrollment reconciliation');
    });

    it('retries pending certificate revocation directly on Node when node.revocationPending is true', async () => {
      const mockNode = {
        nodeId: 'edge-sensor-east-01',
        certSerial: '02000000000000000000000000000002',
        revocationPending: true,
        lifecycleStatus: NodeLifecycleStatus.REVOKED,
        save: jest.fn().mockResolvedValue({}),
      };

      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);

      const result = await reconcileNodeEnrollment('edge-sensor-east-01', adminId);

      expect(mockCaClient.revokeCertificate).toHaveBeenCalledWith({
        serialNumber: '02000000000000000000000000000002',
        reason: 'cessationOfOperation',
      });
      expect(mockNode.revocationPending).toBe(false);
      expect(result.reconciled).toBe(true);
      expect(result.message).toContain('Pending node certificate revocation successfully executed');
    });

    it('retries pending certificate revocation at CA', async () => {
      const mockToken = {
        nodeId: 'edge-sensor-east-01',
        revocationPending: true,
        issuedCertSerial: '02000000000000000000000000000002',
        save: jest.fn().mockResolvedValue({}),
      };

      jest.spyOn(Node, 'findOne').mockResolvedValue({
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
      } as any);
      jest.spyOn(EnrollmentToken, 'findOne').mockResolvedValue(mockToken as any);

      const result = await reconcileNodeEnrollment('edge-sensor-east-01', adminId);

      expect(mockCaClient.revokeCertificate).toHaveBeenCalledWith({
        serialNumber: '02000000000000000000000000000002',
        reason: 'cessationOfOperation',
      });
      expect(mockToken.revocationPending).toBe(false);
      expect(result.reconciled).toBe(true);
    });
  });
});
