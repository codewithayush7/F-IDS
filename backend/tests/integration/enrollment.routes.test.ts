import fs from 'node:fs';
import path from 'node:path';
import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/app.js';
import { User } from '../../src/modules/auth/auth.model.js';
import { Node } from '../../src/modules/node/node.model.js';
import { EnrollmentToken } from '../../src/modules/node/enrollmentToken.model.js';
import { UserRole } from '../../src/constants/role.constants.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import { signAccessToken } from '../../src/utils/generateToken.js';
import {
  setCaClient,
  type ICaClient,
  HttpPrivateCaClient,
} from '../../src/services/ca.service.js';
import { envConfig } from '../../src/configs/env.config.js';

describe('Node Enrollment Routes (Integration)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const analystId = new mongoose.Types.ObjectId().toString();
  const nodeObjectId = new mongoose.Types.ObjectId();
  const fixturesDir = path.resolve(__dirname, '../fixtures/pki');
  const rootPem = fs.readFileSync(path.join(fixturesDir, 'root-ca.crt'), 'utf8');
  const validLeafPem = fs.readFileSync(path.join(fixturesDir, 'valid-node-sensor.crt'), 'utf8');
  const validCsrPem = fs.readFileSync(path.join(fixturesDir, 'valid-node-sensor.csr'), 'utf8');

  let adminToken: string;
  let analystToken: string;
  let mockCaClient: jest.Mocked<ICaClient>;

  const app = createApp({
    checkMongoHealth: async () => ({
      status: 'up',
      connected: true,
      readyState: 1,
      supportsTransactions: false,
    }),
    checkRedisHealth: async () => ({
      status: 'up',
      connected: true,
    }),
  });

  beforeAll(() => {
    adminToken = signAccessToken({
      userId: adminId,
      role: UserRole.SECURITY_ADMIN,
    });
    analystToken = signAccessToken({
      userId: analystId,
      role: UserRole.SECURITY_ANALYST,
    });
  });

  beforeEach(() => {
    jest.clearAllMocks();

    (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
      const idStr = id?.toString();
      if (idStr === adminId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(adminId),
          email: 'admin@fids.internal',
          role: UserRole.SECURITY_ADMIN,
          isActive: true,
        });
      }
      if (idStr === analystId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(analystId),
          email: 'analyst@fids.internal',
          role: UserRole.SECURITY_ANALYST,
          isActive: true,
        });
      }
      return Promise.resolve(null);
    });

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

  describe('Administrative Route: POST /api/v1/nodes/:id/enrollment-token', () => {
    it('denies unauthenticated access with 401 Unauthorized', async () => {
      const res = await request(app).post('/api/v1/nodes/edge-sensor-east-01/enrollment-token');
      expect(res.status).toBe(401);
    });

    it('denies Security Analyst access with 403 Forbidden', async () => {
      const res = await request(app)
        .post('/api/v1/nodes/edge-sensor-east-01/enrollment-token')
        .set('Authorization', `Bearer ${analystToken}`);
      expect(res.status).toBe(403);
    });

    it('allows Security Admin to issue a one-time enrollment token', async () => {
      const mockNode = {
        _id: nodeObjectId,
        nodeId: 'edge-sensor-east-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
      };

      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);
      jest.spyOn(EnrollmentToken, 'updateMany').mockResolvedValue({ modifiedCount: 0 } as any);
      jest.spyOn(EnrollmentToken, 'create').mockResolvedValue({} as any);

      const res = await request(app)
        .post('/api/v1/nodes/edge-sensor-east-01/enrollment-token')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.data.nodeId).toBe('edge-sensor-east-01');
      expect(res.body.data.enrollmentToken).toMatch(/^fids_enr_[a-f0-9]{64}$/);
      expect(res.body.data.expiresAt).toBeDefined();
    });
  });

  describe('Machine Ingress Route: POST /api/v1/nodes/ingress/enroll', () => {
    const rawToken = 'fids_enr_' + 'c'.repeat(64);

    it('rejects malformed enrollment payload with 400 Validation Error', async () => {
      const res = await request(app)
        .post('/api/v1/nodes/ingress/enroll')
        .send({
          enrollmentToken: 'invalid_format',
          csr: 'invalid_csr',
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });

    it('successfully enrolls edge node with valid token and CSR', async () => {
      const mockTokenDoc = {
        _id: new mongoose.Types.ObjectId(),
        nodeId: 'edge-sensor-east-01',
        nodeObjectId,
        idempotencyKey: 'fids_ca_idem_999',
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

      const res = await request(app)
        .post('/api/v1/nodes/ingress/enroll')
        .send({
          enrollmentToken: rawToken,
          csr: validCsrPem,
          nodeId: 'edge-sensor-east-01',
        });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.certificate).toBeDefined();
      expect(res.body.data.fingerprint).toMatch(/^[a-f0-9]{64}$/);
      expect(res.body.data.node.lifecycleStatus).toBe(NodeLifecycleStatus.ACTIVE);
    });

    it('rejects replay attempts with 401 Unauthorized', async () => {
      jest.spyOn(EnrollmentToken, 'findOneAndUpdate').mockResolvedValue(null);
      jest.spyOn(EnrollmentToken, 'findOne').mockResolvedValue(null);

      const res = await request(app)
        .post('/api/v1/nodes/ingress/enroll')
        .send({
          enrollmentToken: rawToken,
          csr: validCsrPem,
        });

      expect(res.status).toBe(401);
      expect(res.body.message).toContain('Invalid, expired, or previously used');
    });
  });

  describe('Host-Level Route Separation', () => {
    const originalSeparation = envConfig.ENFORCE_HOST_SEPARATION;

    afterEach(() => {
      (envConfig as any).ENFORCE_HOST_SEPARATION = originalSeparation;
    });

    it('fails closed with 404 when machine ingress /enroll is called on human admin host', async () => {
      (envConfig as any).ENFORCE_HOST_SEPARATION = true;

      const res = await request(app)
        .post('/api/v1/nodes/ingress/enroll')
        .set('Host', 'admin.fids.internal')
        .send({
          enrollmentToken: 'fids_enr_' + 'd'.repeat(64),
          csr: validCsrPem,
        });

      expect(res.status).toBe(404);
      expect(res.body.message).toBe('Endpoint not found');
    });

    it('fails closed with 404 when administrative route is called on node ingress host', async () => {
      (envConfig as any).ENFORCE_HOST_SEPARATION = true;

      const res = await request(app)
        .post('/api/v1/nodes/edge-sensor-east-01/enrollment-token')
        .set('Host', 'nodes.fids.internal')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(404);
      expect(res.body.message).toBe('Endpoint not found');
    });
  });
});
