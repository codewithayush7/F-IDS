import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/app.js';
import { User } from '../../src/modules/auth/auth.model.js';
import { Node } from '../../src/modules/node/node.model.js';
import { UserRole } from '../../src/constants/role.constants.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import { signAccessToken } from '../../src/utils/generateToken.js';

describe('Node Administrative Routes (Integration: /api/v1/nodes)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const analystId = new mongoose.Types.ObjectId().toString();
  const mockNodeObjectId = new mongoose.Types.ObjectId().toString();

  let adminToken: string;
  let analystToken: string;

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

    // Default mock user resolver for auth middleware
    (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
      const idStr = id?.toString();
      if (idStr === adminId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(adminId),
          email: 'admin@f-ids.internal',
          role: UserRole.SECURITY_ADMIN,
          isActive: true,
        });
      }
      if (idStr === analystId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(analystId),
          email: 'analyst@f-ids.internal',
          role: UserRole.SECURITY_ANALYST,
          isActive: true,
        });
      }
      return Promise.resolve(null);
    });
  });

  describe('RBAC Route Protection', () => {
    it('denies unauthenticated access to all endpoints with 401 Unauthorized', async () => {
      const endpoints = [
        { method: 'get', url: '/api/v1/nodes' },
        { method: 'get', url: `/api/v1/nodes/${mockNodeObjectId}` },
        { method: 'post', url: '/api/v1/nodes' },
        { method: 'patch', url: `/api/v1/nodes/${mockNodeObjectId}/lifecycle` },
        { method: 'delete', url: `/api/v1/nodes/${mockNodeObjectId}` },
      ];

      for (const ep of endpoints) {
        const res = await (request(app) as any)[ep.method](ep.url);
        expect(res.status).toBe(401);
        expect(res.body.success).toBe(false);
      }
    });

    it('denies Security Analyst access to mutation endpoints with 403 Forbidden', async () => {
      const mutationEndpoints = [
        {
          method: 'post',
          url: '/api/v1/nodes',
          body: { nodeId: 'test-01', hostname: 'host', name: 'name' },
        },
        {
          method: 'patch',
          url: `/api/v1/nodes/${mockNodeObjectId}/lifecycle`,
          body: { lifecycleStatus: NodeLifecycleStatus.SUSPENDED },
        },
        {
          method: 'delete',
          url: `/api/v1/nodes/${mockNodeObjectId}`,
          body: {},
        },
      ];

      for (const ep of mutationEndpoints) {
        const res = await (request(app) as any)[ep.method](ep.url)
          .set('Authorization', `Bearer ${analystToken}`)
          .send(ep.body);

        expect(res.status).toBe(403);
        expect(res.body.success).toBe(false);
      }
    });

    it('allows Security Analyst read-only access to GET endpoints', async () => {
      const mockNode = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        tags: [],
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const leanSpy = jest.fn().mockResolvedValue([mockNode]);
      const limitSpy = jest.fn().mockReturnValue({ lean: leanSpy });
      const skipSpy = jest.fn().mockReturnValue({ limit: limitSpy });
      const sortSpy = jest.fn().mockReturnValue({ skip: skipSpy });

      jest.spyOn(Node, 'find').mockReturnValue({ sort: sortSpy } as any);
      jest.spyOn(Node, 'countDocuments').mockResolvedValue(1 as any);
      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);

      const listRes = await request(app)
        .get('/api/v1/nodes')
        .set('Authorization', `Bearer ${analystToken}`);

      expect(listRes.status).toBe(200);
      expect(listRes.body.success).toBe(true);
      expect(listRes.body.data.nodes.length).toBe(1);

      const getRes = await request(app)
        .get(`/api/v1/nodes/${mockNodeObjectId}`)
        .set('Authorization', `Bearer ${analystToken}`);

      expect(getRes.status).toBe(200);
      expect(getRes.body.success).toBe(true);
      expect(getRes.body.data.nodeId).toBe('sensor-01');
    });
  });

  describe('GET /api/v1/nodes (List Nodes)', () => {
    it('returns paginated nodes with deterministic sorting and bounds', async () => {
      const mockNodes = [
        {
          _id: new mongoose.Types.ObjectId(mockNodeObjectId),
          nodeId: 'sensor-01',
          hostname: 'sensor-01.fids.internal',
          name: 'Sensor 01',
          lifecycleStatus: NodeLifecycleStatus.ACTIVE,
          connectivityStatus: NodeConnectivityStatus.ONLINE,
          tags: ['edge'],
          createdAt: new Date(),
          updatedAt: new Date(),
        },
      ];

      const leanSpy = jest.fn().mockResolvedValue(mockNodes);
      const limitSpy = jest.fn().mockReturnValue({ lean: leanSpy });
      const skipSpy = jest.fn().mockReturnValue({ limit: limitSpy });
      const sortSpy = jest.fn().mockReturnValue({ skip: skipSpy });

      jest.spyOn(Node, 'find').mockReturnValue({ sort: sortSpy } as any);
      jest.spyOn(Node, 'countDocuments').mockResolvedValue(1 as any);

      const res = await request(app)
        .get('/api/v1/nodes?page=1&limit=10')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.nodes).toHaveLength(1);
      expect(res.body.data.pagination).toEqual({
        page: 1,
        limit: 10,
        totalNodes: 1,
        totalPages: 1,
        hasNextPage: false,
        hasPrevPage: false,
      });
      expect(res.body.data.nodes[0].__v).toBeUndefined();
    });

    it('rejects invalid query parameters with 400 Validation Error', async () => {
      const res = await request(app)
        .get('/api/v1/nodes?limit=150') // Exceeds max 100
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });
  });

  describe('GET /api/v1/nodes/:id (Retrieve Node)', () => {
    it('returns 200 with node when found by ObjectId', async () => {
      const mockNode = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        tags: [],
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);

      const res = await request(app)
        .get(`/api/v1/nodes/${mockNodeObjectId}`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.data.id).toBe(mockNodeObjectId);
      expect(res.body.data.nodeId).toBe('sensor-01');
    });

    it('returns 200 with node when found by machine nodeId', async () => {
      const mockNode = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-custom-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        tags: [],
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);

      const res = await request(app)
        .get('/api/v1/nodes/sensor-custom-01')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.data.nodeId).toBe('sensor-custom-01');
    });

    it('returns 404 when node is not found', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue(null);

      const res = await request(app)
        .get(`/api/v1/nodes/${mockNodeObjectId}`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(404);
      expect(res.body.message).toContain('Node not found');
    });
  });

  describe('POST /api/v1/nodes (Pre-Provision Node)', () => {
    it('successfully pre-provisions node profile in PENDING_ENROLLMENT status', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue(null);

      const saveMock = jest.fn().mockImplementation(function (this: any) {
        this._id = new mongoose.Types.ObjectId(mockNodeObjectId);
        this.createdAt = new Date();
        this.updatedAt = new Date();
        return Promise.resolve(this);
      });
      jest.spyOn(Node.prototype, 'save').mockImplementation(saveMock);

      const res = await request(app)
        .post('/api/v1/nodes')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          nodeId: 'sensor-east-01',
          hostname: 'sensor-east-01.fids.internal',
          name: 'East Perimeter Sensor',
          ipAddress: '10.0.12.50',
          tags: ['perimeter', 'snort'],
        });

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.data.nodeId).toBe('sensor-east-01');
      expect(res.body.data.lifecycleStatus).toBe(NodeLifecycleStatus.PENDING_ENROLLMENT);
      expect(res.body.data.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
      expect(res.body.data.certFingerprint).toBeNull();
      expect(res.body.data.enrolledBy).toBe(adminId);
    });

    it('rejects duplicate nodeId with 409 Conflict', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue({ nodeId: 'sensor-east-01' } as any);

      const res = await request(app)
        .post('/api/v1/nodes')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          nodeId: 'sensor-east-01',
          hostname: 'sensor-east-01.fids.internal',
          name: 'East Perimeter Sensor',
        });

      expect(res.status).toBe(409);
      expect(res.body.message).toContain('Node ID is already registered');
    });

    it('rejects attempt to supply server-managed certFingerprint with 400 Bad Request', async () => {
      const res = await request(app)
        .post('/api/v1/nodes')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          nodeId: 'sensor-east-01',
          hostname: 'sensor-east-01.fids.internal',
          name: 'East Perimeter Sensor',
          certFingerprint: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        });

      expect(res.status).toBe(400);
      expect(res.body.message).toContain('Validation failed');
    });
  });

  describe('PATCH /api/v1/nodes/:id/lifecycle (Update Lifecycle Status)', () => {
    it('successfully suspends an active node and marks it offline', async () => {
      const activeNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        save: jest.fn().mockImplementation(function (this: any) {
          return Promise.resolve(this);
        }),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(activeNode);

      const res = await request(app)
        .patch(`/api/v1/nodes/${mockNodeObjectId}/lifecycle`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          lifecycleStatus: NodeLifecycleStatus.SUSPENDED,
          reason: 'Investigating anomaly',
        });

      expect(res.status).toBe(200);
      expect(res.body.data.lifecycleStatus).toBe(NodeLifecycleStatus.SUSPENDED);
      expect(res.body.data.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
      expect(res.body.data.lifecycleReason).toBe('Investigating anomaly');
    });

    it('enforces enrollment bypass guard: rejects PENDING_ENROLLMENT -> ACTIVE with 400', async () => {
      const pendingNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        save: jest.fn(),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(pendingNode);

      const res = await request(app)
        .patch(`/api/v1/nodes/${mockNodeObjectId}/lifecycle`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        });

      expect(res.status).toBe(400);
      expect(res.body.message).toContain('Cannot activate a node in PENDING_ENROLLMENT via administrative API');
    });

    it('enforces terminal REVOKED invariant: rejects transition with 409 Conflict', async () => {
      const revokedNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        lifecycleStatus: NodeLifecycleStatus.REVOKED,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        save: jest.fn(),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(revokedNode);

      const res = await request(app)
        .patch(`/api/v1/nodes/${mockNodeObjectId}/lifecycle`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        });

      expect(res.status).toBe(409);
      expect(res.body.message).toContain('Node is permanently revoked and cannot transition');
    });
  });

  describe('DELETE /api/v1/nodes/:id (Soft Decommission)', () => {
    it('soft-decommissions node to REVOKED and OFFLINE', async () => {
      const activeNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        save: jest.fn().mockImplementation(function (this: any) {
          return Promise.resolve(this);
        }),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(activeNode);

      const res = await request(app)
        .delete(`/api/v1/nodes/${mockNodeObjectId}`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.data.lifecycleStatus).toBe(NodeLifecycleStatus.REVOKED);
      expect(res.body.data.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
      expect(activeNode.revokedAt).toBeDefined();
      expect(activeNode.decommissionedBy.toString()).toBe(adminId);
    });

    it('is idempotent when node is already REVOKED', async () => {
      const revokedNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.REVOKED,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        save: jest.fn(),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(revokedNode);

      const res = await request(app)
        .delete(`/api/v1/nodes/${mockNodeObjectId}`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.data.lifecycleStatus).toBe(NodeLifecycleStatus.REVOKED);
      expect(revokedNode.save).not.toHaveBeenCalled();
    });
  });
});
