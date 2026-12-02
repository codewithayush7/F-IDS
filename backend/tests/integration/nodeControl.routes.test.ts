import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/app.js';
import { User } from '../../src/modules/auth/auth.model.js';
import { Node } from '../../src/modules/node/node.model.js';
import { NodeCommand, NodeCommandType, NodeCommandStatus } from '../../src/modules/node/nodeCommand.model.js';
import { UserRole } from '../../src/constants/role.constants.js';
import {
  type INode,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import { signAccessToken } from '../../src/utils/generateToken.js';
import * as socketService from '../../src/services/socket.service.js';

jest.mock('../../src/services/socket.service.js');
const mockedSocketService = socketService as jest.Mocked<typeof socketService>;

describe('Node Administrative Control Routes (Integration: /api/v1/nodes/:id/pause, resume, shutdown)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const analystId = new mongoose.Types.ObjectId().toString();
  const nodeObjectId = new mongoose.Types.ObjectId();

  let adminToken: string;
  let analystToken: string;

  const mockActiveNode: INode = {
    _id: nodeObjectId,
    nodeId: 'edge-sensor-east-01',
    hostname: 'sensor-east-01.fids.internal',
    name: 'Edge Sensor East 01',
    certFingerprint: '55e89dc2b513c202cd0cd93383dbbc9da13d4fd0d27ade7e08f28673e06a3564',
    lifecycleStatus: NodeLifecycleStatus.ACTIVE,
    connectivityStatus: NodeConnectivityStatus.ONLINE,
    tags: ['production'],
    createdAt: new Date('2026-01-01'),
    updatedAt: new Date('2026-01-01'),
  };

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
  });

  describe('RBAC authorization enforcement (Q38, Q63)', () => {
    it('denies unauthenticated requests with 401 Unauthorized', async () => {
      const res = await request(app)
        .post(`/api/v1/nodes/${nodeObjectId}/pause`)
        .send({});

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('denies Security Analyst with 403 Forbidden (view-only role)', async () => {
      const res = await request(app)
        .post(`/api/v1/nodes/${nodeObjectId}/pause`)
        .set('Authorization', `Bearer ${analystToken}`)
        .send({});

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
    });
  });

  describe('POST /api/v1/nodes/:id/pause', () => {
    it('allows Security Admin to dispatch PAUSE command with 200 OK', async () => {
      jest.spyOn(Node, 'findById').mockResolvedValueOnce(mockActiveNode as any);
      mockedSocketService.isNodeConnected.mockReturnValueOnce(true);
      mockedSocketService.dispatchNodeCommand.mockReturnValueOnce(true);

      const mockSaved = {
        commandId: 'cmd_pause_001',
        nodeId: 'edge-sensor-east-01',
        commandType: NodeCommandType.PAUSE,
        status: NodeCommandStatus.DELIVERED,
        issuedBy: new mongoose.Types.ObjectId(adminId),
        expiresAt: new Date(Date.now() + 300000),
        reason: 'Investigating high traffic burst',
        deliveredAt: new Date(),
        createdAt: new Date(),
        save: jest.fn().mockResolvedValue(true),
      };
      jest.spyOn(NodeCommand, 'create').mockResolvedValueOnce(mockSaved as any);

      const res = await request(app)
        .post(`/api/v1/nodes/${nodeObjectId}/pause`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          reason: 'Investigating high traffic burst',
          expirySeconds: 300,
        });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.commandId).toBe('cmd_pause_001');
      expect(res.body.data.commandType).toBe(NodeCommandType.PAUSE);
      expect(res.body.data.status).toBe(NodeCommandStatus.DELIVERED);
    });
  });

  describe('POST /api/v1/nodes/:id/resume', () => {
    it('allows Security Admin to dispatch RESUME command with 200 OK', async () => {
      jest.spyOn(Node, 'findById').mockResolvedValueOnce(mockActiveNode as any);
      mockedSocketService.isNodeConnected.mockReturnValueOnce(false); // Disconnected -> PENDING

      const mockSaved = {
        commandId: 'cmd_resume_002',
        nodeId: 'edge-sensor-east-01',
        commandType: NodeCommandType.RESUME,
        status: NodeCommandStatus.PENDING,
        issuedBy: new mongoose.Types.ObjectId(adminId),
        expiresAt: new Date(Date.now() + 600000),
        reason: 'Investigation concluded',
        deliveredAt: null,
        createdAt: new Date(),
        save: jest.fn().mockResolvedValue(true),
      };
      jest.spyOn(NodeCommand, 'create').mockResolvedValueOnce(mockSaved as any);

      const res = await request(app)
        .post(`/api/v1/nodes/${nodeObjectId}/resume`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          reason: 'Investigation concluded',
          expirySeconds: 600,
        });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.commandId).toBe('cmd_resume_002');
      expect(res.body.data.commandType).toBe(NodeCommandType.RESUME);
      expect(res.body.data.status).toBe(NodeCommandStatus.PENDING);
    });
  });

  describe('POST /api/v1/nodes/:id/shutdown', () => {
    it('allows Security Admin to dispatch SHUTDOWN command with 200 OK', async () => {
      jest.spyOn(Node, 'findById').mockResolvedValueOnce(mockActiveNode as any);
      mockedSocketService.isNodeConnected.mockReturnValueOnce(true);
      mockedSocketService.dispatchNodeCommand.mockReturnValueOnce(true);

      const mockSaved = {
        commandId: 'cmd_shutdown_003',
        nodeId: 'edge-sensor-east-01',
        commandType: NodeCommandType.SHUTDOWN,
        status: NodeCommandStatus.DELIVERED,
        issuedBy: new mongoose.Types.ObjectId(adminId),
        expiresAt: new Date(Date.now() + 120000),
        reason: 'Host decommissioning',
        deliveredAt: new Date(),
        createdAt: new Date(),
        save: jest.fn().mockResolvedValue(true),
      };
      jest.spyOn(NodeCommand, 'create').mockResolvedValueOnce(mockSaved as any);

      const res = await request(app)
        .post(`/api/v1/nodes/${nodeObjectId}/shutdown`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          reason: 'Host decommissioning',
          expirySeconds: 120,
        });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.commandId).toBe('cmd_shutdown_003');
      expect(res.body.data.commandType).toBe(NodeCommandType.SHUTDOWN);
    });
  });

  describe('Validation handling', () => {
    it('rejects invalid expirySeconds (<10) with 400 Bad Request', async () => {
      const res = await request(app)
        .post(`/api/v1/nodes/${nodeObjectId}/pause`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          expirySeconds: 5, // Invalid: min is 10
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
    });
  });
});

