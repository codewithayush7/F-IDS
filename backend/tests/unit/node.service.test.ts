import mongoose from 'mongoose';
import {
  listNodes,
  getNodeById,
  preProvisionNode,
  updateNodeLifecycle,
  decommissionNode,
} from '../../src/modules/node/node.service.js';
import { Node } from '../../src/modules/node/node.model.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import { ApiError } from '../../src/utils/apiError.js';
import { setCaClient, type ICaClient, HttpPrivateCaClient } from '../../src/services/ca.service.js';

describe('Node Service (Unit)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const mockNodeObjectId = new mongoose.Types.ObjectId().toString();

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe('listNodes', () => {
    it('returns paginated nodes with deterministic sorting and bounds', async () => {
      const mockNodes = [
        {
          _id: new mongoose.Types.ObjectId(mockNodeObjectId),
          nodeId: 'sensor-01',
          hostname: 'sensor-01.fids.internal',
          name: 'Sensor 01',
          lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
          connectivityStatus: NodeConnectivityStatus.OFFLINE,
          tags: ['edge'],
          createdAt: new Date(),
        },
      ];

      const leanSpy = jest.fn().mockResolvedValue(mockNodes);
      const limitSpy = jest.fn().mockReturnValue({ lean: leanSpy });
      const skipSpy = jest.fn().mockReturnValue({ limit: limitSpy });
      const sortSpy = jest.fn().mockReturnValue({ skip: skipSpy });

      jest.spyOn(Node, 'find').mockReturnValue({ sort: sortSpy } as any);
      jest.spyOn(Node, 'countDocuments').mockResolvedValue(1 as any);

      const result = await listNodes({ page: 1, limit: 10 });

      expect(sortSpy).toHaveBeenCalledWith({ createdAt: -1, _id: -1 });
      expect(skipSpy).toHaveBeenCalledWith(0);
      expect(limitSpy).toHaveBeenCalledWith(10);
      expect(result.nodes.length).toBe(1);
      expect(result.pagination).toEqual({
        page: 1,
        limit: 10,
        totalNodes: 1,
        totalPages: 1,
        hasNextPage: false,
        hasPrevPage: false,
      });
    });

    it('clamps limit to max 100 and ensures minimum page of 1', async () => {
      const leanSpy = jest.fn().mockResolvedValue([]);
      const limitSpy = jest.fn().mockReturnValue({ lean: leanSpy });
      const skipSpy = jest.fn().mockReturnValue({ limit: limitSpy });
      const sortSpy = jest.fn().mockReturnValue({ skip: skipSpy });

      jest.spyOn(Node, 'find').mockReturnValue({ sort: sortSpy } as any);
      jest.spyOn(Node, 'countDocuments').mockResolvedValue(0 as any);

      await listNodes({ page: -1, limit: 200 });

      expect(skipSpy).toHaveBeenCalledWith(0);
      expect(limitSpy).toHaveBeenCalledWith(100);
    });

    it('applies lifecycleStatus and search filters correctly', async () => {
      const leanSpy = jest.fn().mockResolvedValue([]);
      const limitSpy = jest.fn().mockReturnValue({ lean: leanSpy });
      const skipSpy = jest.fn().mockReturnValue({ limit: limitSpy });
      const sortSpy = jest.fn().mockReturnValue({ skip: skipSpy });

      const findSpy = jest.spyOn(Node, 'find').mockReturnValue({ sort: sortSpy } as any);
      jest.spyOn(Node, 'countDocuments').mockResolvedValue(0 as any);

      await listNodes({
        page: 1,
        limit: 10,
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        search: 'sensor',
      });

      expect(findSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          lifecycleStatus: NodeLifecycleStatus.ACTIVE,
          $or: expect.any(Array),
        })
      );
    });
  });

  describe('getNodeById', () => {
    it('returns sanitized public node when found by ObjectId', async () => {
      const mockNode = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        tags: [],
      };

      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);

      const result = await getNodeById(mockNodeObjectId);
      expect(result.id).toBe(mockNodeObjectId);
      expect(result.nodeId).toBe('sensor-01');
    });

    it('returns sanitized public node when found by machine nodeId', async () => {
      const mockNode = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-custom-id',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        tags: [],
      };

      jest.spyOn(Node, 'findOne').mockResolvedValue(mockNode as any);

      const result = await getNodeById('sensor-custom-id');
      expect(result.nodeId).toBe('sensor-custom-id');
    });

    it('throws 404 when node is not found', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue(null);

      await expect(getNodeById('non-existent-id')).rejects.toThrow(ApiError);
      await expect(getNodeById('non-existent-id')).rejects.toMatchObject({
        statusCode: 404,
        message: 'Node not found',
      });
    });
  });

  describe('preProvisionNode', () => {
    it('pre-provisions a new node in PENDING_ENROLLMENT and OFFLINE status', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue(null);

      const saveMock = jest.fn().mockImplementation(function (this: any) {
        this._id = new mongoose.Types.ObjectId(mockNodeObjectId);
        return Promise.resolve(this);
      });
      jest.spyOn(Node.prototype, 'save').mockImplementation(saveMock);

      const result = await preProvisionNode({
        nodeId: 'sensor-east-01',
        hostname: 'sensor-east-01.fids.internal',
        name: 'East Sensor',
        ipAddress: '10.0.1.20',
        tags: ['east'],
        adminUserId: adminId,
      });

      expect(result.nodeId).toBe('sensor-east-01');
      expect(result.lifecycleStatus).toBe(NodeLifecycleStatus.PENDING_ENROLLMENT);
      expect(result.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
      expect(result.certFingerprint).toBeNull();
      expect(result.enrolledBy).toBe(adminId);
    });

    it('rejects duplicate nodeId with 409 Conflict', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue({ nodeId: 'sensor-east-01' } as any);

      await expect(
        preProvisionNode({
          nodeId: 'sensor-east-01',
          hostname: 'sensor-east-01.fids.internal',
          name: 'East Sensor',
          adminUserId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 409,
        message: 'Node ID is already registered',
      });
    });
  });

  describe('updateNodeLifecycle (State Machine Enforcement)', () => {
    it('strictly forbids transitions out of terminal REVOKED state with 409 Conflict', async () => {
      const revokedNode = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        lifecycleStatus: NodeLifecycleStatus.REVOKED,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        save: jest.fn(),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(revokedNode as any);

      await expect(
        updateNodeLifecycle(mockNodeObjectId, {
          targetStatus: NodeLifecycleStatus.ACTIVE,
          adminUserId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 409,
        message: 'Node is permanently revoked and cannot transition to another lifecycle state',
      });
    });

    it('enforces enrollment bypass guard: forbids PENDING_ENROLLMENT -> ACTIVE via administrative API', async () => {
      const pendingNode = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        save: jest.fn(),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(pendingNode as any);

      await expect(
        updateNodeLifecycle(mockNodeObjectId, {
          targetStatus: NodeLifecycleStatus.ACTIVE,
          adminUserId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 400,
        message: expect.stringContaining('Cannot activate a node in PENDING_ENROLLMENT via administrative API'),
      });
    });

    it('forbids PENDING_ENROLLMENT -> SUSPENDED', async () => {
      const pendingNode = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        save: jest.fn(),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(pendingNode as any);

      await expect(
        updateNodeLifecycle(mockNodeObjectId, {
          targetStatus: NodeLifecycleStatus.SUSPENDED,
          adminUserId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 400,
        message: expect.stringContaining('Cannot suspend a node that has not completed enrollment'),
      });
    });

    it('allows ACTIVE -> SUSPENDED and disconnects node', async () => {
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

      const result = await updateNodeLifecycle(mockNodeObjectId, {
        targetStatus: NodeLifecycleStatus.SUSPENDED,
        reason: 'Investigating anomaly',
        adminUserId: adminId,
      });

      expect(result.lifecycleStatus).toBe(NodeLifecycleStatus.SUSPENDED);
      expect(result.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
      expect(result.lifecycleReason).toBe('Investigating anomaly');
      expect(activeNode.save).toHaveBeenCalled();
    });

    it('allows SUSPENDED -> ACTIVE via explicit administrative reactivation', async () => {
      const suspendedNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.SUSPENDED,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        save: jest.fn().mockImplementation(function (this: any) {
          return Promise.resolve(this);
        }),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(suspendedNode);

      const result = await updateNodeLifecycle(mockNodeObjectId, {
        targetStatus: NodeLifecycleStatus.ACTIVE,
        reason: 'Anomaly cleared by Security Admin',
        adminUserId: adminId,
      });

      expect(result.lifecycleStatus).toBe(NodeLifecycleStatus.ACTIVE);
      expect(result.lifecycleReason).toBe('Anomaly cleared by Security Admin');
      expect(suspendedNode.save).toHaveBeenCalled();
    });

    it('returns current state idempotently when targetStatus equals currentStatus', async () => {
      const activeNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        save: jest.fn(),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(activeNode);

      const result = await updateNodeLifecycle(mockNodeObjectId, {
        targetStatus: NodeLifecycleStatus.ACTIVE,
        adminUserId: adminId,
      });

      expect(result.lifecycleStatus).toBe(NodeLifecycleStatus.ACTIVE);
      expect(activeNode.save).not.toHaveBeenCalled();
    });
  });

  describe('decommissionNode (Idempotent Soft Delete)', () => {
    it('soft-decommissions an active node to REVOKED and OFFLINE', async () => {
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

      const result = await decommissionNode(mockNodeObjectId, adminId);

      expect(result.lifecycleStatus).toBe(NodeLifecycleStatus.REVOKED);
      expect(result.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
      expect(activeNode.revokedAt).toBeDefined();
      expect(activeNode.decommissionedBy.toString()).toBe(adminId);
      expect(activeNode.save).toHaveBeenCalled();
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

      const result = await decommissionNode(mockNodeObjectId, adminId);

      expect(result.lifecycleStatus).toBe(NodeLifecycleStatus.REVOKED);
      expect(revokedNode.save).not.toHaveBeenCalled();
    });

    it('calls CA revocation when decommissioning an active node with certSerial', async () => {
      const mockCaClient: jest.Mocked<ICaClient> = {
        issueCertificate: jest.fn(),
        getCertificateByIdempotencyKey: jest.fn(),
        revokeCertificate: jest.fn().mockResolvedValue({ revoked: true, revokedAt: new Date() }),
      };
      setCaClient(mockCaClient);

      const activeNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        certSerial: '02000000000000000000000000000002',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        save: jest.fn().mockImplementation(function (this: any) {
          return Promise.resolve(this);
        }),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(activeNode);

      const result = await decommissionNode(mockNodeObjectId, adminId);

      expect(result.lifecycleStatus).toBe(NodeLifecycleStatus.REVOKED);
      expect(mockCaClient.revokeCertificate).toHaveBeenCalledWith({
        serialNumber: '02000000000000000000000000000002',
        reason: 'cessationOfOperation',
      });
      expect(activeNode.revocationPending).toBe(false);
      setCaClient(new HttpPrivateCaClient());
    });

    it('durably records revocationPending on node when CA revocation fails during decommissioning', async () => {
      const mockCaClient: jest.Mocked<ICaClient> = {
        issueCertificate: jest.fn(),
        getCertificateByIdempotencyKey: jest.fn(),
        revokeCertificate: jest.fn().mockRejectedValue(new Error('CA unreachable')),
      };
      setCaClient(mockCaClient);

      const activeNode: any = {
        _id: new mongoose.Types.ObjectId(mockNodeObjectId),
        nodeId: 'sensor-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Sensor 01',
        certSerial: '02000000000000000000000000000002',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        save: jest.fn().mockImplementation(function (this: any) {
          return Promise.resolve(this);
        }),
      };
      jest.spyOn(Node, 'findOne').mockResolvedValue(activeNode);

      const result = await decommissionNode(mockNodeObjectId, adminId);

      expect(result.lifecycleStatus).toBe(NodeLifecycleStatus.REVOKED);
      expect(activeNode.revocationPending).toBe(true);
      expect(activeNode.revocationError).toContain('CA unreachable');
      expect(activeNode.revocationRetries).toBe(1);
      setCaClient(new HttpPrivateCaClient());
    });

    it('throws 404 if node does not exist', async () => {
      jest.spyOn(Node, 'findOne').mockResolvedValue(null);

      await expect(decommissionNode('missing-id', adminId)).rejects.toMatchObject({
        statusCode: 404,
        message: 'Node not found',
      });
    });
  });
});

