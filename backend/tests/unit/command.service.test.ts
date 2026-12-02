import mongoose from 'mongoose';
import {
  issueNodeControlCommand,
  deliverPendingCommandsOnReconnect,
  acknowledgeNodeCommand,
} from '../../src/modules/node/command.service.js';
import { Node } from '../../src/modules/node/node.model.js';
import {
  NodeCommand,
  NodeCommandType,
  NodeCommandStatus,
} from '../../src/modules/node/nodeCommand.model.js';
import {
  type INode,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import * as socketService from '../../src/services/socket.service.js';
import { ApiError } from '../../src/utils/apiError.js';

jest.mock('../../src/modules/node/node.model.js');
jest.mock('../../src/modules/node/nodeCommand.model.js');
jest.mock('../../src/services/socket.service.js');

const mockedNode = Node as jest.Mocked<typeof Node>;
const mockedNodeCommand = NodeCommand as jest.Mocked<typeof NodeCommand>;
const mockedSocketService = socketService as jest.Mocked<typeof socketService>;

describe('Node Command Service (Unit: command.service.ts)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const nodeObjectId = new mongoose.Types.ObjectId();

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

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('issueNodeControlCommand', () => {
    it('throws 404 when target node is not found', async () => {
      mockedNode.findOne.mockResolvedValueOnce(null);

      await expect(
        issueNodeControlCommand('unknown-node', NodeCommandType.PAUSE, adminId)
      ).rejects.toThrow(ApiError);
    });

    it('rejects command dispatch to SUSPENDED node with 400 Bad Request', async () => {
      mockedNode.findOne.mockResolvedValueOnce({
        ...mockActiveNode,
        lifecycleStatus: NodeLifecycleStatus.SUSPENDED,
      } as any);

      await expect(
        issueNodeControlCommand('edge-sensor-east-01', NodeCommandType.PAUSE, adminId)
      ).rejects.toThrow(ApiError);
    });

    it('rejects command dispatch to REVOKED node with 400 Bad Request', async () => {
      mockedNode.findOne.mockResolvedValueOnce({
        ...mockActiveNode,
        lifecycleStatus: NodeLifecycleStatus.REVOKED,
      } as any);

      await expect(
        issueNodeControlCommand('edge-sensor-east-01', NodeCommandType.SHUTDOWN, adminId)
      ).rejects.toThrow(ApiError);
    });

    it('dispatches command immediately when node is connected via WebSocket', async () => {
      mockedNode.findOne.mockResolvedValueOnce(mockActiveNode as any);
      mockedSocketService.isNodeConnected.mockReturnValueOnce(true);
      mockedSocketService.dispatchNodeCommand.mockReturnValueOnce(true);

      const mockSavedCommand = {
        commandId: 'cmd_mock123',
        nodeId: 'edge-sensor-east-01',
        commandType: NodeCommandType.PAUSE,
        status: NodeCommandStatus.PENDING,
        issuedBy: new mongoose.Types.ObjectId(adminId),
        expiresAt: new Date(Date.now() + 300000),
        reason: 'Maintenance window',
        createdAt: new Date(),
        save: jest.fn().mockResolvedValue(true),
      };

      mockedNodeCommand.create.mockResolvedValueOnce(mockSavedCommand as any);

      const result = await issueNodeControlCommand(
        'edge-sensor-east-01',
        NodeCommandType.PAUSE,
        adminId,
        { reason: 'Maintenance window', expirySeconds: 300 }
      );

      expect(mockedNodeCommand.create).toHaveBeenCalledTimes(1);
      expect(mockedSocketService.isNodeConnected).toHaveBeenCalledWith('edge-sensor-east-01');
      expect(mockedSocketService.dispatchNodeCommand).toHaveBeenCalledTimes(1);
      expect(mockSavedCommand.status).toBe(NodeCommandStatus.DELIVERED);
      expect(mockSavedCommand.save).toHaveBeenCalled();
      expect(result.status).toBe(NodeCommandStatus.DELIVERED);
    });

    it('stores command as PENDING when node is disconnected from WebSocket', async () => {
      mockedNode.findOne.mockResolvedValueOnce(mockActiveNode as any);
      mockedSocketService.isNodeConnected.mockReturnValueOnce(false); // Disconnected

      const mockSavedCommand = {
        commandId: 'cmd_mock456',
        nodeId: 'edge-sensor-east-01',
        commandType: NodeCommandType.RESUME,
        status: NodeCommandStatus.PENDING,
        issuedBy: new mongoose.Types.ObjectId(adminId),
        expiresAt: new Date(Date.now() + 300000),
        reason: null,
        createdAt: new Date(),
        save: jest.fn().mockResolvedValue(true),
      };

      mockedNodeCommand.create.mockResolvedValueOnce(mockSavedCommand as any);

      const result = await issueNodeControlCommand(
        'edge-sensor-east-01',
        NodeCommandType.RESUME,
        adminId
      );

      expect(mockedSocketService.isNodeConnected).toHaveBeenCalledWith('edge-sensor-east-01');
      expect(mockedSocketService.dispatchNodeCommand).not.toHaveBeenCalled();
      expect(mockSavedCommand.save).not.toHaveBeenCalled(); // Still PENDING
      expect(result.status).toBe(NodeCommandStatus.PENDING);
    });
  });

  describe('deliverPendingCommandsOnReconnect (Stale Command Prevention Q39, Q64)', () => {
    it('discards expired pending commands and never dispatches them to reconnected node', async () => {
      const expiredCommand = {
        commandId: 'cmd_expired_1',
        nodeId: 'edge-sensor-east-01',
        commandType: NodeCommandType.PAUSE,
        status: NodeCommandStatus.PENDING,
        expiresAt: new Date(Date.now() - 5000), // Expired 5 seconds ago
        createdAt: new Date(Date.now() - 305000),
        save: jest.fn().mockResolvedValue(true),
      };

      const validCommand = {
        commandId: 'cmd_valid_2',
        nodeId: 'edge-sensor-east-01',
        commandType: NodeCommandType.RESUME,
        status: NodeCommandStatus.PENDING,
        expiresAt: new Date(Date.now() + 200000), // Valid for 200 more seconds
        createdAt: new Date(),
        save: jest.fn().mockResolvedValue(true),
      };

      mockedNodeCommand.find.mockReturnValueOnce({
        sort: jest.fn().mockResolvedValueOnce([expiredCommand, validCommand]),
      } as any);

      mockedSocketService.dispatchNodeCommand.mockReturnValueOnce(true);

      const deliveredCount = await deliverPendingCommandsOnReconnect('edge-sensor-east-01');

      // Expired command must be marked EXPIRED and NOT dispatched
      expect(expiredCommand.status).toBe(NodeCommandStatus.EXPIRED);
      expect(expiredCommand.save).toHaveBeenCalled();

      // Valid command must be dispatched and marked DELIVERED
      expect(validCommand.status).toBe(NodeCommandStatus.DELIVERED);
      expect(validCommand.save).toHaveBeenCalled();

      // Exactly 1 command dispatched (the valid one)
      expect(mockedSocketService.dispatchNodeCommand).toHaveBeenCalledTimes(1);
      expect(mockedSocketService.dispatchNodeCommand).toHaveBeenCalledWith(
        'edge-sensor-east-01',
        expect.anything(),
        expect.objectContaining({ commandId: 'cmd_valid_2' })
      );
      expect(deliveredCount).toBe(1);
    });
  });

  describe('acknowledgeNodeCommand', () => {
    it('updates command status to EXECUTED upon node ack', async () => {
      const mockCmd = {
        commandId: 'cmd_ack_1',
        nodeId: 'edge-sensor-east-01',
        status: NodeCommandStatus.DELIVERED,
        save: jest.fn().mockResolvedValue(true),
      };

      mockedNodeCommand.findOne.mockResolvedValueOnce(mockCmd as any);

      const result = await acknowledgeNodeCommand('edge-sensor-east-01', 'cmd_ack_1', 'EXECUTED');

      expect(mockCmd.status).toBe(NodeCommandStatus.EXECUTED);
      expect(mockCmd.save).toHaveBeenCalled();
      expect(result).toBe(mockCmd);
    });

    it('updates command status to REJECTED and records rejection reason', async () => {
      const mockCmd = {
        commandId: 'cmd_ack_2',
        nodeId: 'edge-sensor-east-01',
        status: NodeCommandStatus.DELIVERED,
        rejectionReason: null as string | null,
        save: jest.fn().mockResolvedValue(true),
      };

      mockedNodeCommand.findOne.mockResolvedValueOnce(mockCmd as any);

      const result = await acknowledgeNodeCommand(
        'edge-sensor-east-01',
        'cmd_ack_2',
        'REJECTED',
        'Process busy with local capture'
      );

      expect(mockCmd.status).toBe(NodeCommandStatus.REJECTED);
      expect(mockCmd.rejectionReason).toBe('Process busy with local capture');
      expect(mockCmd.save).toHaveBeenCalled();
      expect(result).toBe(mockCmd);
    });
  });
});

