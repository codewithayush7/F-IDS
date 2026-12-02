import mongoose from 'mongoose';
import { processHeartbeat } from '../../src/modules/node/heartbeat.service.js';
import { Node } from '../../src/modules/node/node.model.js';
import {
  type INode,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import { ApiError } from '../../src/utils/apiError.js';

jest.mock('../../src/modules/node/node.model.js');
const mockedNode = Node as jest.Mocked<typeof Node>;

describe('Heartbeat Service (Unit: heartbeat.service.ts)', () => {
  const nodeObjectId = new mongoose.Types.ObjectId();
  const mockNode: INode = {
    _id: nodeObjectId,
    nodeId: 'edge-sensor-east-01',
    hostname: 'sensor-east-01.fids.internal',
    name: 'Edge Sensor East 01',
    certFingerprint: '55e89dc2b513c202cd0cd93383dbbc9da13d4fd0d27ade7e08f28673e06a3564',
    lifecycleStatus: NodeLifecycleStatus.ACTIVE,
    connectivityStatus: NodeConnectivityStatus.OFFLINE,
    tags: ['production', 'perimeter'],
    createdAt: new Date('2026-01-01'),
    updatedAt: new Date('2026-01-01'),
  };

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('successfully transitions node to ONLINE, updates timestamps and returns ack', async () => {
    const updatedNodeDoc = {
      ...mockNode,
      connectivityStatus: NodeConnectivityStatus.ONLINE,
      lastHeartbeatAt: new Date(),
      lastSeenAt: new Date(),
      activeModelVersion: 'v1.2.0',
    };

    mockedNode.findByIdAndUpdate.mockResolvedValueOnce(updatedNodeDoc as any);

    const result = await processHeartbeat(mockNode, {
      activeModelVersion: 'v1.2.0',
      metrics: {
        cpuUsagePercent: 32.5,
        memoryUsagePercent: 64.0,
        diskUsagePercent: 45.2,
        packetDropRate: 0.001,
        activeConnections: 18,
      },
    });

    expect(mockedNode.findByIdAndUpdate).toHaveBeenCalledTimes(1);
    const updateCall = mockedNode.findByIdAndUpdate.mock.calls[0];
    expect(updateCall[0]).toEqual(nodeObjectId);
    const setClause = (updateCall[1] as any).$set;
    expect(setClause.connectivityStatus).toBe(NodeConnectivityStatus.ONLINE);
    expect(setClause.lastHeartbeatAt).toBeInstanceOf(Date);
    expect(setClause.lastSeenAt).toBeInstanceOf(Date);
    expect(setClause.activeModelVersion).toBe('v1.2.0');
    expect(setClause.metrics.cpuUsagePercent).toBe(32.5);
    expect(setClause.metrics.memoryUsagePercent).toBe(64.0);
    expect(setClause.metrics.updatedAt).toBeInstanceOf(Date);
    expect(setClause.lifecycleStatus).toBeUndefined(); // Guarantees lifecycleStatus is NOT modified

    expect(result.nodeId).toBe('edge-sensor-east-01');
    expect(result.connectivityStatus).toBe(NodeConnectivityStatus.ONLINE);
    expect(result.activeModelVersion).toBe('v1.2.0');
    expect(result.timestamp).toBeDefined();
  });

  it('rejects candidate nodeId mismatch in payload (Q2 Guardrail enforcement)', async () => {
    await expect(
      processHeartbeat(mockNode, {
        nodeId: 'spoofed-node-99',
        activeModelVersion: 'v1.2.0',
      })
    ).rejects.toThrow(ApiError);

    try {
      await processHeartbeat(mockNode, {
        nodeId: 'spoofed-node-99',
      });
    } catch (err: any) {
      expect(err.statusCode).toBe(403);
      expect(err.message).toContain('Client-supplied nodeId does not match authenticated certificate identity');
    }

    expect(mockedNode.findByIdAndUpdate).not.toHaveBeenCalled();
  });

  it('accepts matching candidate nodeId in payload', async () => {
    mockedNode.findByIdAndUpdate.mockResolvedValueOnce({
      ...mockNode,
      connectivityStatus: NodeConnectivityStatus.ONLINE,
    } as any);

    const result = await processHeartbeat(mockNode, {
      nodeId: 'edge-sensor-east-01',
    });

    expect(result.nodeId).toBe('edge-sensor-east-01');
    expect(mockedNode.findByIdAndUpdate).toHaveBeenCalledTimes(1);
  });

  it('throws 404 ApiError if node is not found in database', async () => {
    mockedNode.findByIdAndUpdate.mockResolvedValueOnce(null);

    await expect(
      processHeartbeat(mockNode, {
        activeModelVersion: 'v1.2.0',
      })
    ).rejects.toThrow(ApiError);
  });
});

