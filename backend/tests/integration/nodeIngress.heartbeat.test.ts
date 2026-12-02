import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/app.js';
import { Node } from '../../src/modules/node/node.model.js';
import {
  type INode,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import { envConfig } from '../../src/configs/env.config.js';

describe('Node Ingress Heartbeat Route (Integration: /api/v1/nodes/ingress/heartbeat)', () => {
  const nodeObjectId = new mongoose.Types.ObjectId();
  const validFingerprint = '55e89dc2b513c202cd0cd93383dbbc9da13d4fd0d27ade7e08f28673e06a3564';

  const baseActiveNode: INode = {
    _id: nodeObjectId,
    nodeId: 'edge-sensor-east-01',
    hostname: 'sensor-east-01.fids.internal',
    name: 'Edge Sensor East 01',
    certFingerprint: validFingerprint,
    lifecycleStatus: NodeLifecycleStatus.ACTIVE,
    connectivityStatus: NodeConnectivityStatus.OFFLINE,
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

  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('successfully processes valid heartbeat and returns HTTP 200 with ack', async () => {
    jest.spyOn(Node, 'findOne').mockResolvedValueOnce(baseActiveNode as any);
    jest.spyOn(Node, 'findByIdAndUpdate').mockResolvedValueOnce({
      ...baseActiveNode,
      connectivityStatus: NodeConnectivityStatus.ONLINE,
      lastHeartbeatAt: new Date(),
      lastSeenAt: new Date(),
      activeModelVersion: 'v1.2.0',
    } as any);

    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-Verify', 'SUCCESS')
      .set('X-SSL-Client-SHA256', validFingerprint)
      .send({
        activeModelVersion: 'v1.2.0',
        metrics: {
          cpuUsagePercent: 24.5,
          memoryUsagePercent: 51.2,
          diskUsagePercent: 60.0,
          packetDropRate: 0.005,
          activeConnections: 12,
        },
      });

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);
    expect(res.body.data.nodeId).toBe('edge-sensor-east-01');
    expect(res.body.data.connectivityStatus).toBe(NodeConnectivityStatus.ONLINE);
    expect(res.body.data.timestamp).toBeDefined();
    expect(res.body.data.activeModelVersion).toBe('v1.2.0');
  });

  it('rejects request with 401 when X-SSL-Client-Verify header is missing', async () => {
    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-SHA256', validFingerprint)
      .send({});

    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toContain('Client certificate verification failed');
  });

  it('rejects request with 401 when X-SSL-Client-Verify is FAILED', async () => {
    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-Verify', 'FAILED')
      .set('X-SSL-Client-SHA256', validFingerprint)
      .send({});

    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toContain('Client certificate verification failed');
  });

  it('rejects request with 401 when X-SSL-Client-SHA256 is missing', async () => {
    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-Verify', 'SUCCESS')
      .send({});

    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toContain('Client certificate fingerprint header is required');
  });

  it('rejects request with 401 when certificate fingerprint is not registered', async () => {
    jest.spyOn(Node, 'findOne').mockResolvedValueOnce(null);

    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-Verify', 'SUCCESS')
      .set('X-SSL-Client-SHA256', validFingerprint)
      .send({});

    expect(res.status).toBe(401);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toContain('Certificate fingerprint is not associated with an enrolled edge node');
  });

  it('rejects heartbeat with 403 Forbidden when node is administratively SUSPENDED', async () => {
    jest.spyOn(Node, 'findOne').mockResolvedValueOnce({
      ...baseActiveNode,
      lifecycleStatus: NodeLifecycleStatus.SUSPENDED,
    } as any);

    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-Verify', 'SUCCESS')
      .set('X-SSL-Client-SHA256', validFingerprint)
      .send({});

    expect(res.status).toBe(403);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toContain('Edge node is administratively suspended');
  });

  it('rejects heartbeat with 403 Forbidden when node is permanently REVOKED', async () => {
    jest.spyOn(Node, 'findOne').mockResolvedValueOnce({
      ...baseActiveNode,
      lifecycleStatus: NodeLifecycleStatus.REVOKED,
    } as any);

    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-Verify', 'SUCCESS')
      .set('X-SSL-Client-SHA256', validFingerprint)
      .send({});

    expect(res.status).toBe(403);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toContain('Edge node is permanently revoked');
  });

  it('rejects heartbeat with 400 Validation Error on out-of-bounds metrics', async () => {
    jest.spyOn(Node, 'findOne').mockResolvedValueOnce(baseActiveNode as any);

    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-Verify', 'SUCCESS')
      .set('X-SSL-Client-SHA256', validFingerprint)
      .send({
        metrics: {
          cpuUsagePercent: 150.0, // Invalid: exceeds 100
        },
      });

    expect(res.status).toBe(400);
    expect(res.body.success).toBe(false);
  });

  it('rejects heartbeat with 403 Forbidden when body nodeId does not match cert identity (Q2)', async () => {
    jest.spyOn(Node, 'findOne').mockResolvedValueOnce(baseActiveNode as any);

    const res = await request(app)
      .post('/api/v1/nodes/ingress/heartbeat')
      .set('Host', 'nodes.fids.internal')
      .set('X-SSL-Client-Verify', 'SUCCESS')
      .set('X-SSL-Client-SHA256', validFingerprint)
      .send({
        nodeId: 'spoofed-attacker-node',
      });

    expect(res.status).toBe(403);
    expect(res.body.success).toBe(false);
    expect(res.body.message).toContain('Client-supplied nodeId does not match authenticated certificate identity');
  });

  it('enforces host separation and rejects request on human host with 404 when enabled', async () => {
    const originalEnforce = envConfig.ENFORCE_HOST_SEPARATION;
    (envConfig as any).ENFORCE_HOST_SEPARATION = true;

    try {
      const res = await request(app)
        .post('/api/v1/nodes/ingress/heartbeat')
        .set('Host', 'admin.fids.internal') // Human host
        .set('X-SSL-Client-Verify', 'SUCCESS')
        .set('X-SSL-Client-SHA256', validFingerprint)
        .send({});

      expect(res.status).toBe(404);
      expect(res.body.success).toBe(false);
    } finally {
      (envConfig as any).ENFORCE_HOST_SEPARATION = originalEnforce;
    }
  });
});
