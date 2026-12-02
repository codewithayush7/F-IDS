import mongoose from 'mongoose';
import {
  nodeIdParamSchema,
  createNodeSchema,
  updateNodeLifecycleSchema,
  listNodesQuerySchema,
} from '../../src/modules/node/node.validator.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';

describe('Node Validators (node.validator.ts)', () => {
  describe('nodeIdParamSchema', () => {
    it('accepts a valid MongoDB ObjectId', () => {
      const validObjectId = new mongoose.Types.ObjectId().toString();
      const result = nodeIdParamSchema.safeParse({ id: validObjectId });
      expect(result.success).toBe(true);
    });

    it('accepts a valid alphanumeric nodeId with hyphens and underscores', () => {
      const validNodeIds = [
        'sensor-01',
        'edge_node_east',
        'sensor-east-01_v2',
        'NODE123',
      ];
      for (const id of validNodeIds) {
        const result = nodeIdParamSchema.safeParse({ id });
        expect(result.success).toBe(true);
      }
    });

    it('rejects empty or whitespace id', () => {
      const result = nodeIdParamSchema.safeParse({ id: '   ' });
      expect(result.success).toBe(false);
    });

    it('rejects invalid characters in node identifier', () => {
      const invalidIds = [
        'sensor@01',
        'sensor 01',
        'sensor$name',
        'node/01',
      ];
      for (const id of invalidIds) {
        const result = nodeIdParamSchema.safeParse({ id });
        expect(result.success).toBe(false);
      }
    });
  });

  describe('createNodeSchema', () => {
    it('accepts a valid pre-provisioning payload', () => {
      const validPayload = {
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Perimeter Sensor 01',
        ipAddress: '192.168.1.50',
        tags: ['perimeter', 'snort'],
      };
      const result = createNodeSchema.safeParse(validPayload);
      expect(result.success).toBe(true);
    });

    it('accepts minimal required payload without optional fields', () => {
      const minimalPayload = {
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Perimeter Sensor 01',
      };
      const result = createNodeSchema.safeParse(minimalPayload);
      expect(result.success).toBe(true);
    });

    it('rejects missing required fields', () => {
      expect(createNodeSchema.safeParse({ hostname: 'h', name: 'n' }).success).toBe(false);
      expect(createNodeSchema.safeParse({ nodeId: 'id', name: 'n' }).success).toBe(false);
      expect(createNodeSchema.safeParse({ nodeId: 'id', hostname: 'h' }).success).toBe(false);
    });

    it('rejects invalid nodeId regex', () => {
      const result = createNodeSchema.safeParse({
        nodeId: 'invalid node id with spaces',
        hostname: 'sensor-01.fids.internal',
        name: 'Perimeter Sensor 01',
      });
      expect(result.success).toBe(false);
    });

    it('rejects invalid ipAddress format', () => {
      const result = createNodeSchema.safeParse({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Perimeter Sensor 01',
        ipAddress: '999.999.999.999',
      });
      expect(result.success).toBe(false);
    });

    it('strictly rejects server-managed fields in creation payload', () => {
      const prohibitedFields = [
        { certFingerprint: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
        { lifecycleStatus: NodeLifecycleStatus.ACTIVE },
        { connectivityStatus: NodeConnectivityStatus.ONLINE },
        { lastHeartbeatAt: new Date() },
        { metrics: { cpuUsagePercent: 50 } },
        { activeModelVersion: 'v2.0.0' },
      ];

      for (const forbidden of prohibitedFields) {
        const payload = {
          nodeId: 'sensor-edge-01',
          hostname: 'sensor-01.fids.internal',
          name: 'Perimeter Sensor 01',
          ...forbidden,
        };
        const result = createNodeSchema.safeParse(payload);
        expect(result.success).toBe(false);
      }
    });
  });

  describe('updateNodeLifecycleSchema', () => {
    it('accepts valid lifecycle status updates', () => {
      const allowedStatuses = [
        NodeLifecycleStatus.ACTIVE,
        NodeLifecycleStatus.SUSPENDED,
        NodeLifecycleStatus.REVOKED,
      ];

      for (const status of allowedStatuses) {
        const result = updateNodeLifecycleSchema.safeParse({
          lifecycleStatus: status,
          reason: 'Administrative decision',
        });
        expect(result.success).toBe(true);
      }
    });

    it('rejects PENDING_ENROLLMENT as target lifecycle status in schema', () => {
      const result = updateNodeLifecycleSchema.safeParse({
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
      });
      expect(result.success).toBe(false);
    });

    it('rejects invalid lifecycle status strings', () => {
      const result = updateNodeLifecycleSchema.safeParse({
        lifecycleStatus: 'NON_EXISTENT_STATUS',
      });
      expect(result.success).toBe(false);
    });

    it('rejects reason exceeding 500 characters', () => {
      const result = updateNodeLifecycleSchema.safeParse({
        lifecycleStatus: NodeLifecycleStatus.SUSPENDED,
        reason: 'R'.repeat(501),
      });
      expect(result.success).toBe(false);
    });

    it('strictly rejects unauthorized fields', () => {
      const result = updateNodeLifecycleSchema.safeParse({
        lifecycleStatus: NodeLifecycleStatus.SUSPENDED,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
      });
      expect(result.success).toBe(false);
    });
  });

  describe('listNodesQuerySchema', () => {
    it('applies default pagination values', () => {
      const result = listNodesQuerySchema.safeParse({});
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.page).toBe(1);
        expect(result.data.limit).toBe(10);
      }
    });

    it('coerces and parses string pagination values', () => {
      const result = listNodesQuerySchema.safeParse({
        page: '2',
        limit: '25',
      });
      expect(result.success).toBe(true);
      if (result.success) {
        expect(result.data.page).toBe(2);
        expect(result.data.limit).toBe(25);
      }
    });

    it('rejects limit exceeding 100', () => {
      const result = listNodesQuerySchema.safeParse({ limit: 101 });
      expect(result.success).toBe(false);
    });

    it('rejects page less than 1', () => {
      const result = listNodesQuerySchema.safeParse({ page: 0 });
      expect(result.success).toBe(false);
    });

    it('accepts valid status filters', () => {
      const result = listNodesQuerySchema.safeParse({
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        search: 'sensor',
      });
      expect(result.success).toBe(true);
    });
  });
});

