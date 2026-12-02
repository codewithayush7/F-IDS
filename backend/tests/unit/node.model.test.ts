import mongoose from 'mongoose';
import { Node, toPublicNode, type INodeDocument } from '../../src/modules/node/node.model.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';

describe('Node Model and Schema (node.model.ts)', () => {
  it('validates a valid Node document with defaults', () => {
    const validNode = new Node({
      nodeId: 'sensor-edge-01',
      hostname: 'sensor-01.fids.internal',
      name: 'Perimeter Sensor 01',
    });

    const error = validNode.validateSync();
    expect(error).toBeUndefined();
    expect(validNode.nodeId).toBe('sensor-edge-01');
    expect(validNode.hostname).toBe('sensor-01.fids.internal');
    expect(validNode.name).toBe('Perimeter Sensor 01');
    expect(validNode.lifecycleStatus).toBe(NodeLifecycleStatus.PENDING_ENROLLMENT);
    expect(validNode.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
    expect(validNode.activeModelVersion).toBe('v1.0.0');
    expect(validNode.certFingerprint).toBeNull();
    expect(validNode.tags).toEqual([]);
    expect(validNode.ipAddress).toBeNull();
    expect(validNode.lastHeartbeatAt).toBeNull();
  });

  describe('Field validation constraints', () => {
    it('requires nodeId', () => {
      const node = new Node({
        hostname: 'sensor-01.fids.internal',
        name: 'Perimeter Sensor 01',
      });
      const error = node.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.nodeId).toBeDefined();
    });

    it('requires hostname', () => {
      const node = new Node({
        nodeId: 'sensor-edge-01',
        name: 'Perimeter Sensor 01',
      });
      const error = node.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.hostname).toBeDefined();
    });

    it('requires name', () => {
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
      });
      const error = node.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.name).toBeDefined();
    });

    it('enforces maximum length on name', () => {
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'A'.repeat(121),
      });
      const error = node.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.name).toBeDefined();
    });

    it('enforces maximum length on lifecycleReason', () => {
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Valid Name',
        lifecycleReason: 'R'.repeat(501),
      });
      const error = node.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.lifecycleReason).toBeDefined();
    });

    it('rejects invalid lifecycleStatus enum values', () => {
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Valid Name',
        lifecycleStatus: 'INVALID_STATUS' as any,
      });
      const error = node.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.lifecycleStatus).toBeDefined();
    });

    it('rejects invalid connectivityStatus enum values', () => {
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Valid Name',
        connectivityStatus: 'INVALID_STATUS' as any,
      });
      const error = node.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.connectivityStatus).toBeDefined();
    });
  });

  describe('Certificate Fingerprint validation', () => {
    it('accepts a valid 64-character lowercase SHA-256 hex string', () => {
      const validFingerprint = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Valid Name',
        certFingerprint: validFingerprint,
      });
      const error = node.validateSync();
      expect(error).toBeUndefined();
      expect(node.certFingerprint).toBe(validFingerprint);
    });

    it('normalizes uppercase fingerprint to lowercase', () => {
      const uppercaseFingerprint = 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855';
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Valid Name',
        certFingerprint: uppercaseFingerprint,
      });
      expect(node.certFingerprint).toBe(uppercaseFingerprint.toLowerCase());
    });

    it('rejects malformed fingerprints', () => {
      const malformedFingerprints = [
        'short_hash',
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85Z', // contains non-hex 'Z'
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85', // 63 chars
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855aa', // 66 chars
      ];

      for (const fp of malformedFingerprints) {
        const node = new Node({
          nodeId: 'sensor-edge-01',
          hostname: 'sensor-01.fids.internal',
          name: 'Valid Name',
          certFingerprint: fp,
        });
        const error = node.validateSync();
        expect(error).toBeDefined();
        expect(error?.errors.certFingerprint).toBeDefined();
      }
    });
  });

  describe('Metrics schema bounds', () => {
    it('accepts valid bounded metrics', () => {
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Valid Name',
        metrics: {
          cpuUsagePercent: 45.5,
          memoryUsagePercent: 62.1,
          diskUsagePercent: 30.0,
          packetDropRate: 0.02,
          activeConnections: 128,
        },
      });
      const error = node.validateSync();
      expect(error).toBeUndefined();
    });

    it('rejects out-of-bound metric values', () => {
      const invalidMetrics = [
        { cpuUsagePercent: 105 },
        { cpuUsagePercent: -1 },
        { memoryUsagePercent: 150 },
        { diskUsagePercent: -5 },
        { packetDropRate: -0.1 },
        { activeConnections: -1 },
      ];

      for (const m of invalidMetrics) {
        const node = new Node({
          nodeId: 'sensor-edge-01',
          hostname: 'sensor-01.fids.internal',
          name: 'Valid Name',
          metrics: m,
        });
        const error = node.validateSync();
        expect(error).toBeDefined();
      }
    });
  });

  describe('toPublicNode DTO projection', () => {
    it('sanitizes Node document and produces clean public DTO', () => {
      const fakeAdminId = new mongoose.Types.ObjectId();
      const node = new Node({
        nodeId: 'sensor-edge-01',
        hostname: 'sensor-01.fids.internal',
        name: 'Valid Name',
        ipAddress: '192.168.1.100',
        tags: ['edge', 'snort'],
        enrolledBy: fakeAdminId,
      }) as INodeDocument;

      const dto = toPublicNode(node);

      expect(dto.id).toBeDefined();
      expect(dto.nodeId).toBe('sensor-edge-01');
      expect(dto.hostname).toBe('sensor-01.fids.internal');
      expect(dto.name).toBe('Valid Name');
      expect(dto.ipAddress).toBe('192.168.1.100');
      expect(dto.lifecycleStatus).toBe(NodeLifecycleStatus.PENDING_ENROLLMENT);
      expect(dto.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
      expect(dto.tags).toEqual(['edge', 'snort']);
      expect(dto.enrolledBy).toBe(fakeAdminId.toString());
      expect((dto as any).__v).toBeUndefined();
      expect((dto as any)._id).toBeUndefined();
    });
  });
});

