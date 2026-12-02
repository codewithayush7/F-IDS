import type { Request, Response, NextFunction } from 'express';
import {
  requireNodeMtls,
  isTrustedProxyIp,
  normalizeIp,
  assertNodeIdMatches,
} from '../../src/middlewares/nodeMtls.middleware.js';
import { Node } from '../../src/modules/node/node.model.js';
import {
  type INode,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';
import { ApiError } from '../../src/utils/apiError.js';

jest.mock('../../src/modules/node/node.model.js');
const mockedNode = Node as jest.Mocked<typeof Node>;

describe('Node mTLS Ingress Middleware (Unit: nodeMtls.middleware.ts)', () => {
  const validFingerprint = '55e89dc2b513c202cd0cd93383dbbc9da13d4fd0d27ade7e08f28673e06a3564';

  const createMockReq = (options: {
    peerIp?: string;
    verifyHeader?: string;
    sha256Header?: string;
    socketIp?: string;
  }): Request => {
    return {
      ip: options.peerIp ?? '127.0.0.1',
      socket: {
        remoteAddress: options.socketIp ?? options.peerIp ?? '127.0.0.1',
      },
      headers: {
        ...(options.verifyHeader !== undefined && {
          'x-ssl-client-verify': options.verifyHeader,
        }),
        ...(options.sha256Header !== undefined && {
          'x-ssl-client-sha256': options.sha256Header,
        }),
      },
    } as unknown as Request;
  };

  const createMockRes = (): Response => {
    return {} as Response;
  };

  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('isTrustedProxyIp and normalizeIp helpers', () => {
    it('normalizes IPv4-mapped IPv6 addresses', () => {
      expect(normalizeIp('::ffff:127.0.0.1')).toBe('127.0.0.1');
      expect(normalizeIp('192.168.1.10')).toBe('192.168.1.10');
      expect(normalizeIp(undefined)).toBe('');
    });

    it('validates trusted proxy list correctly', () => {
      const trusted = '127.0.0.1, ::1, 10.0.0.5';
      expect(isTrustedProxyIp('127.0.0.1', trusted)).toBe(true);
      expect(isTrustedProxyIp('::ffff:127.0.0.1', trusted)).toBe(true);
      expect(isTrustedProxyIp('::1', trusted)).toBe(true);
      expect(isTrustedProxyIp('10.0.0.5', trusted)).toBe(true);
      expect(isTrustedProxyIp('10.0.0.6', trusted)).toBe(false);
      expect(isTrustedProxyIp('203.0.113.195', trusted)).toBe(false);
      expect(isTrustedProxyIp(undefined, trusted)).toBe(false);
    });
  });

  describe('requireNodeMtls authentication logic', () => {
    it('rejects connection when socket IP is not in trusted proxy list', async () => {
      const req = createMockReq({
        socketIp: '203.0.113.50',
        verifyHeader: 'SUCCESS',
        sha256Header: validFingerprint,
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(401);
      expect(err.message).toContain('Untrusted proxy connection');
    });

    it('rejects request when X-SSL-Client-Verify header is missing', async () => {
      const req = createMockReq({
        socketIp: '127.0.0.1',
        sha256Header: validFingerprint,
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(401);
      expect(err.message).toContain('Client certificate verification failed');
    });

    it('rejects request when X-SSL-Client-Verify header is not SUCCESS (e.g. FAILED, NONE)', async () => {
      const req = createMockReq({
        socketIp: '127.0.0.1',
        verifyHeader: 'FAILED',
        sha256Header: validFingerprint,
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(401);
      expect(err.message).toContain('Client certificate verification failed');
    });

    it('rejects request when X-SSL-Client-SHA256 header is missing', async () => {
      const req = createMockReq({
        socketIp: '127.0.0.1',
        verifyHeader: 'SUCCESS',
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(401);
      expect(err.message).toContain('Client certificate fingerprint header is required');
    });

    it('rejects request when X-SSL-Client-SHA256 is malformed (not 64 hex chars)', async () => {
      const req = createMockReq({
        socketIp: '127.0.0.1',
        verifyHeader: 'SUCCESS',
        sha256Header: 'invalid_short_hash',
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(401);
      expect(err.message).toContain('Invalid certificate fingerprint format');
    });

    it('rejects request when no registered node matches the certificate fingerprint', async () => {
      mockedNode.findOne.mockResolvedValueOnce(null);

      const req = createMockReq({
        socketIp: '127.0.0.1',
        verifyHeader: 'SUCCESS',
        sha256Header: validFingerprint,
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(mockedNode.findOne).toHaveBeenCalledWith({ certFingerprint: validFingerprint });
      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(401);
      expect(err.message).toContain('Certificate fingerprint is not associated with an enrolled edge node');
    });

    it('rejects node in PENDING_ENROLLMENT status with 401', async () => {
      mockedNode.findOne.mockResolvedValueOnce({
        nodeId: 'sensor-01',
        lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
      } as unknown as INode);

      const req = createMockReq({
        socketIp: '127.0.0.1',
        verifyHeader: 'SUCCESS',
        sha256Header: validFingerprint,
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(401);
      expect(err.message).toContain('Edge node has not completed enrollment');
    });

    it('rejects SUSPENDED node with 403 Forbidden without altering lifecycle', async () => {
      mockedNode.findOne.mockResolvedValueOnce({
        nodeId: 'sensor-01',
        lifecycleStatus: NodeLifecycleStatus.SUSPENDED,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
      } as unknown as INode);

      const req = createMockReq({
        socketIp: '127.0.0.1',
        verifyHeader: 'SUCCESS',
        sha256Header: validFingerprint,
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(403);
      expect(err.message).toContain('Edge node is administratively suspended');
    });

    it('rejects REVOKED node with 403 Forbidden without altering lifecycle', async () => {
      mockedNode.findOne.mockResolvedValueOnce({
        nodeId: 'sensor-01',
        lifecycleStatus: NodeLifecycleStatus.REVOKED,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
      } as unknown as INode);

      const req = createMockReq({
        socketIp: '127.0.0.1',
        verifyHeader: 'SUCCESS',
        sha256Header: validFingerprint,
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(ApiError);
      expect(err.statusCode).toBe(403);
      expect(err.message).toContain('Edge node is permanently revoked');
    });

    it('successfully authenticates active node and attaches req.node', async () => {
      const activeNode = {
        nodeId: 'sensor-east-01',
        name: 'Sensor East 01',
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        certFingerprint: validFingerprint,
      } as unknown as INode;

      mockedNode.findOne.mockResolvedValueOnce(activeNode);

      const req = createMockReq({
        socketIp: '127.0.0.1',
        verifyHeader: 'SUCCESS',
        sha256Header: validFingerprint.toUpperCase(), // Test case insensitivity
      });
      const res = createMockRes();
      const next = jest.fn();

      await requireNodeMtls(req, res, next);

      expect(mockedNode.findOne).toHaveBeenCalledWith({ certFingerprint: validFingerprint });
      expect(next).toHaveBeenCalledWith(); // Called with no error
      expect(req.node).toBe(activeNode);
    });
  });

  describe('assertNodeIdMatches guardrail', () => {
    const authNode = { nodeId: 'sensor-east-01' } as INode;

    it('passes when candidate nodeId matches authenticated nodeId', () => {
      expect(() => assertNodeIdMatches(authNode, 'sensor-east-01')).not.toThrow();
    });

    it('passes when candidate nodeId is omitted', () => {
      expect(() => assertNodeIdMatches(authNode, undefined)).not.toThrow();
      expect(() => assertNodeIdMatches(authNode, '')).not.toThrow();
    });

    it('throws 403 Forbidden when candidate nodeId mismatches authenticated nodeId', () => {
      expect(() => assertNodeIdMatches(authNode, 'sensor-attacker-99')).toThrow(ApiError);
      try {
        assertNodeIdMatches(authNode, 'sensor-attacker-99');
      } catch (err: any) {
        expect(err.statusCode).toBe(403);
        expect(err.message).toContain('Client-supplied nodeId does not match authenticated certificate identity');
      }
    });
  });
});

