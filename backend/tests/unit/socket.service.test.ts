import http from 'node:http';
import mongoose from 'mongoose';
import {
  initSocketServer,
  closeSocketServer,
  isNodeConnected,
  dispatchNodeCommand,
  broadcastModelUpdate,
  NodeSocketDownlinkEvent,
  NodeSocketUplinkEvent,
  ALLOWLISTED_DOWNLINK_EVENTS,
  ALLOWLISTED_UPLINK_EVENTS,
} from '../../src/services/socket.service.js';
import { Node } from '../../src/modules/node/node.model.js';
import {
  type INode,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';

jest.mock('../../src/modules/node/node.model.js');
const mockedNode = Node as jest.Mocked<typeof Node>;

describe('Node Socket.IO Service (Unit: socket.service.ts)', () => {
  const validFingerprint = '55e89dc2b513c202cd0cd93383dbbc9da13d4fd0d27ade7e08f28673e06a3564';
  const nodeObjectId = new mongoose.Types.ObjectId();
  const mockActiveNode: INode = {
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

  let httpServer: http.Server;

  beforeEach(() => {
    jest.clearAllMocks();
    httpServer = http.createServer();
  });

  afterEach(async () => {
    await closeSocketServer();
    httpServer.close();
  });

  describe('Event allowlists definition (Q37, Q62)', () => {
    it('contains all authoritative downlink events', () => {
      expect(ALLOWLISTED_DOWNLINK_EVENTS.has('model.updated')).toBe(true);
      expect(ALLOWLISTED_DOWNLINK_EVENTS.has('node.pause')).toBe(true);
      expect(ALLOWLISTED_DOWNLINK_EVENTS.has('node.resume')).toBe(true);
      expect(ALLOWLISTED_DOWNLINK_EVENTS.has('node.shutdown')).toBe(true);
      expect(ALLOWLISTED_DOWNLINK_EVENTS.has('shell.exec')).toBe(false); // Arbitrary command forbidden
    });

    it('contains all authoritative uplink events', () => {
      expect(ALLOWLISTED_UPLINK_EVENTS.has('node.telemetry')).toBe(true);
      expect(ALLOWLISTED_UPLINK_EVENTS.has('node.ack')).toBe(true);
      expect(ALLOWLISTED_UPLINK_EVENTS.has('arbitrary.event')).toBe(false);
    });
  });

  describe('Handshake authentication middleware verification', () => {
    it('initializes Socket.IO and exposes /nodes namespace with middleware', () => {
      const io = initSocketServer(httpServer);
      const ns = io.of('/nodes');
      expect(ns).toBeDefined();
    });

    it('handshake middleware rejects connection from untrusted proxy IP', async () => {
      const io = initSocketServer(httpServer);
      const ns = io.of('/nodes');

      const mockSocket = {
        request: {
          socket: { remoteAddress: '203.0.113.88' }, // Untrusted
          headers: {
            'x-ssl-client-verify': 'SUCCESS',
            'x-ssl-client-sha256': validFingerprint,
          },
        },
        handshake: { address: '203.0.113.88' },
        data: {},
      } as any;

      const next = jest.fn();
      // Invoke middleware attached to namespace
      const middleware = (ns as any)._fns[0];
      await middleware(mockSocket, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(Error);
      expect(err.message).toContain('Untrusted proxy connection');
    });

    it('handshake middleware rejects connection without SUCCESS verify header', async () => {
      const io = initSocketServer(httpServer);
      const ns = io.of('/nodes');

      const mockSocket = {
        request: {
          socket: { remoteAddress: '127.0.0.1' },
          headers: {
            'x-ssl-client-verify': 'FAILED',
            'x-ssl-client-sha256': validFingerprint,
          },
        },
        handshake: { address: '127.0.0.1' },
        data: {},
      } as any;

      const next = jest.fn();
      const middleware = (ns as any)._fns[0];
      await middleware(mockSocket, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(Error);
      expect(err.message).toContain('Client certificate verification required');
    });

    it('handshake middleware rejects connection without valid SHA-256 fingerprint', async () => {
      const io = initSocketServer(httpServer);
      const ns = io.of('/nodes');

      const mockSocket = {
        request: {
          socket: { remoteAddress: '127.0.0.1' },
          headers: {
            'x-ssl-client-verify': 'SUCCESS',
            'x-ssl-client-sha256': 'short',
          },
        },
        handshake: { address: '127.0.0.1' },
        data: {},
      } as any;

      const next = jest.fn();
      const middleware = (ns as any)._fns[0];
      await middleware(mockSocket, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(Error);
      expect(err.message).toContain('Invalid certificate fingerprint format');
    });

    it('handshake middleware rejects connection when fingerprint is not registered', async () => {
      mockedNode.findOne.mockResolvedValueOnce(null);

      const io = initSocketServer(httpServer);
      const ns = io.of('/nodes');

      const mockSocket = {
        request: {
          socket: { remoteAddress: '127.0.0.1' },
          headers: {
            'x-ssl-client-verify': 'SUCCESS',
            'x-ssl-client-sha256': validFingerprint,
          },
        },
        handshake: { address: '127.0.0.1' },
        data: {},
      } as any;

      const next = jest.fn();
      const middleware = (ns as any)._fns[0];
      await middleware(mockSocket, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(Error);
      expect(err.message).toContain('Unregistered certificate fingerprint');
    });

    it('handshake middleware rejects SUSPENDED or REVOKED node', async () => {
      mockedNode.findOne.mockResolvedValueOnce({
        ...mockActiveNode,
        lifecycleStatus: NodeLifecycleStatus.SUSPENDED,
      } as any);

      const io = initSocketServer(httpServer);
      const ns = io.of('/nodes');

      const mockSocket = {
        request: {
          socket: { remoteAddress: '127.0.0.1' },
          headers: {
            'x-ssl-client-verify': 'SUCCESS',
            'x-ssl-client-sha256': validFingerprint,
          },
        },
        handshake: { address: '127.0.0.1' },
        data: {},
      } as any;

      const next = jest.fn();
      const middleware = (ns as any)._fns[0];
      await middleware(mockSocket, next);

      expect(next).toHaveBeenCalledTimes(1);
      const err = next.mock.calls[0][0];
      expect(err).toBeInstanceOf(Error);
      expect(err.message).toContain('Forbidden: Node is not in ACTIVE operational status');
    });

    it('handshake middleware accepts active node and binds data', async () => {
      mockedNode.findOne.mockResolvedValueOnce(mockActiveNode as any);

      const io = initSocketServer(httpServer);
      const ns = io.of('/nodes');

      const mockSocket = {
        request: {
          socket: { remoteAddress: '127.0.0.1' },
          headers: {
            'x-ssl-client-verify': 'SUCCESS',
            'x-ssl-client-sha256': validFingerprint,
          },
        },
        handshake: { address: '127.0.0.1' },
        data: {},
      } as any;

      const next = jest.fn();
      const middleware = (ns as any)._fns[0];
      await middleware(mockSocket, next);

      expect(next).toHaveBeenCalledWith();
      expect(mockSocket.data.nodeId).toBe('edge-sensor-east-01');
      expect(mockSocket.data.node).toBe(mockActiveNode);
    });
  });

  describe('isNodeConnected & dispatchNodeCommand', () => {
    it('returns false when socket server is not initialized or node is disconnected', () => {
      expect(isNodeConnected('non-existent-node')).toBe(false);
      expect(
        dispatchNodeCommand('non-existent-node', NodeSocketDownlinkEvent.NODE_PAUSE, {
          commandId: 'cmd-1',
          commandType: 'PAUSE',
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60000).toISOString(),
        })
      ).toBe(false);
    });

    it('throws error when attempting to dispatch a non-allowlisted command', () => {
      initSocketServer(httpServer);
      expect(() =>
        dispatchNodeCommand('any-node', 'arbitrary.shell' as any, {
          commandId: 'cmd-1',
          commandType: 'SHELL',
          issuedAt: new Date().toISOString(),
          expiresAt: new Date().toISOString(),
        })
      ).toThrow('Attempted to dispatch non-allowlisted command event');
    });

    it('broadcasts model update event to /nodes namespace', () => {
      const io = initSocketServer(httpServer);
      const emitSpy = jest.spyOn(io.of('/nodes'), 'emit');

      broadcastModelUpdate({
        modelVersion: 'v2.0.0',
        sha256Checksum: 'abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890',
        downloadUrl: 'http://models.fids.internal/v2.0.0.bin',
        publishedAt: new Date().toISOString(),
      });

      expect(emitSpy).toHaveBeenCalledWith(
        NodeSocketDownlinkEvent.MODEL_UPDATED,
        expect.objectContaining({ modelVersion: 'v2.0.0' })
      );
    });
  });
});

