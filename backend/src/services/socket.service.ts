import type { Server as HTTPServer } from 'node:http';
import { Server as SocketIOServer, Socket } from 'socket.io';
import { Node } from '../modules/node/node.model.js';
import {
  type INode,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../modules/node/node.types.js';
import { isTrustedProxyIp } from '../middlewares/nodeMtls.middleware.js';
import {
  deliverPendingCommandsOnReconnect,
  acknowledgeNodeCommand,
} from '../modules/node/command.service.js';
import { logger } from '../utils/logger.js';

export enum NodeSocketDownlinkEvent {
  MODEL_UPDATED = 'model.updated',
  NODE_PAUSE = 'node.pause',
  NODE_RESUME = 'node.resume',
  NODE_SHUTDOWN = 'node.shutdown',
}

export enum NodeSocketUplinkEvent {
  NODE_TELEMETRY = 'node.telemetry',
  NODE_ACK = 'node.ack',
}

export const ALLOWLISTED_DOWNLINK_EVENTS = new Set<string>([
  NodeSocketDownlinkEvent.MODEL_UPDATED,
  NodeSocketDownlinkEvent.NODE_PAUSE,
  NodeSocketDownlinkEvent.NODE_RESUME,
  NodeSocketDownlinkEvent.NODE_SHUTDOWN,
]);

export const ALLOWLISTED_UPLINK_EVENTS = new Set<string>([
  NodeSocketUplinkEvent.NODE_TELEMETRY,
  NodeSocketUplinkEvent.NODE_ACK,
]);

export interface NodeSocketData {
  nodeId: string;
  nodeObjectId: string;
  node: INode;
}

export interface ModelUpdateNotificationPayload {
  modelVersion: string;
  sha256Checksum: string;
  downloadUrl: string;
  publishedAt: string;
}

export interface CommandDispatchPayload {
  commandId: string;
  commandType: string;
  issuedAt: string;
  expiresAt: string;
  reason?: string;
}

let ioInstance: SocketIOServer | null = null;

/**
 * Initializes the Socket.IO server mounted on the existing HTTP server (Q36, Q37, Q61, Q62).
 *
 * Security Invariants:
 * 1. Mutual TLS authentication during handshake via forwarded Nginx headers (Q36, Q61).
 * 2. Dedicated '/nodes' machine namespace (ADR-018 host separation).
 * 3. Identity derived strictly from matching certFingerprint in MongoDB (Q2 Guardrail).
 * 4. Suspended, revoked, or un-enrolled nodes are rejected on connection (403).
 * 5. Reconnection immediately marks the node ONLINE (Q42, Q67).
 * 6. Explicit allowlist for downlink and uplink events (Q37, Q62).
 */
export function initSocketServer(httpServer: HTTPServer): SocketIOServer {
  if (ioInstance) {
    return ioInstance;
  }

  const io = new SocketIOServer(httpServer, {
    path: '/socket.io',
    serveClient: false,
    transports: ['websocket', 'polling'],
  });

  const nodesNamespace = io.of('/nodes');

  // Handshake authentication middleware
  nodesNamespace.use(async (socket: Socket, next) => {
    try {
      const req = socket.request;
      const peerIp = req.socket?.remoteAddress || socket.handshake.address;

      // 1. Verify proxy source IP
      if (!isTrustedProxyIp(peerIp)) {
        logger.warn('Node WebSocket connection rejected: untrusted proxy IP', { peerIp });
        return next(new Error('Unauthorized: Untrusted proxy connection'));
      }

      // 2. Verify mTLS termination status forwarded by Nginx
      const headers = req.headers;
      const verifyHeader = headers['x-ssl-client-verify'];
      if (
        !verifyHeader ||
        typeof verifyHeader !== 'string' ||
        verifyHeader.trim().toUpperCase() !== 'SUCCESS'
      ) {
        logger.warn('Node WebSocket connection rejected: missing or failed mTLS verification');
        return next(new Error('Unauthorized: Client certificate verification required'));
      }

      // 3. Extract and validate SHA-256 fingerprint
      const rawFingerprint = headers['x-ssl-client-sha256'];
      if (!rawFingerprint || typeof rawFingerprint !== 'string') {
        return next(new Error('Unauthorized: Client certificate fingerprint header is required'));
      }

      const fingerprint = rawFingerprint.trim().toLowerCase().replace(/[^a-f0-9]/g, '');
      if (fingerprint.length !== 64) {
        return next(new Error('Unauthorized: Invalid certificate fingerprint format'));
      }

      // 4. Query node by certificate fingerprint (Q2, Q55)
      const node = await Node.findOne({ certFingerprint: fingerprint });
      if (!node) {
        logger.warn('Node WebSocket connection rejected: unregistered certificate fingerprint', {
          fingerprint,
        });
        return next(new Error('Unauthorized: Unregistered certificate fingerprint'));
      }

      // 5. Enforce administrative lifecycle status (ADR-020, Q60)
      if (node.lifecycleStatus !== NodeLifecycleStatus.ACTIVE) {
        logger.warn('Node WebSocket connection rejected: inactive node status', {
          nodeId: node.nodeId,
          status: node.lifecycleStatus,
        });
        return next(new Error('Forbidden: Node is not in ACTIVE operational status'));
      }

      // 6. Bind authenticated node context to socket
      socket.data = {
        nodeId: node.nodeId,
        nodeObjectId: node._id.toString(),
        node,
      } as NodeSocketData;

      next();
    } catch (err) {
      logger.error('Unexpected error during node WebSocket handshake', {
        error: err instanceof Error ? err.message : String(err),
      });
      next(new Error('Internal server error during handshake'));
    }
  });

  // Connection handler
  nodesNamespace.on('connection', async (socket: Socket) => {
    const data = socket.data as NodeSocketData;
    const nodeId = data.nodeId;
    const roomName = `node:${nodeId}`;

    await socket.join(roomName);

    // Reconnection behavior: transition connectivity status to ONLINE (Q42, Q67)
    const now = new Date();
    await Node.findByIdAndUpdate(data.nodeObjectId, {
      $set: {
        connectivityStatus: NodeConnectivityStatus.ONLINE,
        lastSeenAt: now,
      },
    });

    logger.info(`Node '${nodeId}' connected to /nodes WebSocket gateway`, {
      nodeId,
      socketId: socket.id,
    });

    // Deliver any valid pending commands or discard expired stale commands (Q39, Q64)
    void deliverPendingCommandsOnReconnect(nodeId).catch((err) => {
      logger.error(`Error delivering pending commands on reconnect for node '${nodeId}'`, {
        error: err instanceof Error ? err.message : String(err),
      });
    });

    // Handle node.ack event
    socket.on(NodeSocketUplinkEvent.NODE_ACK, (payload: any) => {
      if (payload && typeof payload.commandId === 'string' && payload.status) {
        void acknowledgeNodeCommand(nodeId, payload.commandId, payload.status, payload.details).catch(
          (err) => {
            logger.error(`Error handling command ack for node '${nodeId}'`, {
              error: err instanceof Error ? err.message : String(err),
            });
          }
        );
      }
    });

    // Guard against arbitrary event emission from edge nodes (Q37, Q62)
    socket.onAny((eventName: string, ..._args: unknown[]) => {
      if (!ALLOWLISTED_UPLINK_EVENTS.has(eventName)) {
        logger.warn(`Node '${nodeId}' emitted non-allowlisted socket event '${eventName}' - dropped`, {
          nodeId,
          eventName,
        });
      }
    });

    socket.on('disconnect', (reason: string) => {
      logger.info(`Node '${nodeId}' disconnected from /nodes WebSocket gateway`, {
        nodeId,
        reason,
      });
    });
  });

  ioInstance = io;
  return io;
}

export function getSocketServer(): SocketIOServer | null {
  return ioInstance;
}

export async function closeSocketServer(): Promise<void> {
  if (ioInstance) {
    await new Promise<void>((resolve) => {
      ioInstance!.close(() => {
        resolve();
      });
    });
    ioInstance = null;
  }
}

/**
 * Checks if a specific edge node has an active connection in the /nodes namespace.
 */
export function isNodeConnected(nodeId: string): boolean {
  if (!ioInstance) return false;
  const nodesNs = ioInstance.of('/nodes');
  const room = nodesNs.adapter.rooms.get(`node:${nodeId}`);
  return !!room && room.size > 0;
}

/**
 * Sends an allowlisted command frame directly to an active connected edge node.
 * Returns true if dispatched, false if node is not currently connected.
 */
export function dispatchNodeCommand(
  nodeId: string,
  event: NodeSocketDownlinkEvent,
  payload: CommandDispatchPayload
): boolean {
  if (!ioInstance) return false;
  if (!ALLOWLISTED_DOWNLINK_EVENTS.has(event)) {
    throw new Error(`Attempted to dispatch non-allowlisted command event: ${event}`);
  }

  if (!isNodeConnected(nodeId)) {
    return false;
  }

  ioInstance.of('/nodes').to(`node:${nodeId}`).emit(event, payload);
  return true;
}

/**
 * Broadcasts a model update notification to all connected edge nodes (Q43, Q68).
 * Nodes receive the metadata notification and retrieve model binaries over HTTP.
 */
export function broadcastModelUpdate(payload: ModelUpdateNotificationPayload): void {
  if (!ioInstance) return;
  ioInstance.of('/nodes').emit(NodeSocketDownlinkEvent.MODEL_UPDATED, payload);
}
