import { randomUUID } from 'node:crypto';
import mongoose from 'mongoose';
import { Node } from './node.model.js';
import {
  NodeCommand,
  NodeCommandType,
  NodeCommandStatus,
  type INodeCommand,
} from './nodeCommand.model.js';
import {
  type INode,
  NodeLifecycleStatus,
} from './node.types.js';
import {
  isNodeConnected,
  dispatchNodeCommand,
  NodeSocketDownlinkEvent,
} from '../../services/socket.service.js';
import { envConfig } from '../../configs/env.config.js';
import { type IssueCommandInput } from './command.validator.js';
import { ApiError } from '../../utils/apiError.js';
import { logger } from '../../utils/logger.js';

export interface CommandDispatchResult {
  commandId: string;
  nodeId: string;
  commandType: NodeCommandType;
  status: NodeCommandStatus;
  issuedBy: string;
  expiresAt: string;
  deliveredAt?: string;
  reason?: string | null;
  createdAt: string;
}

function mapCommandTypeToSocketEvent(commandType: NodeCommandType): NodeSocketDownlinkEvent {
  switch (commandType) {
    case NodeCommandType.PAUSE:
      return NodeSocketDownlinkEvent.NODE_PAUSE;
    case NodeCommandType.RESUME:
      return NodeSocketDownlinkEvent.NODE_RESUME;
    case NodeCommandType.SHUTDOWN:
      return NodeSocketDownlinkEvent.NODE_SHUTDOWN;
    default:
      throw new Error(`Unsupported node command type: ${String(commandType)}`);
  }
}

async function findNodeByIdentifier(identifier: string): Promise<INode | null> {
  if (mongoose.Types.ObjectId.isValid(identifier)) {
    return Node.findById(identifier);
  }
  return Node.findOne({ nodeId: identifier });
}

/**
 * Issues an administrative control command (PAUSE, RESUME, SHUTDOWN) to an edge node (Q38, Q39, Q63, Q64).
 *
 * Invariants:
 * 1. Only active nodes (NodeLifecycleStatus.ACTIVE) may receive operational commands.
 * 2. If the node is connected via WebSocket, the command is delivered immediately.
 * 3. If the node is disconnected, the command is saved as PENDING with strict TTL (expiresAt).
 * 4. Stale commands are discarded upon reconnection and never dispatched (Q39, Q64 Guardrail).
 * 5. Emits structured audit logging for administrative command dispatch.
 */
export async function issueNodeControlCommand(
  identifier: string,
  commandType: NodeCommandType,
  adminUserId: string,
  input?: IssueCommandInput
): Promise<CommandDispatchResult> {
  const node = await findNodeByIdentifier(identifier);
  if (!node) {
    throw ApiError.notFound(`Node not found with identifier: '${identifier}'`);
  }

  // 1. Invariant: commands cannot be dispatched to non-active nodes
  if (node.lifecycleStatus !== NodeLifecycleStatus.ACTIVE) {
    throw ApiError.badRequest(
      `Cannot dispatch control command to node in '${node.lifecycleStatus}' status; node must be ACTIVE`
    );
  }

  const ttlSeconds = input?.expirySeconds ?? envConfig.NODE_COMMAND_DEFAULT_TTL_SEC;
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlSeconds * 1000);
  const commandId = `cmd_${randomUUID().replace(/-/g, '')}`;

  // 2. Persist command record in database
  const command = await NodeCommand.create({
    commandId,
    nodeId: node.nodeId,
    commandType,
    status: NodeCommandStatus.PENDING,
    issuedBy: new mongoose.Types.ObjectId(adminUserId),
    reason: input?.reason || null,
    expiresAt,
  });

  // 3. Attempt immediate WebSocket delivery if node is connected
  let deliveredAt: Date | undefined = undefined;
  if (isNodeConnected(node.nodeId)) {
    const socketEvent = mapCommandTypeToSocketEvent(commandType);
    const delivered = dispatchNodeCommand(node.nodeId, socketEvent, {
      commandId,
      commandType,
      issuedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      reason: input?.reason,
    });

    if (delivered) {
      deliveredAt = new Date();
      command.status = NodeCommandStatus.DELIVERED;
      command.deliveredAt = deliveredAt;
      await command.save();
    }
  }

  // 4. Record audit log (Q24, Q38)
  logger.info(`Administrative command '${commandType}' issued for node '${node.nodeId}'`, {
    auditEvent: 'NODE_COMMAND_DISPATCHED',
    commandId,
    nodeId: node.nodeId,
    commandType,
    adminUserId,
    status: command.status,
    expiresAt: expiresAt.toISOString(),
    reason: input?.reason,
  });

  return {
    commandId: command.commandId,
    nodeId: command.nodeId,
    commandType: command.commandType,
    status: command.status,
    issuedBy: adminUserId,
    expiresAt: expiresAt.toISOString(),
    ...(deliveredAt && { deliveredAt: deliveredAt.toISOString() }),
    reason: command.reason,
    createdAt: command.createdAt.toISOString(),
  };
}

/**
 * Delivers pending commands to a newly reconnected node, enforcing command expiry (Q39, Q64).
 * If a command has expired while the node was offline, it is marked EXPIRED, an audit log is emitted,
 * and it is NEVER dispatched to the edge node.
 */
export async function deliverPendingCommandsOnReconnect(nodeId: string): Promise<number> {
  const pendingCommands = await NodeCommand.find({
    nodeId,
    status: NodeCommandStatus.PENDING,
  }).sort({ createdAt: 1 });

  let deliveredCount = 0;
  const now = new Date();

  for (const cmd of pendingCommands) {
    if (now.getTime() > cmd.expiresAt.getTime()) {
      // Discard stale command (Q39, Q64 Guardrail)
      cmd.status = NodeCommandStatus.EXPIRED;
      await cmd.save();

      logger.warn(`Stale node command '${cmd.commandId}' expired while offline; discarded on reconnect`, {
        auditEvent: 'STALE_COMMAND_EXPIRED',
        commandId: cmd.commandId,
        nodeId,
        commandType: cmd.commandType,
        expiredAt: cmd.expiresAt.toISOString(),
      });
      continue;
    }

    // Deliver valid pending command
    const socketEvent = mapCommandTypeToSocketEvent(cmd.commandType);
    const delivered = dispatchNodeCommand(nodeId, socketEvent, {
      commandId: cmd.commandId,
      commandType: cmd.commandType,
      issuedAt: cmd.createdAt.toISOString(),
      expiresAt: cmd.expiresAt.toISOString(),
      reason: cmd.reason || undefined,
    });

    if (delivered) {
      cmd.status = NodeCommandStatus.DELIVERED;
      cmd.deliveredAt = new Date();
      await cmd.save();
      deliveredCount++;
    }
  }

  return deliveredCount;
}

/**
 * Acknowledges receipt or execution of a command from an edge node.
 */
export async function acknowledgeNodeCommand(
  nodeId: string,
  commandId: string,
  status: 'EXECUTED' | 'REJECTED',
  details?: string
): Promise<INodeCommand | null> {
  const command = await NodeCommand.findOne({ commandId, nodeId });
  if (!command) {
    return null;
  }

  command.status =
    status === 'EXECUTED' ? NodeCommandStatus.EXECUTED : NodeCommandStatus.REJECTED;
  command.executedAt = new Date();
  if (details) {
    command.rejectionReason = details;
  }
  await command.save();

  logger.info(`Node command '${commandId}' acknowledged with status '${status}'`, {
    auditEvent: 'NODE_COMMAND_ACKNOWLEDGED',
    commandId,
    nodeId,
    status,
    details,
  });

  return command;
}

