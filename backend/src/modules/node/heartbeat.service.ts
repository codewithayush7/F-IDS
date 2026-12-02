import { Node } from './node.model.js';
import {
  type INode,
  NodeConnectivityStatus,
  type INodeMetrics,
} from './node.types.js';
import { type HeartbeatPayload } from './heartbeat.validator.js';
import { assertNodeIdMatches } from '../../middlewares/nodeMtls.middleware.js';
import { ApiError } from '../../utils/apiError.js';

export interface HeartbeatAckResult {
  nodeId: string;
  connectivityStatus: NodeConnectivityStatus;
  timestamp: string;
  activeModelVersion?: string;
}

/**
 * Service that processes authenticated node heartbeats (Q40, Q41, Q42, Q65, Q66, Q67).
 *
 * Invariants Enforced:
 * 1. Node identity is derived strictly from authenticated mTLS cert context; candidate nodeId in body must match (Q2 Guardrail).
 * 2. Only connectivityStatus is transitioned to ONLINE; administrative lifecycleStatus remains strictly unaltered (ADR-020).
 * 3. Updates lastHeartbeatAt and lastSeenAt timestamps to now.
 * 4. Records bounded telemetry metrics and activeModelVersion if provided.
 */
export async function processHeartbeat(
  authenticatedNode: INode,
  payload: HeartbeatPayload
): Promise<HeartbeatAckResult> {
  // 1. Enforce Q2 identity guardrail
  assertNodeIdMatches(authenticatedNode, payload.nodeId);

  const now = new Date();
  const updateDoc: Record<string, unknown> = {
    lastHeartbeatAt: now,
    lastSeenAt: now,
    connectivityStatus: NodeConnectivityStatus.ONLINE,
  };

  if (payload.activeModelVersion) {
    updateDoc.activeModelVersion = payload.activeModelVersion;
  }

  if (payload.metrics) {
    const metricsToSet: INodeMetrics = {
      ...(authenticatedNode.metrics || {}),
      ...payload.metrics,
      updatedAt: now,
    };
    updateDoc.metrics = metricsToSet;
  }

  const updated = await Node.findByIdAndUpdate(
    authenticatedNode._id,
    { $set: updateDoc },
    { new: true, runValidators: true }
  );

  if (!updated) {
    throw ApiError.notFound('Authenticated node record not found in operational database');
  }

  return {
    nodeId: updated.nodeId,
    connectivityStatus: updated.connectivityStatus,
    timestamp: now.toISOString(),
    ...(updated.activeModelVersion && { activeModelVersion: updated.activeModelVersion }),
  };
}

