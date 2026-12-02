import mongoose from 'mongoose';
import { Node, type INodeDocument, toPublicNode } from './node.model.js';
import {
  type NodePublicDto,
  type PaginatedNodesResult,
  type ListNodesQuery,
  type CreateNodeInput,
  type UpdateNodeLifecycleParams,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from './node.types.js';
import { ApiError } from '../../utils/apiError.js';
import { logger } from '../../utils/logger.js';
import { getCaClient } from '../../services/ca.service.js';

const escapeRegex = (str: string): string => {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
};

/**
 * Resolves a node document by either its 24-char hex MongoDB ObjectId or its unique `nodeId`.
 */
export const findNodeByIdOrNodeId = async (
  identifier: string
): Promise<INodeDocument | null> => {
  const trimmed = identifier.trim();
  if (mongoose.Types.ObjectId.isValid(trimmed)) {
    return Node.findOne({
      $or: [{ _id: new mongoose.Types.ObjectId(trimmed) }, { nodeId: trimmed }],
    });
  }
  return Node.findOne({ nodeId: trimmed });
};

/**
 * Lists nodes with bounded pagination, optional filtering, and deterministic sorting.
 */
export const listNodes = async (
  query: ListNodesQuery
): Promise<PaginatedNodesResult> => {
  const page = Math.max(1, query.page || 1);
  const limit = Math.min(100, Math.max(1, query.limit || 10));
  const skip = (page - 1) * limit;

  const filter: Record<string, any> = {};

  if (query.lifecycleStatus) {
    filter.lifecycleStatus = query.lifecycleStatus;
  }

  if (query.connectivityStatus) {
    filter.connectivityStatus = query.connectivityStatus;
  }

  if (query.search && query.search.trim()) {
    const searchRegex = new RegExp(escapeRegex(query.search.trim()), 'i');
    filter.$or = [
      { nodeId: searchRegex },
      { hostname: searchRegex },
      { name: searchRegex },
    ];
  }

  const [nodes, totalNodes] = await Promise.all([
    Node.find(filter)
      .sort({ createdAt: -1, _id: -1 })
      .skip(skip)
      .limit(limit)
      .lean(),
    Node.countDocuments(filter),
  ]);

  const totalPages = Math.ceil(totalNodes / limit) || 1;

  return {
    nodes: nodes.map((n) => toPublicNode(n as unknown as INodeDocument)),
    pagination: {
      page,
      limit,
      totalNodes,
      totalPages,
      hasNextPage: page < totalPages,
      hasPrevPage: page > 1,
    },
  };
};

/**
 * Retrieves a single node by its MongoDB ObjectId or unique machine `nodeId`.
 */
export const getNodeById = async (identifier: string): Promise<NodePublicDto> => {
  const node = await findNodeByIdOrNodeId(identifier);
  if (!node) {
    throw ApiError.notFound('Node not found');
  }
  return toPublicNode(node);
};

/**
 * Pre-provisions a new node profile in PENDING_ENROLLMENT state.
 * Rejects duplicate nodeIds and strictly denies client-supplied certificate fingerprints.
 */
export const preProvisionNode = async (
  input: CreateNodeInput
): Promise<NodePublicDto> => {
  const existing = await Node.findOne({ nodeId: input.nodeId.trim() });
  if (existing) {
    throw ApiError.conflict('Node ID is already registered');
  }

  const enrolledBy = mongoose.Types.ObjectId.isValid(input.adminUserId)
    ? new mongoose.Types.ObjectId(input.adminUserId)
    : null;

  const node = new Node({
    nodeId: input.nodeId.trim(),
    hostname: input.hostname.trim(),
    name: input.name.trim(),
    ipAddress: input.ipAddress ? input.ipAddress.trim() : null,
    tags: Array.isArray(input.tags) ? input.tags.map((t) => t.trim()) : [],
    lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
    connectivityStatus: NodeConnectivityStatus.OFFLINE,
    certFingerprint: null,
    enrolledBy,
  });

  const saved = await node.save();
  return toPublicNode(saved);
};

/**
 * Initiates certificate revocation at the CA when a node is decommissioned / revoked.
 * If the CA call fails, records failure durably on the node document for administrative reconciliation.
 */
const revokeNodeCertificate = async (node: INodeDocument): Promise<void> => {
  if (!node.certSerial) {
    return;
  }
  const caClient = getCaClient();
  try {
    await caClient.revokeCertificate({
      serialNumber: node.certSerial,
      reason: 'cessationOfOperation',
    });
    node.revocationPending = false;
    node.revocationError = null;
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    logger.error('CRITICAL: Certificate revocation at CA failed during node decommissioning. Recorded durably for reconciliation.', {
      nodeId: node.nodeId,
      serialNumber: node.certSerial,
      error: errorMsg,
    });
    node.revocationPending = true;
    node.revocationError = errorMsg;
    node.revocationRetries = (node.revocationRetries || 0) + 1;
  }
};

/**
 * Service-enforced administrative lifecycle state transition.
 * Validates transition rules, enrollment bypass guards, and terminal revocation states.
 */
export const updateNodeLifecycle = async (
  identifier: string,
  params: UpdateNodeLifecycleParams
): Promise<NodePublicDto> => {
  const node = await findNodeByIdOrNodeId(identifier);
  if (!node) {
    throw ApiError.notFound('Node not found');
  }

  const currentStatus = node.lifecycleStatus;
  const targetStatus = params.targetStatus;

  // 1. Terminal state check: REVOKED is immutable
  if (currentStatus === NodeLifecycleStatus.REVOKED) {
    throw ApiError.conflict(
      'Node is permanently revoked and cannot transition to another lifecycle state'
    );
  }

  // 2. Idempotent no-op
  if (currentStatus === targetStatus) {
    return toPublicNode(node);
  }

  // 3. Enrollment bypass guard
  if (
    currentStatus === NodeLifecycleStatus.PENDING_ENROLLMENT &&
    targetStatus === NodeLifecycleStatus.ACTIVE
  ) {
    throw ApiError.badRequest(
      'Cannot activate a node in PENDING_ENROLLMENT via administrative API. Node must complete CSR enrollment and certificate issuance (Milestone 3.2).'
    );
  }

  // 4. Inactive pre-enrollment suspension guard
  if (
    currentStatus === NodeLifecycleStatus.PENDING_ENROLLMENT &&
    targetStatus === NodeLifecycleStatus.SUSPENDED
  ) {
    throw ApiError.badRequest(
      'Cannot suspend a node that has not completed enrollment'
    );
  }

  // Apply state update
  node.lifecycleStatus = targetStatus;
  node.lifecycleReason = params.reason ? params.reason.trim() : null;

  // Disconnect node immediately if suspended or revoked
  if (
    targetStatus === NodeLifecycleStatus.SUSPENDED ||
    targetStatus === NodeLifecycleStatus.REVOKED
  ) {
    node.connectivityStatus = NodeConnectivityStatus.OFFLINE;
  }

  if (targetStatus === NodeLifecycleStatus.REVOKED) {
    node.revokedAt = new Date();
    if (mongoose.Types.ObjectId.isValid(params.adminUserId)) {
      node.decommissionedBy = new mongoose.Types.ObjectId(params.adminUserId);
    }
    await revokeNodeCertificate(node);
  }

  const updated = await node.save();
  return toPublicNode(updated);
};

/**
 * Idempotently decommissions a node via soft deletion.
 * Sets lifecycleStatus = REVOKED, connectivityStatus = OFFLINE, and preserves all historical records.
 */
export const decommissionNode = async (
  identifier: string,
  adminUserId: string
): Promise<NodePublicDto> => {
  const node = await findNodeByIdOrNodeId(identifier);
  if (!node) {
    throw ApiError.notFound('Node not found');
  }

  // Idempotent: if already revoked, return current state
  if (node.lifecycleStatus === NodeLifecycleStatus.REVOKED) {
    return toPublicNode(node);
  }

  node.lifecycleStatus = NodeLifecycleStatus.REVOKED;
  node.connectivityStatus = NodeConnectivityStatus.OFFLINE;
  node.revokedAt = new Date();
  if (mongoose.Types.ObjectId.isValid(adminUserId)) {
    node.decommissionedBy = new mongoose.Types.ObjectId(adminUserId);
  }
  node.lifecycleReason = node.lifecycleReason || 'Decommissioned by administrator';
  await revokeNodeCertificate(node);

  const updated = await node.save();
  return toPublicNode(updated);
};
