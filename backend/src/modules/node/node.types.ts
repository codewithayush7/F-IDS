import type { Types } from 'mongoose';

export enum NodeLifecycleStatus {
  PENDING_ENROLLMENT = 'PENDING_ENROLLMENT',
  ACTIVE = 'ACTIVE',
  SUSPENDED = 'SUSPENDED',
  REVOKED = 'REVOKED',
}

export enum NodeConnectivityStatus {
  OFFLINE = 'OFFLINE',
  ONLINE = 'ONLINE',
  DEGRADED = 'DEGRADED',
}

export interface INodeMetrics {
  cpuUsagePercent?: number;
  memoryUsagePercent?: number;
  diskUsagePercent?: number;
  packetDropRate?: number;
  activeConnections?: number;
  updatedAt?: Date;
}

export interface INode {
  _id: Types.ObjectId;
  nodeId: string;
  hostname: string;
  name: string;
  ipAddress?: string | null;
  certFingerprint?: string | null;
  certSerial?: string | null;
  lifecycleStatus: NodeLifecycleStatus;
  connectivityStatus: NodeConnectivityStatus;
  activeModelVersion?: string;
  metrics?: INodeMetrics;
  lastHeartbeatAt?: Date | null;
  lastSeenAt?: Date | null;
  enrolledAt?: Date | null;
  enrolledBy?: Types.ObjectId | null;
  revokedAt?: Date | null;
  decommissionedBy?: Types.ObjectId | null;
  lifecycleReason?: string | null;
  revocationPending?: boolean;
  revocationError?: string | null;
  revocationRetries?: number;
  tags: string[];
  createdAt: Date;
  updatedAt: Date;
}

export interface NodePublicDto {
  id: string;
  nodeId: string;
  hostname: string;
  name: string;
  ipAddress?: string | null;
  certFingerprint?: string | null;
  lifecycleStatus: NodeLifecycleStatus;
  connectivityStatus: NodeConnectivityStatus;
  activeModelVersion?: string;
  metrics?: INodeMetrics;
  lastHeartbeatAt?: Date | null;
  lastSeenAt?: Date | null;
  enrolledAt?: Date | null;
  enrolledBy?: string | null;
  revokedAt?: Date | null;
  decommissionedBy?: string | null;
  lifecycleReason?: string | null;
  tags: string[];
  createdAt?: Date;
  updatedAt?: Date;
}

export interface PaginatedNodesResult {
  nodes: NodePublicDto[];
  pagination: {
    page: number;
    limit: number;
    totalNodes: number;
    totalPages: number;
    hasNextPage: boolean;
    hasPrevPage: boolean;
  };
}

export interface CreateNodeInput {
  nodeId: string;
  hostname: string;
  name: string;
  ipAddress?: string;
  tags?: string[];
  adminUserId: string;
}

export interface UpdateNodeLifecycleParams {
  targetStatus: NodeLifecycleStatus;
  reason?: string;
  adminUserId: string;
}

export interface ListNodesQuery {
  page?: number;
  limit?: number;
  lifecycleStatus?: NodeLifecycleStatus;
  connectivityStatus?: NodeConnectivityStatus;
  search?: string;
}

