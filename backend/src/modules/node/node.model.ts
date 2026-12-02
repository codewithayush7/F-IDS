import mongoose, { Schema, type Document, type Model } from 'mongoose';
import { ApiError } from '../../utils/apiError.js';
import {
  type INode,
  type INodeMetrics,
  NodeLifecycleStatus,
  NodeConnectivityStatus,
  type NodePublicDto,
} from './node.types.js';

export interface INodeDocument extends Document, Omit<INode, '_id'> {
  _id: mongoose.Types.ObjectId;
}

const nodeMetricsSchema = new Schema<INodeMetrics>(
  {
    cpuUsagePercent: { type: Number, min: 0, max: 100 },
    memoryUsagePercent: { type: Number, min: 0, max: 100 },
    diskUsagePercent: { type: Number, min: 0, max: 100 },
    packetDropRate: { type: Number, min: 0 },
    activeConnections: { type: Number, min: 0 },
    updatedAt: { type: Date, default: Date.now },
  },
  { _id: false }
);

const nodeSchema = new Schema<INodeDocument>(
  {
    nodeId: {
      type: String,
      required: [true, 'Node ID is required'],
      unique: true,
      trim: true,
      index: true,
    },
    hostname: {
      type: String,
      required: [true, 'Hostname is required'],
      trim: true,
    },
    name: {
      type: String,
      required: [true, 'Name is required'],
      trim: true,
      maxlength: [120, 'Name cannot exceed 120 characters'],
    },
    ipAddress: {
      type: String,
      trim: true,
      default: null,
    },
    certFingerprint: {
      type: String,
      unique: true,
      sparse: true,
      trim: true,
      lowercase: true,
      match: [/^[a-f0-9]{64}$/, 'Certificate fingerprint must be a 64-character lowercase SHA-256 hex string'],
      default: null,
    },
    certSerial: {
      type: String,
      trim: true,
      default: null,
    },
    lifecycleStatus: {
      type: String,
      enum: {
        values: Object.values(NodeLifecycleStatus),
        message: '{VALUE} is not a valid lifecycle status',
      },
      default: NodeLifecycleStatus.PENDING_ENROLLMENT,
      index: true,
    },
    connectivityStatus: {
      type: String,
      enum: {
        values: Object.values(NodeConnectivityStatus),
        message: '{VALUE} is not a valid connectivity status',
      },
      default: NodeConnectivityStatus.OFFLINE,
      index: true,
    },
    activeModelVersion: {
      type: String,
      trim: true,
      default: 'v1.0.0',
    },
    metrics: {
      type: nodeMetricsSchema,
      default: () => ({}),
    },
    lastHeartbeatAt: {
      type: Date,
      default: null,
    },
    lastSeenAt: {
      type: Date,
      default: null,
    },
    enrolledAt: {
      type: Date,
      default: null,
    },
    enrolledBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
    decommissionedBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    lifecycleReason: {
      type: String,
      trim: true,
      default: null,
      maxlength: [500, 'Lifecycle reason cannot exceed 500 characters'],
    },
    revocationPending: {
      type: Boolean,
      default: false,
    },
    revocationError: {
      type: String,
      default: null,
    },
    revocationRetries: {
      type: Number,
      default: 0,
    },
    tags: {
      type: [String],
      default: [],
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform: (_doc, ret: Record<string, unknown>) => {
        delete ret.__v;
        return ret;
      },
    },
    toObject: {
      transform: (_doc, ret: Record<string, unknown>) => {
        delete ret.__v;
        return ret;
      },
    },
  }
);

// Compound index for administrative filtering & queries
nodeSchema.index({ lifecycleStatus: 1, connectivityStatus: 1 });
nodeSchema.index({ createdAt: -1, _id: -1 });

// Post-save hook to safely catch duplicate key race conditions at the database level
nodeSchema.post('save', function (error: any, _doc: any, next: (err?: any) => void) {
  if (error && (error.code === 11000 || error.name === 'MongoServerError')) {
    const key = error.keyPattern ? Object.keys(error.keyPattern)[0] : 'field';
    if (key === 'nodeId') {
      next(new ApiError(409, 'Node ID is already registered'));
    } else if (key === 'certFingerprint') {
      next(new ApiError(409, 'Certificate fingerprint is already associated with another node'));
    } else {
      next(new ApiError(409, 'Duplicate key conflict on node'));
    }
  } else {
    next(error);
  }
});

/**
 * Sanitizes a Node document into a public DTO.
 * Explicitly excludes internal properties and formatting anomalies.
 */
export const toPublicNode = (
  node: INodeDocument | Record<string, any>
): NodePublicDto => {
  const id = node._id ? node._id.toString() : node.id;
  const enrolledBy = node.enrolledBy
    ? typeof node.enrolledBy === 'object' && node.enrolledBy !== null && '_id' in node.enrolledBy
      ? node.enrolledBy._id.toString()
      : node.enrolledBy.toString()
    : null;
  const decommissionedBy = node.decommissionedBy
    ? typeof node.decommissionedBy === 'object' && node.decommissionedBy !== null && '_id' in node.decommissionedBy
      ? node.decommissionedBy._id.toString()
      : node.decommissionedBy.toString()
    : null;

  return {
    id,
    nodeId: node.nodeId,
    hostname: node.hostname,
    name: node.name,
    ipAddress: node.ipAddress ?? null,
    certFingerprint: node.certFingerprint ?? null,
    lifecycleStatus: node.lifecycleStatus,
    connectivityStatus: node.connectivityStatus,
    activeModelVersion: node.activeModelVersion,
    metrics: node.metrics
      ? {
          cpuUsagePercent: node.metrics.cpuUsagePercent,
          memoryUsagePercent: node.metrics.memoryUsagePercent,
          diskUsagePercent: node.metrics.diskUsagePercent,
          packetDropRate: node.metrics.packetDropRate,
          activeConnections: node.metrics.activeConnections,
          updatedAt: node.metrics.updatedAt,
        }
      : undefined,
    lastHeartbeatAt: node.lastHeartbeatAt ?? null,
    lastSeenAt: node.lastSeenAt ?? null,
    enrolledAt: node.enrolledAt ?? null,
    enrolledBy,
    revokedAt: node.revokedAt ?? null,
    decommissionedBy,
    lifecycleReason: node.lifecycleReason ?? null,
    tags: Array.isArray(node.tags) ? [...node.tags] : [],
    createdAt: node.createdAt,
    updatedAt: node.updatedAt,
  };
};

export const Node: Model<INodeDocument> =
  (mongoose.models.Node as Model<INodeDocument>) ||
  mongoose.model<INodeDocument>('Node', nodeSchema);

export default Node;
