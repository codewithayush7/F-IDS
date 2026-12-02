import mongoose, { Schema, type Document, type Types } from 'mongoose';

export enum NodeCommandType {
  PAUSE = 'PAUSE',
  RESUME = 'RESUME',
  SHUTDOWN = 'SHUTDOWN',
}

export enum NodeCommandStatus {
  PENDING = 'PENDING',
  DELIVERED = 'DELIVERED',
  EXECUTED = 'EXECUTED',
  EXPIRED = 'EXPIRED',
  REJECTED = 'REJECTED',
}

export interface INodeCommand {
  commandId: string;
  nodeId: string;
  commandType: NodeCommandType;
  status: NodeCommandStatus;
  issuedBy: Types.ObjectId;
  reason?: string | null;
  expiresAt: Date;
  deliveredAt?: Date | null;
  executedAt?: Date | null;
  rejectionReason?: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export type NodeCommandDocument = Document & INodeCommand;

const nodeCommandSchema = new Schema<NodeCommandDocument>(
  {
    commandId: {
      type: String,
      required: true,
      unique: true,
      trim: true,
      index: true,
    },
    nodeId: {
      type: String,
      required: true,
      trim: true,
      index: true,
    },
    commandType: {
      type: String,
      enum: Object.values(NodeCommandType),
      required: true,
    },
    status: {
      type: String,
      enum: Object.values(NodeCommandStatus),
      default: NodeCommandStatus.PENDING,
      required: true,
      index: true,
    },
    issuedBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: true,
      index: true,
    },
    reason: {
      type: String,
      trim: true,
      maxlength: 500,
      default: null,
    },
    expiresAt: {
      type: Date,
      required: true,
      index: true,
    },
    deliveredAt: {
      type: Date,
      default: null,
    },
    executedAt: {
      type: Date,
      default: null,
    },
    rejectionReason: {
      type: String,
      trim: true,
      maxlength: 500,
      default: null,
    },
  },
  {
    timestamps: true,
    versionKey: false,
  }
);

nodeCommandSchema.index({ nodeId: 1, status: 1 });

export const NodeCommand = mongoose.model<NodeCommandDocument>('NodeCommand', nodeCommandSchema);
