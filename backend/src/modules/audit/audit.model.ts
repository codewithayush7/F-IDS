import mongoose, { Schema, type Document, type Types } from 'mongoose';

export interface IAuditLog extends Document {
  _id: Types.ObjectId;
  action: string;
  actorId: string;
  actorRole: string;
  resourceType: string;
  resourceId: string;
  details: Record<string, unknown>;
  ipAddress?: string;
  userAgent?: string;
  timestamp: Date;
  createdAt: Date;
}

const auditLogSchema = new Schema<IAuditLog>(
  {
    action: {
      type: String,
      required: [true, 'Audit action is required'],
      trim: true,
      index: true,
    },
    actorId: {
      type: String,
      required: [true, 'actorId is required'],
      trim: true,
      index: true,
    },
    actorRole: {
      type: String,
      required: [true, 'actorRole is required'],
      trim: true,
    },
    resourceType: {
      type: String,
      required: [true, 'resourceType is required'],
      trim: true,
      index: true,
    },
    resourceId: {
      type: String,
      required: [true, 'resourceId is required'],
      trim: true,
      index: true,
    },
    details: {
      type: Schema.Types.Mixed,
      required: [true, 'Audit details are required'],
      default: {},
    },
    ipAddress: {
      type: String,
      trim: true,
    },
    userAgent: {
      type: String,
      trim: true,
    },
    timestamp: {
      type: Date,
      required: true,
      default: Date.now,
      index: true,
    },
  },
  {
    collection: 'auditLogs',
    timestamps: { createdAt: true, updatedAt: false }, // Audit logs are immutable/append-only (Q25)
  }
);

// Compound indexes for administrative querying and timeline reconstruction
auditLogSchema.index({ timestamp: -1 });
auditLogSchema.index({ resourceType: 1, resourceId: 1, timestamp: -1 });
auditLogSchema.index({ actorId: 1, timestamp: -1 });

// Prevent mutation or deletion of audit logs (Q25: immutable/append-only)
auditLogSchema.pre(['updateOne', 'updateMany', 'findOneAndUpdate'], function (next) {
  next(new Error('Audit logs are immutable and cannot be updated'));
});

auditLogSchema.pre(['deleteOne', 'deleteMany', 'findOneAndDelete'], function (next) {
  next(new Error('Audit logs are immutable and cannot be deleted'));
});

export const AuditLog = mongoose.model<IAuditLog>('AuditLog', auditLogSchema);

