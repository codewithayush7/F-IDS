import mongoose, { Schema, type Document, type Model, type Types } from 'mongoose';

export interface ISession {
  sessionId: string;
  userId: Types.ObjectId;
  refreshTokenHash: string;
  expiresAt: Date;
  isRevoked: boolean;
  revokedAt?: Date;
  lastUsedAt?: Date;
  userAgent?: string;
  ipAddress?: string;
  createdAt?: Date;
  updatedAt?: Date;
}

export type ISessionDocument = Document<Types.ObjectId, unknown, ISession> & ISession;

export const sessionSchema = new Schema<ISessionDocument>(
  {
    sessionId: {
      type: String,
      required: [true, 'Session ID is required'],
      unique: true,
      index: true,
    },
    userId: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'User ID is required'],
      index: true,
    },
    refreshTokenHash: {
      type: String,
      required: [true, 'Refresh token hash is required'],
      select: false,
    },
    expiresAt: {
      type: Date,
      required: [true, 'Expiration date is required'],
    },
    isRevoked: {
      type: Boolean,
      default: false,
      required: true,
      index: true,
    },
    revokedAt: {
      type: Date,
      required: false,
    },
    lastUsedAt: {
      type: Date,
      default: Date.now,
    },
    userAgent: {
      type: String,
      required: false,
    },
    ipAddress: {
      type: String,
      required: false,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform: (_doc, ret: Record<string, unknown>) => {
        delete ret.refreshTokenHash;
        delete ret.__v;
        return ret;
      },
    },
    toObject: {
      transform: (_doc, ret: Record<string, unknown>) => {
        delete ret.refreshTokenHash;
        delete ret.__v;
        return ret;
      },
    },
  }
);

// TTL index for eventual MongoDB cleanup of expired sessions
// Application logic must still explicitly verify session expiration
sessionSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// Compound index for user session queries and revocations
sessionSchema.index({ userId: 1, isRevoked: 1 });

export const Session: Model<ISessionDocument> =
  (mongoose.models.Session as Model<ISessionDocument>) ||
  mongoose.model<ISessionDocument>('Session', sessionSchema);

export default Session;