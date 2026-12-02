import mongoose, { Schema, type Document, type Model, type Types } from 'mongoose';

export enum EnrollmentTokenStatus {
  ISSUED = 'ISSUED',
  CLAIMED = 'CLAIMED',
  CA_SUBMITTED = 'CA_SUBMITTED',
  CA_TIMEOUT = 'CA_TIMEOUT',
  COMPLETED = 'COMPLETED',
  FAILED = 'FAILED',
  REVOKED = 'REVOKED',
  EXPIRED = 'EXPIRED',
}

export interface IEnrollmentToken {
  _id: Types.ObjectId;
  tokenHash: string;
  nodeId: string;
  nodeObjectId: Types.ObjectId;
  issuedBy: Types.ObjectId;
  status: EnrollmentTokenStatus;
  idempotencyKey: string;
  claimId?: string | null;
  claimedAt?: Date | null;
  lockExpiresAt?: Date | null;
  caSubmittedAt?: Date | null;
  consumedAt?: Date | null;
  consumedByIp?: string | null;
  issuedCertFingerprint?: string | null;
  issuedCertSerial?: string | null;
  failureReason?: string | null;
  revocationPending?: boolean;
  revocationError?: string | null;
  revocationRetries?: number;
  expiresAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

export interface IEnrollmentTokenDocument extends Document, Omit<IEnrollmentToken, '_id'> {
  _id: Types.ObjectId;
}

const enrollmentTokenSchema = new Schema<IEnrollmentTokenDocument>(
  {
    tokenHash: {
      type: String,
      required: [true, 'Token hash is required'],
      unique: true,
      trim: true,
      index: true,
    },
    nodeId: {
      type: String,
      required: [true, 'Node ID is required'],
      trim: true,
      index: true,
    },
    nodeObjectId: {
      type: Schema.Types.ObjectId,
      ref: 'Node',
      required: [true, 'Node object reference is required'],
      index: true,
    },
    issuedBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      required: [true, 'Issuing administrator ID is required'],
    },
    status: {
      type: String,
      enum: {
        values: Object.values(EnrollmentTokenStatus),
        message: '{VALUE} is not a valid enrollment token status',
      },
      default: EnrollmentTokenStatus.ISSUED,
      index: true,
    },
    idempotencyKey: {
      type: String,
      required: [true, 'Idempotency key is required'],
      unique: true,
      trim: true,
      index: true,
    },
    claimId: {
      type: String,
      default: null,
    },
    claimedAt: {
      type: Date,
      default: null,
    },
    lockExpiresAt: {
      type: Date,
      default: null,
    },
    caSubmittedAt: {
      type: Date,
      default: null,
    },
    consumedAt: {
      type: Date,
      default: null,
    },
    consumedByIp: {
      type: String,
      default: null,
    },
    issuedCertFingerprint: {
      type: String,
      default: null,
      lowercase: true,
      trim: true,
    },
    issuedCertSerial: {
      type: String,
      default: null,
      trim: true,
    },
    failureReason: {
      type: String,
      default: null,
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
    expiresAt: {
      type: Date,
      required: [true, 'Expiry date is required'],
    },
  },
  {
    timestamps: true,
  }
);

enrollmentTokenSchema.index({ nodeId: 1, status: 1 });
enrollmentTokenSchema.index(
  { expiresAt: 1 },
  {
    expireAfterSeconds: 86400,
    partialFilterExpression: { revocationPending: { $ne: true } },
  }
);

export const EnrollmentToken: Model<IEnrollmentTokenDocument> =
  (mongoose.models.EnrollmentToken as Model<IEnrollmentTokenDocument>) ||
  mongoose.model<IEnrollmentTokenDocument>('EnrollmentToken', enrollmentTokenSchema);

export default EnrollmentToken;

