import mongoose, { Schema, type Document, type Model } from 'mongoose';
import { UserRole, ALL_ROLES } from '../../constants/role.constants.js';
import { ApiError } from '../../utils/apiError.js';

export interface IUser {
  email: string;
  passwordHash: string;
  role: UserRole;
  isActive: boolean;
  lastLoginAt?: Date;
  createdAt?: Date;
  updatedAt?: Date;
}

export type IUserDocument = Document & IUser;

export const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export const userSchema = new Schema<IUserDocument>(
  {
    email: {
      type: String,
      required: [true, 'Email is required'],
      unique: true,
      trim: true,
      lowercase: true,
      validate: {
        validator: (value: string) => EMAIL_REGEX.test(value),
        message: 'Invalid email address format',
      },
    },
    passwordHash: {
      type: String,
      required: [true, 'Password hash is required'],
      select: false,
      alias: 'password',
    },
    role: {
      type: String,
      enum: {
        values: ALL_ROLES,
        message: '{VALUE} is not a valid user role',
      },
      default: UserRole.SECURITY_ANALYST,
      required: [true, 'Role is required'],
    },
    isActive: {
      type: Boolean,
      default: true,
      required: true,
    },
    lastLoginAt: {
      type: Date,
      required: false,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform: (_doc, ret: Record<string, unknown>) => {
        delete ret.passwordHash;
        delete ret.password;
        delete ret.__v;
        return ret;
      },
    },
    toObject: {
      transform: (_doc, ret: Record<string, unknown>) => {
        delete ret.passwordHash;
        delete ret.password;
        delete ret.__v;
        return ret;
      },
    },
  }
);

// Post-save hook to safely catch duplicate email race conditions at the database level
userSchema.post('save', function (error: any, _doc: any, next: (err?: any) => void) {
  if (error && (error.code === 11000 || error.name === 'MongoServerError')) {
    next(new ApiError(409, 'Email address is already in use'));
  } else {
    next(error);
  }
});

// Guard against multiple model compilation during hot reloads or test runs
export const User: Model<IUserDocument> =
  (mongoose.models.User as Model<IUserDocument>) ||
  mongoose.model<IUserDocument>('User', userSchema);

export default User;
