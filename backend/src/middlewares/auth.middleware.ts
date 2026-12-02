import type { Request, Response, NextFunction, RequestHandler } from 'express';
import mongoose from 'mongoose';
import { UserRole } from '../constants/role.constants.js';
import { User } from '../modules/auth/auth.model.js';
import { verifyAccessToken } from '../utils/generateToken.js';
import { ApiError } from '../utils/apiError.js';

export interface AuthenticatedUser {
  userId: string;
  id: string;
  _id: string;
  email: string;
  role: UserRole;
  isActive: boolean;
}

declare global {
  namespace Express {
    interface Request {
      user?: AuthenticatedUser;
    }
  }
}

/**
 * Authentication middleware that verifies JWT access tokens from the Authorization header.
 *
 * 1. Extracts Bearer token from the Authorization header.
 * 2. Rejects missing, malformed, expired, invalid signature, or wrong-purpose tokens with HTTP 401.
 * 3. Verifies token cryptographically using verifyAccessToken.
 * 4. Loads current user state from MongoDB to ensure user exists and remains active.
 * 5. Uses the current database role (preventing stale token claim vulnerabilities).
 * 6. Attaches strongly typed authenticated user context to req.user.
 * 7. Never logs credentials, raw tokens, or secrets.
 */
export const authenticate: RequestHandler = async (
  req: Request,
  _res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || typeof authHeader !== 'string') {
      throw ApiError.unauthorized('Authorization header is required');
    }

    const parts = authHeader.trim().split(/\s+/);
    if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer') {
      throw ApiError.unauthorized('Invalid authorization header format: Bearer token required');
    }

    const token = parts[1];
    if (!token || token.trim().length === 0) {
      throw ApiError.unauthorized('Access token is required');
    }

    // Cryptographically verify token signature, expiry, and access token type
    const decoded = verifyAccessToken(token);

    if (!decoded.sub || typeof decoded.sub !== 'string') {
      throw ApiError.unauthorized('Invalid token payload: missing subject');
    }

    // Validate MongoDB ObjectId format before database query
    if (!mongoose.Types.ObjectId.isValid(decoded.sub)) {
      throw ApiError.unauthorized('User not found');
    }

    // Fetch current user from MongoDB
    const user = await User.findById(decoded.sub);
    if (!user) {
      throw ApiError.unauthorized('User not found');
    }

    if (!user.isActive) {
      throw ApiError.unauthorized('Account has been deactivated');
    }

    // Attach fresh user context from the database
    req.user = {
      userId: user._id.toString(),
      id: user._id.toString(),
      _id: user._id.toString(),
      email: user.email,
      role: user.role,
      isActive: user.isActive,
    };

    next();
  } catch (err) {
    if (err instanceof ApiError) {
      return next(err);
    }
    if (err instanceof mongoose.Error.CastError) {
      return next(ApiError.unauthorized('User not found'));
    }
    return next(err);
  }
};

export const requireAuth = authenticate;
export default authenticate;
