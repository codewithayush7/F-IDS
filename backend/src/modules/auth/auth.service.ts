import { createHash, timingSafeEqual, randomUUID } from 'node:crypto';
import type { Types } from 'mongoose';
import { Session, type ISessionDocument } from './session.model.js';
import { ApiError } from '../../utils/apiError.js';

export interface CreateSessionParams {
  userId: string | Types.ObjectId;
  refreshToken: string;
  expiresAt: Date;
  sessionId?: string;
  userAgent?: string;
  ipAddress?: string;
}

export interface RotateSessionTokenParams {
  sessionId: string;
  oldRefreshToken: string;
  newRefreshToken: string;
}

/**
 * Compute SHA-256 hash of a refresh token.
 * Tokens and hashes are never logged.
 */
export const hashToken = (token: string): string => {
  if (typeof token !== 'string' || token.trim().length === 0) {
    throw new Error('Token must be a non-empty string');
  }
  return createHash('sha256').update(token).digest('hex');
};

/**
 * Constant-time comparison of a candidate token with a stored SHA-256 token hash.
 */
export const verifyTokenHash = (token: string, storedHash: string): boolean => {
  if (
    typeof token !== 'string' ||
    token.trim().length === 0 ||
    typeof storedHash !== 'string' ||
    storedHash.trim().length === 0
  ) {
    return false;
  }

  const candidateHash = hashToken(token);
  const candidateBuffer = Buffer.from(candidateHash, 'hex');
  const storedBuffer = Buffer.from(storedHash, 'hex');

  if (candidateBuffer.length !== storedBuffer.length) {
    return false;
  }

  return timingSafeEqual(candidateBuffer, storedBuffer);
};

/**
 * Create a new server-side authentication session for an existing user.
 */
export const createSession = async (
  params: CreateSessionParams
): Promise<ISessionDocument> => {
  if (!params.userId) {
    throw ApiError.badRequest('User ID is required to create a session');
  }

  if (!params.refreshToken || typeof params.refreshToken !== 'string') {
    throw ApiError.badRequest('Refresh token is required to create a session');
  }

  if (
    !params.expiresAt ||
    !(params.expiresAt instanceof Date) ||
    isNaN(params.expiresAt.getTime())
  ) {
    throw ApiError.badRequest('Valid expiration date is required to create a session');
  }

  if (params.expiresAt.getTime() <= Date.now()) {
    throw ApiError.badRequest('Session expiration date must be in the future');
  }

  const sessionId = params.sessionId || randomUUID();
  const refreshTokenHash = hashToken(params.refreshToken);

  const session = await Session.create({
    sessionId,
    userId: params.userId,
    refreshTokenHash,
    expiresAt: params.expiresAt,
    userAgent: params.userAgent,
    ipAddress: params.ipAddress,
  });

  return session;
};

/**
 * Retrieve a session document by its unique sessionId without validation assertions.
 */
export const getSessionById = async (
  sessionId: string
): Promise<ISessionDocument | null> => {
  if (typeof sessionId !== 'string' || sessionId.trim().length === 0) {
    return null;
  }
  return Session.findOne({ sessionId });
};

/**
 * Look up and validate a session. Rejects missing, revoked, expired, or mismatched sessions.
 */
export const validateSession = async (
  sessionId: string,
  candidateRefreshToken?: string
): Promise<ISessionDocument> => {
  if (typeof sessionId !== 'string' || sessionId.trim().length === 0) {
    throw ApiError.unauthorized('Session ID is required');
  }

  // Explicitly select refreshTokenHash for verification
  const session = await Session.findOne({ sessionId }).select('+refreshTokenHash');

  if (!session) {
    throw ApiError.unauthorized('Session not found or invalid');
  }

  if (session.isRevoked) {
    throw ApiError.unauthorized('Session has been revoked');
  }

  // Explicit application-level expiration verification independent of MongoDB TTL cleanup
  if (session.expiresAt.getTime() <= Date.now()) {
    throw ApiError.unauthorized('Session has expired');
  }

  if (candidateRefreshToken !== undefined) {
    const isMatch = verifyTokenHash(candidateRefreshToken, session.refreshTokenHash);
    if (!isMatch) {
      throw ApiError.unauthorized('Invalid refresh token for session');
    }
  }

  session.lastUsedAt = new Date();
  await session.save();

  return session;
};

/**
 * Atomically rotate a session's refresh token hash.
 * Conditioned on the session being active, non-expired, and matching the exact old token hash.
 * Fails atomically if another concurrent request has already rotated or revoked the token.
 */
export const rotateSessionToken = async (
  params: RotateSessionTokenParams
): Promise<ISessionDocument> => {
  if (
    !params.sessionId ||
    typeof params.sessionId !== 'string' ||
    params.sessionId.trim().length === 0
  ) {
    throw ApiError.badRequest('Session ID is required for token rotation');
  }

  if (
    !params.oldRefreshToken ||
    typeof params.oldRefreshToken !== 'string' ||
    params.oldRefreshToken.trim().length === 0
  ) {
    throw ApiError.badRequest('Current refresh token is required for token rotation');
  }

  if (
    !params.newRefreshToken ||
    typeof params.newRefreshToken !== 'string' ||
    params.newRefreshToken.trim().length === 0
  ) {
    throw ApiError.badRequest('New refresh token is required for token rotation');
  }

  const oldHash = hashToken(params.oldRefreshToken);
  const newHash = hashToken(params.newRefreshToken);

  // Atomic conditional update: ensures at most one concurrent request succeeds
  const updatedSession = await Session.findOneAndUpdate(
    {
      sessionId: params.sessionId,
      refreshTokenHash: oldHash,
      isRevoked: false,
      expiresAt: { $gt: new Date() },
    },
    {
      $set: {
        refreshTokenHash: newHash,
        lastUsedAt: new Date(),
      },
    },
    { new: true }
  );

  if (!updatedSession) {
    throw ApiError.unauthorized('Session has already been rotated, expired, or revoked');
  }

  return updatedSession;
};

/**
 * Revoke a single session by its unique sessionId.
 */
export const revokeSession = async (sessionId: string): Promise<boolean> => {
  if (typeof sessionId !== 'string' || sessionId.trim().length === 0) {
    return false;
  }

  const result = await Session.updateOne(
    { sessionId, isRevoked: false },
    { $set: { isRevoked: true, revokedAt: new Date() } }
  );

  return result.modifiedCount > 0;
};

/**
 * Revoke all active sessions belonging to a specific user, with optional current session exclusion.
 */
export const revokeAllUserSessions = async (
  userId: string | Types.ObjectId,
  exceptSessionId?: string
): Promise<number> => {
  if (!userId) {
    return 0;
  }

  const query: Record<string, unknown> = {
    userId,
    isRevoked: false,
  };

  if (exceptSessionId) {
    query.sessionId = { $ne: exceptSessionId };
  }

  const result = await Session.updateMany(query, {
    $set: { isRevoked: true, revokedAt: new Date() },
  });

  return result.modifiedCount;
};