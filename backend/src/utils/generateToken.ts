import jwt, { type SignOptions, type JwtPayload } from 'jsonwebtoken';
import { getEnv } from '../configs/env.config.js';
import { UserRole } from '../constants/role.constants.js';
import { ApiError } from './apiError.js';

export type TokenType = 'access' | 'refresh';

export interface AccessTokenClaims {
  sub: string;
  role: UserRole;
  type: 'access';
}

export interface RefreshTokenClaims {
  sub: string;
  jti?: string;
  type: 'refresh';
}

export type DecodedAccessToken = AccessTokenClaims & JwtPayload;
export type DecodedRefreshToken = RefreshTokenClaims & JwtPayload;

export interface AccessTokenOptions {
  userId: string;
  role: UserRole;
  expiresIn?: string;
}

export interface RefreshTokenOptions {
  userId: string;
  tokenId?: string;
  expiresIn?: string;
}

/**
 * Sign an Access Token with type 'access' using JWT_SECRET.
 *
 * @param options User ID and role for claims
 * @param secretOverride Optional secret for testing
 * @returns Signed JWT access token string
 */
export const signAccessToken = (
  options: AccessTokenOptions,
  secretOverride?: string
): string => {
  const envConfig = getEnv();
  const secret = secretOverride || envConfig.JWT_SECRET;

  const payload: AccessTokenClaims = {
    sub: options.userId,
    role: options.role,
    type: 'access',
  };

  const signOptions: SignOptions = {
    expiresIn: (options.expiresIn || envConfig.JWT_EXPIRES_IN) as SignOptions['expiresIn'],
  };

  return jwt.sign(payload, secret, signOptions);
};

/**
 * Sign a Refresh Token with type 'refresh' using JWT_REFRESH_SECRET.
 *
 * @param options User ID and optional token ID (jti) for claims
 * @param secretOverride Optional secret for testing
 * @returns Signed JWT refresh token string
 */
export const signRefreshToken = (
  options: RefreshTokenOptions,
  secretOverride?: string
): string => {
  const envConfig = getEnv();
  const secret = secretOverride || envConfig.JWT_REFRESH_SECRET;

  const payload: RefreshTokenClaims = {
    sub: options.userId,
    type: 'refresh',
    ...(options.tokenId ? { jti: options.tokenId } : {}),
  };

  const signOptions: SignOptions = {
    expiresIn: (options.expiresIn || envConfig.JWT_REFRESH_EXPIRES_IN) as SignOptions['expiresIn'],
  };

  return jwt.sign(payload, secret, signOptions);
};

/**
 * Verify and decode an Access Token. Enforces valid signature and type === 'access'.
 *
 * @param token Raw JWT access token string
 * @param secretOverride Optional secret for testing
 * @returns Decoded access token claims
 */
export const verifyAccessToken = (
  token: string,
  secretOverride?: string
): DecodedAccessToken => {
  if (typeof token !== 'string' || token.trim().length === 0) {
    throw ApiError.unauthorized('Access token is required');
  }

  const envConfig = getEnv();
  const secret = secretOverride || envConfig.JWT_SECRET;

  try {
    const decoded = jwt.verify(token, secret) as JwtPayload;

    if (decoded.type !== 'access') {
      throw ApiError.unauthorized('Invalid token purpose: expected access token');
    }

    if (!decoded.sub || typeof decoded.sub !== 'string') {
      throw ApiError.unauthorized('Invalid token payload: missing subject');
    }

    return decoded as DecodedAccessToken;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (err instanceof jwt.TokenExpiredError) {
      throw ApiError.unauthorized('Access token has expired');
    }
    if (err instanceof jwt.JsonWebTokenError) {
      throw ApiError.unauthorized('Invalid access token');
    }
    throw ApiError.unauthorized('Token verification failed');
  }
};

/**
 * Verify and decode a Refresh Token. Enforces valid signature and type === 'refresh'.
 *
 * @param token Raw JWT refresh token string
 * @param secretOverride Optional secret for testing
 * @returns Decoded refresh token claims
 */
export const verifyRefreshToken = (
  token: string,
  secretOverride?: string
): DecodedRefreshToken => {
  if (typeof token !== 'string' || token.trim().length === 0) {
    throw ApiError.unauthorized('Refresh token is required');
  }

  const envConfig = getEnv();
  const secret = secretOverride || envConfig.JWT_REFRESH_SECRET;

  try {
    const decoded = jwt.verify(token, secret) as JwtPayload;

    if (decoded.type !== 'refresh') {
      throw ApiError.unauthorized('Invalid token purpose: expected refresh token');
    }

    if (!decoded.sub || typeof decoded.sub !== 'string') {
      throw ApiError.unauthorized('Invalid token payload: missing subject');
    }

    return decoded as DecodedRefreshToken;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (err instanceof jwt.TokenExpiredError) {
      throw ApiError.unauthorized('Refresh token has expired');
    }
    if (err instanceof jwt.JsonWebTokenError) {
      throw ApiError.unauthorized('Invalid refresh token');
    }
    throw ApiError.unauthorized('Token verification failed');
  }
};
