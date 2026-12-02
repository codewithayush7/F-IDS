import { randomUUID } from 'node:crypto';
import type { Request, Response, CookieOptions } from 'express';
import { User } from './auth.model.js';
import { Session } from './session.model.js';
import {
  createSession,
  rotateSessionToken,
  revokeSession,
  verifyTokenHash,
} from './auth.service.js';
import { comparePassword } from './password.util.js';
import {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} from '../../utils/generateToken.js';
import { getEnv } from '../../configs/env.config.js';
import { ApiError } from '../../utils/apiError.js';
import { ApiResponse } from '../../utils/apiResponse.js';

export const REFRESH_COOKIE_NAME = 'refreshToken';

export const parseExpiryToMs = (expiryStr: string): number => {
  const match = expiryStr.match(/^(\d+)([smhd])?$/i);
  if (!match) {
    return 30 * 24 * 60 * 60 * 1000; // default 30 days
  }
  const val = parseInt(match[1], 10);
  const unit = (match[2] || 's').toLowerCase();
  switch (unit) {
    case 's':
      return val * 1000;
    case 'm':
      return val * 60 * 1000;
    case 'h':
      return val * 60 * 60 * 1000;
    case 'd':
      return val * 24 * 60 * 60 * 1000;
    default:
      return 30 * 24 * 60 * 60 * 1000;
  }
};

export const getCookieOptions = (envConfig = getEnv()): CookieOptions => {
  const isProd = envConfig.NODE_ENV === 'production';
  const maxAgeMs = parseExpiryToMs(envConfig.JWT_REFRESH_EXPIRES_IN);

  return {
    httpOnly: true,
    secure: isProd,
    sameSite: 'strict',
    path: '/api/v1/auth',
    maxAge: maxAgeMs,
  };
};

export const getClearCookieOptions = (envConfig = getEnv()): CookieOptions => {
  const isProd = envConfig.NODE_ENV === 'production';
  return {
    httpOnly: true,
    secure: isProd,
    sameSite: 'strict',
    path: '/api/v1/auth',
  };
};

export const parseCookieHeader = (header?: string): Record<string, string> => {
  if (!header) return {};
  const cookies: Record<string, string> = {};
  for (const pair of header.split(';')) {
    const trimmed = pair.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx !== -1) {
      const name = trimmed.substring(0, eqIdx).trim();
      const val = trimmed.substring(eqIdx + 1).trim();
      try {
        cookies[name] = decodeURIComponent(val);
      } catch {
        cookies[name] = val;
      }
    }
  }
  return cookies;
};

export const extractRefreshToken = (req: Request): string | undefined => {
  const reqCookies = (req as unknown as { cookies?: Record<string, string> }).cookies;
  if (reqCookies?.[REFRESH_COOKIE_NAME]) {
    return reqCookies[REFRESH_COOKIE_NAME];
  }

  const parsed = parseCookieHeader(req.headers.cookie);
  if (parsed[REFRESH_COOKIE_NAME]) {
    return parsed[REFRESH_COOKIE_NAME];
  }

  if (req.body?.refreshToken && typeof req.body.refreshToken === 'string') {
    return req.body.refreshToken.trim();
  }

  return undefined;
};

/**
 * Handle user authentication and session establishment.
 * POST /api/v1/auth/login
 */
export const login = async (req: Request, res: Response): Promise<void> => {
  const { email, password } = req.body;

  // Retrieve user, explicitly selecting the password hash
  const user = await User.findOne({ email }).select('+passwordHash');

  // Generic unauthorized response prevents account enumeration
  if (!user) {
    throw ApiError.unauthorized('Invalid email or password');
  }

  if (!user.isActive) {
    throw ApiError.unauthorized('Account has been deactivated');
  }

  const isPasswordValid = await comparePassword(password, user.passwordHash);
  if (!isPasswordValid) {
    throw ApiError.unauthorized('Invalid email or password');
  }

  // Record login activity
  user.lastLoginAt = new Date();
  await user.save();

  // Generate unique session identifier and sign tokens
  const sessionId = randomUUID();
  const accessToken = signAccessToken({
    userId: user._id.toString(),
    role: user.role,
  });

  const refreshToken = signRefreshToken({
    userId: user._id.toString(),
    tokenId: sessionId,
  });

  const envConfig = getEnv();
  const expiryMs = parseExpiryToMs(envConfig.JWT_REFRESH_EXPIRES_IN);
  const expiresAt = new Date(Date.now() + expiryMs);

  // Persist session (only the SHA-256 hash of the refresh token is stored)
  await createSession({
    userId: user._id,
    refreshToken,
    expiresAt,
    sessionId,
    userAgent: req.get('user-agent'),
    ipAddress: req.ip || req.socket.remoteAddress,
  });

  // Set refresh token in HttpOnly cookie
  res.cookie(REFRESH_COOKIE_NAME, refreshToken, getCookieOptions(envConfig));

  // Return access token in response body (never return passwordHash or raw refresh token)
  res.status(200).json(
    ApiResponse.success('Login successful', {
      accessToken,
      user: {
        id: user._id.toString(),
        email: user.email,
        role: user.role,
      },
    })
  );
};

/**
 * Handle refresh token rotation and issue replacement credentials.
 * POST /api/v1/auth/refresh
 */
export const refresh = async (req: Request, res: Response): Promise<void> => {
  const presentedToken = extractRefreshToken(req);
  if (!presentedToken) {
    throw ApiError.unauthorized('Refresh token is required');
  }

  // 1. Verify token signature, structure, and type === 'refresh'
  const decoded = verifyRefreshToken(presentedToken);

  if (!decoded.jti) {
    throw ApiError.unauthorized('Invalid token payload: missing session identifier');
  }

  // 2. Retrieve session and verify state
  const session = await Session.findOne({ sessionId: decoded.jti }).select('+refreshTokenHash');
  if (!session) {
    throw ApiError.unauthorized('Session not found or invalid');
  }

  if (session.isRevoked) {
    throw ApiError.unauthorized('Session has been revoked');
  }

  // 3. Application-level expiration check
  if (session.expiresAt.getTime() <= Date.now()) {
    throw ApiError.unauthorized('Session has expired');
  }

  // 4. Verify token subject matches session user
  if (session.userId.toString() !== decoded.sub) {
    throw ApiError.unauthorized('Token subject mismatch');
  }

  // 5. Verify presented token against stored hash in constant time
  const isMatch = verifyTokenHash(presentedToken, session.refreshTokenHash);
  if (!isMatch) {
    throw ApiError.unauthorized('Invalid refresh token for session');
  }

  // 6. Confirm user still exists and remains active
  const user = await User.findById(session.userId);
  if (!user || !user.isActive) {
    throw ApiError.unauthorized('User not found or deactivated');
  }

  // 7. Issue new access token and replacement refresh token
  const newAccessToken = signAccessToken({
    userId: user._id.toString(),
    role: user.role,
  });

  const newRefreshToken = signRefreshToken({
    userId: user._id.toString(),
    tokenId: session.sessionId,
  });

  // 8. Atomically rotate stored hash: ensures only one concurrent request succeeds
  await rotateSessionToken({
    sessionId: session.sessionId,
    oldRefreshToken: presentedToken,
    newRefreshToken,
  });

  const envConfig = getEnv();

  // 9. Update HttpOnly cookie and return new access token
  res.cookie(REFRESH_COOKIE_NAME, newRefreshToken, getCookieOptions(envConfig));

  res.status(200).json(
    ApiResponse.success('Token refreshed successfully', {
      accessToken: newAccessToken,
    })
  );
};

/**
 * Revoke the current session and clear authentication cookies.
 * POST /api/v1/auth/logout
 */
export const logout = async (req: Request, res: Response): Promise<void> => {
  const presentedToken = extractRefreshToken(req);

  if (presentedToken) {
    try {
      const decoded = verifyRefreshToken(presentedToken);
      if (decoded.jti) {
        await revokeSession(decoded.jti);
      }
    } catch {
      // Safe retry: proceed to clear cookie without error or user disclosure
    }
  }

  // Always clear cookie with identical path/security attributes
  res.clearCookie(REFRESH_COOKIE_NAME, getClearCookieOptions());

  res.status(200).json(ApiResponse.success('Logged out successfully'));
};
