import request from 'supertest';
import { Types } from 'mongoose';
import { createApp } from '../../src/app.js';
import { User } from '../../src/modules/auth/auth.model.js';
import { Session } from '../../src/modules/auth/session.model.js';
import { hashPassword } from '../../src/modules/auth/password.util.js';
import { hashToken } from '../../src/modules/auth/auth.service.js';
import {
  signAccessToken,
  signRefreshToken,
} from '../../src/utils/generateToken.js';
import { UserRole } from '../../src/constants/role.constants.js';

describe('Auth Routes (Integration: /api/v1/auth)', () => {
  const app = createApp({
    checkMongoHealth: async () => ({
      status: 'up',
      connected: true,
      readyState: 1,
      supportsTransactions: false,
    }),
    checkRedisHealth: async () => ({
      status: 'up',
      connected: true,
    }),
  });

  const mockUserId = new Types.ObjectId();
  const mockEmail = 'analyst@f-ids.local';
  const plaintextPassword = 'SuperSecretP@ssword2026!';
  let validPasswordHash: string;

  beforeAll(async () => {
    // 6 rounds for fast execution in tests
    validPasswordHash = await hashPassword(plaintextPassword, 6);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe('POST /api/v1/auth/login', () => {
    it('successfully authenticates active user, sets HttpOnly cookie, and returns access token', async () => {
      const mockUserDoc = {
        _id: mockUserId,
        email: mockEmail,
        passwordHash: validPasswordHash,
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
        save: jest.fn().mockResolvedValue(true),
      };

      jest.spyOn(User, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockUserDoc),
      } as any);

      jest.spyOn(Session, 'create').mockResolvedValue({} as any);

      const response = await request(app)
        .post('/api/v1/auth/login')
        .send({
          email: '  ANALYST@f-ids.local  ', // Tests normalization
          password: plaintextPassword,
        });

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
      expect(response.body.data.accessToken).toBeDefined();
      expect(response.body.data.user.email).toBe(mockEmail);

      // Verify sensitive password hash and raw refresh token are NOT in response body
      expect(response.body.data.passwordHash).toBeUndefined();
      expect(response.body.data.refreshToken).toBeUndefined();
      expect(JSON.stringify(response.body)).not.toContain(validPasswordHash);

      // Verify cookie security attributes
      const cookieHeader = response.headers['set-cookie'];
      expect(cookieHeader).toBeDefined();
      const cookieStr = Array.isArray(cookieHeader) ? cookieHeader[0] : cookieHeader;
      expect(cookieStr).toContain('refreshToken=');
      expect(cookieStr).toContain('Path=/api/v1/auth');
      expect(cookieStr).toContain('HttpOnly');
      expect(cookieStr).toContain('SameSite=Strict');
    });

    it('returns generic 401 when user email is not found', async () => {
      jest.spyOn(User, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(null),
      } as any);

      const response = await request(app)
        .post('/api/v1/auth/login')
        .send({
          email: 'unknown@f-ids.local',
          password: plaintextPassword,
        });

      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
      expect(response.body.message).toBe('Invalid email or password');
    });

    it('returns generic 401 when password does not match', async () => {
      const mockUserDoc = {
        _id: mockUserId,
        email: mockEmail,
        passwordHash: validPasswordHash,
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };

      jest.spyOn(User, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockUserDoc),
      } as any);

      const response = await request(app)
        .post('/api/v1/auth/login')
        .send({
          email: mockEmail,
          password: 'IncorrectPassword123!',
        });

      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
      expect(response.body.message).toBe('Invalid email or password');
    });

    it('rejects login for deactivated user with 401', async () => {
      const inactiveUserDoc = {
        _id: mockUserId,
        email: mockEmail,
        passwordHash: validPasswordHash,
        role: UserRole.SECURITY_ANALYST,
        isActive: false,
      };

      jest.spyOn(User, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(inactiveUserDoc),
      } as any);

      const response = await request(app)
        .post('/api/v1/auth/login')
        .send({
          email: mockEmail,
          password: plaintextPassword,
        });

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('deactivated');
    });

    it('returns 400 validation error when required fields are missing or malformed', async () => {
      const responseMissingPwd = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: mockEmail });

      expect(responseMissingPwd.status).toBe(400);

      const responseInvalidEmail = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: 'not-an-email', password: plaintextPassword });

      expect(responseInvalidEmail.status).toBe(400);
    });
  });

  describe('POST /api/v1/auth/refresh', () => {
    const mockSessionId = 'session-id-for-refresh-test';
    let validRefreshToken: string;
    let initialTokenHash: string;

    beforeEach(() => {
      validRefreshToken = signRefreshToken({
        userId: mockUserId.toString(),
        tokenId: mockSessionId,
      });
      initialTokenHash = hashToken(validRefreshToken);
    });

    it('successfully verifies presented refresh token, rotates hash atomically, sets new cookie and returns access token', async () => {
      const mockActiveSession = {
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: initialTokenHash,
        expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 24),
        isRevoked: false,
      };

      const mockActiveUser = {
        _id: mockUserId,
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockActiveSession),
      } as any);

      jest.spyOn(User, 'findById').mockResolvedValue(mockActiveUser as any);

      const rotateSpy = jest.spyOn(Session, 'findOneAndUpdate').mockResolvedValue({
        sessionId: mockSessionId,
      } as any);

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${validRefreshToken}`]);

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
      expect(response.body.data.accessToken).toBeDefined();

      // Ensure atomic rotation was invoked with matching old token hash
      expect(rotateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          sessionId: mockSessionId,
          refreshTokenHash: initialTokenHash,
          isRevoked: false,
        }),
        expect.any(Object),
        expect.any(Object)
      );

      // Verify replacement cookie
      const cookieHeader = response.headers['set-cookie'];
      expect(cookieHeader).toBeDefined();
      const cookieStr = Array.isArray(cookieHeader) ? cookieHeader[0] : cookieHeader;
      expect(cookieStr).toContain('refreshToken=');
      expect(cookieStr).toContain('Path=/api/v1/auth');
    });

    it('rejects refresh when cookie is missing', async () => {
      const response = await request(app).post('/api/v1/auth/refresh');
      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Refresh token is required');
    });

    it('rejects refresh when token is malformed', async () => {
      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', ['refreshToken=malformed.jwt.token']);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Invalid refresh token');
    });

    it('rejects refresh when an access token is presented (token purpose and secret separation)', async () => {
      const accessTokenPresented = signAccessToken({
        userId: mockUserId.toString(),
        role: UserRole.SECURITY_ANALYST,
      });

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${accessTokenPresented}`]);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Invalid refresh token');
    });

    it('rejects refresh when token has expired', async () => {
      const expiredToken = signRefreshToken({
        userId: mockUserId.toString(),
        tokenId: mockSessionId,
        expiresIn: '-1s',
      });

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${expiredToken}`]);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('expired');
    });

    it('rejects refresh when session is missing from database', async () => {
      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(null),
      } as any);

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${validRefreshToken}`]);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Session not found or invalid');
    });

    it('rejects refresh when session is marked revoked', async () => {
      const revokedSession = {
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: initialTokenHash,
        expiresAt: new Date(Date.now() + 1000 * 60 * 60),
        isRevoked: true,
      };

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(revokedSession),
      } as any);

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${validRefreshToken}`]);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Session has been revoked');
    });

    it('rejects refresh when session has expired in database', async () => {
      const expiredSession = {
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: initialTokenHash,
        expiresAt: new Date(Date.now() - 1000 * 60), // Past
        isRevoked: false,
      };

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(expiredSession),
      } as any);

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${validRefreshToken}`]);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Session has expired');
    });

    it('rejects refresh when user is inactive or missing', async () => {
      const mockActiveSession = {
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: initialTokenHash,
        expiresAt: new Date(Date.now() + 1000 * 60 * 60),
        isRevoked: false,
      };

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockActiveSession),
      } as any);

      jest.spyOn(User, 'findById').mockResolvedValue(null);

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${validRefreshToken}`]);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('User not found or deactivated');
    });

    it('rejects refresh when presented token does not match stored hash', async () => {
      const mockSessionWithDifferentHash = {
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: hashToken('completely_different_token_123'),
        expiresAt: new Date(Date.now() + 1000 * 60 * 60),
        isRevoked: false,
      };

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockSessionWithDifferentHash),
      } as any);

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${validRefreshToken}`]);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Invalid refresh token for session');
    });

    it('handles concurrent refresh: rejects stale request when another concurrent request already rotated the token', async () => {
      const mockActiveSession = {
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: initialTokenHash,
        expiresAt: new Date(Date.now() + 1000 * 60 * 60),
        isRevoked: false,
      };

      const mockActiveUser = {
        _id: mockUserId,
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockActiveSession),
      } as any);

      jest.spyOn(User, 'findById').mockResolvedValue(mockActiveUser as any);

      // Simulate concurrent rotation conflict where conditional update returns null
      jest.spyOn(Session, 'findOneAndUpdate').mockResolvedValue(null);

      const response = await request(app)
        .post('/api/v1/auth/refresh')
        .set('Cookie', [`refreshToken=${validRefreshToken}`]);

      expect(response.status).toBe(401);
      expect(response.body.message).toContain('Session has already been rotated');
    });
  });

  describe('POST /api/v1/auth/logout', () => {
    it('revokes the session associated with the presented token and clears cookie', async () => {
      const mockSessionId = 'logout-session-123';
      const validRefreshToken = signRefreshToken({
        userId: mockUserId.toString(),
        tokenId: mockSessionId,
      });

      const updateSpy = jest.spyOn(Session, 'updateOne').mockResolvedValue({
        modifiedCount: 1,
        acknowledged: true,
        matchedCount: 1,
        upsertedCount: 0,
        upsertedId: null,
      });

      const response = await request(app)
        .post('/api/v1/auth/logout')
        .set('Cookie', [`refreshToken=${validRefreshToken}`]);

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
      expect(response.body.message).toBe('Logged out successfully');

      expect(updateSpy).toHaveBeenCalledWith(
        { sessionId: mockSessionId, isRevoked: false },
        expect.any(Object)
      );

      // Verify cookie clear header
      const cookieHeader = response.headers['set-cookie'];
      expect(cookieHeader).toBeDefined();
      const cookieStr = Array.isArray(cookieHeader) ? cookieHeader[0] : cookieHeader;
      expect(cookieStr).toContain('refreshToken=;');
      expect(cookieStr).toContain('Path=/api/v1/auth');
    });

    it('is safe to retry: returns 200 and clears cookie even when token is missing or malformed', async () => {
      const responseNoCookie = await request(app).post('/api/v1/auth/logout');

      expect(responseNoCookie.status).toBe(200);
      expect(responseNoCookie.body.success).toBe(true);

      const cookieHeader = responseNoCookie.headers['set-cookie'];
      expect(cookieHeader).toBeDefined();

      const responseMalformed = await request(app)
        .post('/api/v1/auth/logout')
        .set('Cookie', ['refreshToken=garbage.not.a.jwt']);

      expect(responseMalformed.status).toBe(200);
      expect(responseMalformed.body.success).toBe(true);
    });
  });
});
