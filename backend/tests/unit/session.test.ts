import mongoose, { Types } from 'mongoose';
import { Session, sessionSchema } from '../../src/modules/auth/session.model.js';
import {
  hashToken,
  verifyTokenHash,
  createSession,
  validateSession,
  revokeSession,
  revokeAllUserSessions,
  getSessionById,
} from '../../src/modules/auth/auth.service.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('Server-Side Authentication Sessions (session.model.ts & auth.service.ts)', () => {
  const mockUserId = new Types.ObjectId();
  const mockSessionId = 'test-session-uuid-12345';
  const mockRefreshToken = 'sample_refresh_token_string_value_67890';
  const futureExpiration = new Date(Date.now() + 1000 * 60 * 60 * 24 * 7); // +7 days
  const pastExpiration = new Date(Date.now() - 1000 * 60); // -1 minute

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe('Session Model and Schema Properties', () => {
    it('validates a valid session instance with required fields', () => {
      const session = new Session({
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: hashToken(mockRefreshToken),
        expiresAt: futureExpiration,
      });

      const error = session.validateSync();
      expect(error).toBeUndefined();
      expect(session.sessionId).toBe(mockSessionId);
      expect(session.isRevoked).toBe(false);
      expect(session.lastUsedAt).toBeDefined();
    });

    it('rejects missing required fields', () => {
      const session = new Session({});
      const error = session.validateSync();

      expect(error).toBeDefined();
      expect(error?.errors.sessionId).toBeDefined();
      expect(error?.errors.userId).toBeDefined();
      expect(error?.errors.refreshTokenHash).toBeDefined();
      expect(error?.errors.expiresAt).toBeDefined();
    });

    it('excludes refreshTokenHash from select by default', () => {
      const path = sessionSchema.path('refreshTokenHash');
      expect(path).toBeDefined();
      expect((path as unknown as { options?: { select?: boolean } }).options?.select).toBe(
        false
      );
    });

    it('strips refreshTokenHash and __v from toJSON and toObject', () => {
      const session = new Session({
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: hashToken(mockRefreshToken),
        expiresAt: futureExpiration,
      });

      const json = session.toJSON() as Record<string, unknown>;
      expect(json.refreshTokenHash).toBeUndefined();
      expect(json.__v).toBeUndefined();

      const obj = session.toObject() as unknown as Record<string, unknown>;
      expect(obj.refreshTokenHash).toBeUndefined();
      expect(obj.__v).toBeUndefined();
    });

    it('defines unique sessionId index and TTL index on expiresAt', () => {
      const indexes = sessionSchema.indexes();

      // Check TTL index on expiresAt
      const ttlIndex = indexes.find(
        ([fields, options]) => fields.expiresAt === 1 && options?.expireAfterSeconds === 0
      );
      expect(ttlIndex).toBeDefined();

      // Check compound index on userId and isRevoked
      const compoundIndex = indexes.find(
        ([fields]) => fields.userId === 1 && fields.isRevoked === 1
      );
      expect(compoundIndex).toBeDefined();
    });

    it('prevents multiple model re-compilation during execution', () => {
      expect(Session).toBeDefined();
      expect(mongoose.models.Session).toBe(Session);
    });
  });

  describe('Token Hashing Primitives', () => {
    it('generates a 64-character SHA-256 hex string for a token', () => {
      const hash1 = hashToken('token_123');
      const hash2 = hashToken('token_123');

      expect(hash1).toHaveLength(64);
      expect(hash1).toBe(hash2);
      expect(hash1).not.toContain('token_123');
    });

    it('rejects empty or non-string tokens in hashToken', () => {
      expect(() => hashToken('')).toThrow('Token must be a non-empty string');
      expect(() => hashToken('   ')).toThrow('Token must be a non-empty string');
    });

    it('verifies correct candidate token against stored hash in constant time', () => {
      const token = 'my_refresh_token_val';
      const storedHash = hashToken(token);

      expect(verifyTokenHash(token, storedHash)).toBe(true);
      expect(verifyTokenHash('wrong_token_val', storedHash)).toBe(false);
    });

    it('returns false safely for invalid token or storedHash inputs', () => {
      expect(verifyTokenHash('', 'valid_hash')).toBe(false);
      expect(verifyTokenHash('token', '')).toBe(false);
    });
  });

  describe('createSession', () => {
    it('creates a session with a hashed refresh token and valid attributes', async () => {
      const mockCreatedSession = {
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: hashToken(mockRefreshToken),
        expiresAt: futureExpiration,
        isRevoked: false,
      };

      jest.spyOn(Session, 'create').mockResolvedValue(mockCreatedSession as any);

      const session = await createSession({
        userId: mockUserId,
        refreshToken: mockRefreshToken,
        expiresAt: futureExpiration,
        sessionId: mockSessionId,
        userAgent: 'Jest/TestRunner',
        ipAddress: '127.0.0.1',
      });

      expect(Session.create).toHaveBeenCalledWith(
        expect.objectContaining({
          sessionId: mockSessionId,
          userId: mockUserId,
          refreshTokenHash: hashToken(mockRefreshToken),
          expiresAt: futureExpiration,
          userAgent: 'Jest/TestRunner',
          ipAddress: '127.0.0.1',
        })
      );
      expect(session.sessionId).toBe(mockSessionId);
    });

    it('rejects session creation with missing user ID or refresh token', async () => {
      await expect(
        createSession({
          userId: '',
          refreshToken: mockRefreshToken,
          expiresAt: futureExpiration,
        })
      ).rejects.toThrow(ApiError);

      await expect(
        createSession({
          userId: mockUserId,
          refreshToken: '',
          expiresAt: futureExpiration,
        })
      ).rejects.toThrow(ApiError);
    });

    it('rejects session creation with expiration date in the past', async () => {
      await expect(
        createSession({
          userId: mockUserId,
          refreshToken: mockRefreshToken,
          expiresAt: pastExpiration,
        })
      ).rejects.toThrow(ApiError);
    });
  });

  describe('getSessionById', () => {
    it('returns session document when found', async () => {
      const mockDoc = { sessionId: mockSessionId };
      jest.spyOn(Session, 'findOne').mockResolvedValue(mockDoc as any);

      const found = await getSessionById(mockSessionId);
      expect(found).toBe(mockDoc);
      expect(Session.findOne).toHaveBeenCalledWith({ sessionId: mockSessionId });
    });

    it('returns null when sessionId is missing or invalid', async () => {
      expect(await getSessionById('')).toBeNull();
      expect(await getSessionById('   ')).toBeNull();
    });
  });

  describe('validateSession', () => {
    const createMockSessionDoc = (overrides = {}) => {
      return {
        sessionId: mockSessionId,
        userId: mockUserId,
        refreshTokenHash: hashToken(mockRefreshToken),
        expiresAt: futureExpiration,
        isRevoked: false,
        lastUsedAt: new Date(),
        save: jest.fn().mockResolvedValue(true),
        ...overrides,
      };
    };

    it('validates and updates lastUsedAt for an active, non-expired session with matching token', async () => {
      const mockSession = createMockSessionDoc();

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockSession),
      } as any);

      const validated = await validateSession(mockSessionId, mockRefreshToken);

      expect(validated.sessionId).toBe(mockSessionId);
      expect(mockSession.save).toHaveBeenCalled();
    });

    it('rejects validation if session is missing from database', async () => {
      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(null),
      } as any);

      await expect(validateSession(mockSessionId)).rejects.toThrow(
        'Session not found or invalid'
      );
    });

    it('rejects validation if session is marked revoked', async () => {
      const revokedSession = createMockSessionDoc({ isRevoked: true });

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(revokedSession),
      } as any);

      await expect(validateSession(mockSessionId)).rejects.toThrow(
        'Session has been revoked'
      );
    });

    it('rejects validation if session has expired, independent of MongoDB TTL cleanup', async () => {
      const expiredSession = createMockSessionDoc({ expiresAt: pastExpiration });

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(expiredSession),
      } as any);

      await expect(validateSession(mockSessionId)).rejects.toThrow(
        'Session has expired'
      );
    });

    it('rejects validation if candidate refresh token does not match stored hash', async () => {
      const mockSession = createMockSessionDoc();

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockSession),
      } as any);

      await expect(
        validateSession(mockSessionId, 'different_or_tampered_refresh_token')
      ).rejects.toThrow('Invalid refresh token for session');
    });

    it('ensures a token from one session cannot validate against another session', async () => {
      const sessionA = createMockSessionDoc({
        sessionId: 'session-A',
        refreshTokenHash: hashToken('token-for-session-A'),
      });

      jest.spyOn(Session, 'findOne').mockReturnValue({
        select: jest.fn().mockResolvedValue(sessionA),
      } as any);

      // Attempting to validate session A with token from session B fails
      await expect(
        validateSession('session-A', 'token-for-session-B')
      ).rejects.toThrow('Invalid refresh token for session');
    });
  });

  describe('revokeSession', () => {
    it('sets isRevoked to true and revokedAt timestamp for active session', async () => {
      jest.spyOn(Session, 'updateOne').mockResolvedValue({
        modifiedCount: 1,
        acknowledged: true,
        matchedCount: 1,
        upsertedCount: 0,
        upsertedId: null,
      });

      const success = await revokeSession(mockSessionId);

      expect(success).toBe(true);
      expect(Session.updateOne).toHaveBeenCalledWith(
        { sessionId: mockSessionId, isRevoked: false },
        expect.objectContaining({
          $set: expect.objectContaining({
            isRevoked: true,
            revokedAt: expect.any(Date),
          }),
        })
      );
    });

    it('returns false when session was already revoked or not found', async () => {
      jest.spyOn(Session, 'updateOne').mockResolvedValue({
        modifiedCount: 0,
        acknowledged: true,
        matchedCount: 0,
        upsertedCount: 0,
        upsertedId: null,
      });

      const success = await revokeSession('non-existent-or-already-revoked');
      expect(success).toBe(false);
    });

    it('returns false safely for empty sessionId string', async () => {
      expect(await revokeSession('')).toBe(false);
      expect(await revokeSession('   ')).toBe(false);
    });
  });

  describe('revokeAllUserSessions', () => {
    it('revokes all active sessions for a user', async () => {
      jest.spyOn(Session, 'updateMany').mockResolvedValue({
        modifiedCount: 3,
        acknowledged: true,
        matchedCount: 3,
        upsertedCount: 0,
        upsertedId: null,
      });

      const count = await revokeAllUserSessions(mockUserId);

      expect(count).toBe(3);
      expect(Session.updateMany).toHaveBeenCalledWith(
        { userId: mockUserId, isRevoked: false },
        expect.objectContaining({
          $set: expect.objectContaining({
            isRevoked: true,
            revokedAt: expect.any(Date),
          }),
        })
      );
    });

    it('preserves an excepted session when exceptSessionId is provided', async () => {
      jest.spyOn(Session, 'updateMany').mockResolvedValue({
        modifiedCount: 2,
        acknowledged: true,
        matchedCount: 2,
        upsertedCount: 0,
        upsertedId: null,
      });

      const count = await revokeAllUserSessions(mockUserId, 'current-active-session');

      expect(count).toBe(2);
      expect(Session.updateMany).toHaveBeenCalledWith(
        {
          userId: mockUserId,
          isRevoked: false,
          sessionId: { $ne: 'current-active-session' },
        },
        expect.objectContaining({
          $set: expect.objectContaining({
            isRevoked: true,
            revokedAt: expect.any(Date),
          }),
        })
      );
    });

    it('returns 0 safely if userId is falsy', async () => {
      expect(await revokeAllUserSessions('')).toBe(0);
    });
  });
});

