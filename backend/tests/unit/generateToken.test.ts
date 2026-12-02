import {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
} from '../../src/utils/generateToken.js';
import { UserRole } from '../../src/constants/role.constants.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('Token Generation and Verification Utilities (generateToken.ts)', () => {
  const sampleUserId = '507f1f77bcf86cd799439011';
  const sampleRole = UserRole.SECURITY_ANALYST;

  describe('signAccessToken and verifyAccessToken', () => {
    it('signs and verifies a valid access token with required claims', () => {
      const token = signAccessToken({
        userId: sampleUserId,
        role: sampleRole,
      });

      expect(typeof token).toBe('string');

      const decoded = verifyAccessToken(token);
      expect(decoded.sub).toBe(sampleUserId);
      expect(decoded.role).toBe(sampleRole);
      expect(decoded.type).toBe('access');
      expect(decoded.exp).toBeDefined();
    });

    it('rejects an empty or whitespace access token string', () => {
      expect(() => verifyAccessToken('')).toThrow(ApiError);
      expect(() => verifyAccessToken('   ')).toThrow(ApiError);
    });

    it('rejects a malformed or tampered access token', () => {
      const token = signAccessToken({
        userId: sampleUserId,
        role: sampleRole,
      });

      const tamperedToken = `${token.slice(0, -6)}xxxxxx`;
      expect(() => verifyAccessToken(tamperedToken)).toThrow(ApiError);
    });

    it('rejects an expired access token', () => {
      const expiredToken = signAccessToken(
        {
          userId: sampleUserId,
          role: sampleRole,
          expiresIn: '-1s',
        }
      );

      try {
        verifyAccessToken(expiredToken);
        fail('Expected verifyAccessToken to throw ApiError');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiError = err as ApiError;
        expect(apiError.statusCode).toBe(401);
        expect(apiError.message).toContain('expired');
      }
    });
  });

  describe('signRefreshToken and verifyRefreshToken', () => {
    it('signs and verifies a valid refresh token with optional jti', () => {
      const sampleJti = 'session_uuid_12345';
      const token = signRefreshToken({
        userId: sampleUserId,
        tokenId: sampleJti,
      });

      expect(typeof token).toBe('string');

      const decoded = verifyRefreshToken(token);
      expect(decoded.sub).toBe(sampleUserId);
      expect(decoded.jti).toBe(sampleJti);
      expect(decoded.type).toBe('refresh');
      expect(decoded.exp).toBeDefined();
    });

    it('rejects an empty or whitespace refresh token string', () => {
      expect(() => verifyRefreshToken('')).toThrow(ApiError);
      expect(() => verifyRefreshToken('   ')).toThrow(ApiError);
    });

    it('rejects a malformed refresh token', () => {
      expect(() => verifyRefreshToken('invalid.token.signature')).toThrow(ApiError);
    });

    it('rejects an expired refresh token', () => {
      const expiredToken = signRefreshToken({
        userId: sampleUserId,
        expiresIn: '-1s',
      });

      try {
        verifyRefreshToken(expiredToken);
        fail('Expected verifyRefreshToken to throw ApiError');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiError = err as ApiError;
        expect(apiError.statusCode).toBe(401);
        expect(apiError.message).toContain('expired');
      }
    });
  });

  describe('Token purpose separation and distinct secret enforcement', () => {
    it('rejects a refresh token when passed to verifyAccessToken (purpose separation)', () => {
      const refreshToken = signRefreshToken({
        userId: sampleUserId,
      });

      // Even if signed, verifyAccessToken must reject type !== 'access'
      // Note: Because access and refresh use distinct secrets, verification fails
      expect(() => verifyAccessToken(refreshToken)).toThrow(ApiError);
    });

    it('rejects an access token when passed to verifyRefreshToken (purpose separation)', () => {
      const accessToken = signAccessToken({
        userId: sampleUserId,
        role: sampleRole,
      });

      // verifyRefreshToken must reject access tokens
      expect(() => verifyRefreshToken(accessToken)).toThrow(ApiError);
    });

    it('rejects tokens signed with identical secret if the type claim does not match', () => {
      const sharedTestSecret = 'shared_test_secret_for_isolation_testing_123';

      // Create a token with type: 'refresh' using the test secret
      const refreshTokenWithSharedSecret = signRefreshToken(
        { userId: sampleUserId },
        sharedTestSecret
      );

      // Pass it to verifyAccessToken providing the same secret to test pure type validation
      try {
        verifyAccessToken(refreshTokenWithSharedSecret, sharedTestSecret);
        fail('Expected verifyAccessToken to reject refresh token even with valid signature');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiError = err as ApiError;
        expect(apiError.statusCode).toBe(401);
        expect(apiError.message).toContain('expected access token');
      }

      // Create a token with type: 'access' using the test secret
      const accessTokenWithSharedSecret = signAccessToken(
        { userId: sampleUserId, role: sampleRole },
        sharedTestSecret
      );

      // Pass it to verifyRefreshToken providing the same secret to test pure type validation
      try {
        verifyRefreshToken(accessTokenWithSharedSecret, sharedTestSecret);
        fail('Expected verifyRefreshToken to reject access token even with valid signature');
      } catch (err) {
        expect(err).toBeInstanceOf(ApiError);
        const apiError = err as ApiError;
        expect(apiError.statusCode).toBe(401);
        expect(apiError.message).toContain('expected refresh token');
      }
    });
  });
});

