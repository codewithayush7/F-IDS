import { rotateSessionToken, hashToken } from '../../src/modules/auth/auth.service.js';
import { Session } from '../../src/modules/auth/session.model.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('Atomic Token Rotation Primitive (auth.service.ts)', () => {
  const mockSessionId = 'atomic-rotation-session-id-123';
  const oldToken = 'old_refresh_token_value_abc';
  const newToken = 'new_refresh_token_value_xyz';

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('atomically updates refreshTokenHash and lastUsedAt when criteria match', async () => {
    const mockUpdatedDoc = {
      sessionId: mockSessionId,
      refreshTokenHash: hashToken(newToken),
      lastUsedAt: new Date(),
      isRevoked: false,
    };

    const findOneAndUpdateSpy = jest
      .spyOn(Session, 'findOneAndUpdate')
      .mockResolvedValue(mockUpdatedDoc as any);

    const result = await rotateSessionToken({
      sessionId: mockSessionId,
      oldRefreshToken: oldToken,
      newRefreshToken: newToken,
    });

    expect(findOneAndUpdateSpy).toHaveBeenCalledWith(
      {
        sessionId: mockSessionId,
        refreshTokenHash: hashToken(oldToken),
        isRevoked: false,
        expiresAt: { $gt: expect.any(Date) },
      },
      {
        $set: {
          refreshTokenHash: hashToken(newToken),
          lastUsedAt: expect.any(Date),
        },
      },
      { new: true }
    );

    expect(result.refreshTokenHash).toBe(hashToken(newToken));
  });

  it('rejects rotation and throws 401 if atomic update finds no matching active session (concurrent replay)', async () => {
    // Simulating a concurrent request that already rotated the token or revoked the session
    jest.spyOn(Session, 'findOneAndUpdate').mockResolvedValue(null);

    await expect(
      rotateSessionToken({
        sessionId: mockSessionId,
        oldRefreshToken: oldToken,
        newRefreshToken: newToken,
      })
    ).rejects.toThrow('Session has already been rotated, expired, or revoked');
  });

  it('validates required parameters', async () => {
    await expect(
      rotateSessionToken({
        sessionId: '',
        oldRefreshToken: oldToken,
        newRefreshToken: newToken,
      })
    ).rejects.toThrow(ApiError);

    await expect(
      rotateSessionToken({
        sessionId: mockSessionId,
        oldRefreshToken: '',
        newRefreshToken: newToken,
      })
    ).rejects.toThrow(ApiError);

    await expect(
      rotateSessionToken({
        sessionId: mockSessionId,
        oldRefreshToken: oldToken,
        newRefreshToken: '',
      })
    ).rejects.toThrow(ApiError);
  });
});

