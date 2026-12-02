import type { Request, Response, NextFunction } from 'express';
import mongoose from 'mongoose';
import jwt from 'jsonwebtoken';
import { authenticate } from '../../src/middlewares/auth.middleware.js';
import { User } from '../../src/modules/auth/auth.model.js';
import { UserRole } from '../../src/constants/role.constants.js';
import { signAccessToken, signRefreshToken } from '../../src/utils/generateToken.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('Auth Middleware (Unit: authenticate)', () => {
  const validMongoId = new mongoose.Types.ObjectId().toString();

  let req: Partial<Request>;
  let res: Partial<Response>;
  let next: jest.MockedFunction<NextFunction>;

  beforeEach(() => {
    req = {
      headers: {},
    };
    res = {};
    next = jest.fn();
    jest.clearAllMocks();
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('rejects when Authorization header is missing', async () => {
    req.headers = {};

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('Authorization header is required');
  });

  it('rejects when Authorization header is not a string', async () => {
    req.headers = { authorization: undefined };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
  });

  it('rejects when Authorization header does not use Bearer scheme', async () => {
    req.headers = { authorization: 'Basic dXNlcjpwYXNz' };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toContain('Bearer token required');
  });

  it('rejects when Authorization header has Bearer without a token', async () => {
    req.headers = { authorization: 'Bearer   ' };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
  });

  it('rejects when Authorization header has extraneous parts', async () => {
    req.headers = { authorization: 'Bearer token1 token2' };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toContain('Bearer token required');
  });

  it('rejects malformed token strings', async () => {
    req.headers = { authorization: 'Bearer invalid.jwt.token' };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('Invalid access token');
  });

  it('rejects tokens signed with an invalid secret', async () => {
    const wrongSecretToken = signAccessToken(
      { userId: validMongoId, role: UserRole.SECURITY_ADMIN },
      'wrong_untrusted_secret_12345678901234'
    );
    req.headers = { authorization: `Bearer ${wrongSecretToken}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('Invalid access token');
  });

  it('rejects expired access tokens', async () => {
    const expiredToken = signAccessToken({
      userId: validMongoId,
      role: UserRole.SECURITY_ADMIN,
      expiresIn: '-1s',
    });
    req.headers = { authorization: `Bearer ${expiredToken}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('Access token has expired');
  });

  it('rejects refresh token presented as access token (token purpose separation)', async () => {
    const refreshToken = signRefreshToken({ userId: validMongoId });
    req.headers = { authorization: `Bearer ${refreshToken}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
  });

  it('rejects token when type is not access even if secret matches', async () => {
    const customToken = jwt.sign(
      { sub: validMongoId, type: 'refresh' },
      process.env.JWT_SECRET!
    );
    req.headers = { authorization: `Bearer ${customToken}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('Invalid token purpose: expected access token');
  });

  it('rejects token when subject is missing or not a string', async () => {
    const tokenNoSub = jwt.sign(
      { type: 'access', role: UserRole.SECURITY_ADMIN },
      process.env.JWT_SECRET!
    );
    req.headers = { authorization: `Bearer ${tokenNoSub}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('Invalid token payload: missing subject');
  });

  it('rejects invalid ObjectId subject without executing database query', async () => {
    const findByIdSpy = jest.spyOn(User, 'findById');
    const tokenInvalidId = jwt.sign(
      { sub: 'not-a-mongo-id', type: 'access' },
      process.env.JWT_SECRET!
    );
    req.headers = { authorization: `Bearer ${tokenInvalidId}` };

    await authenticate(req as Request, res as Response, next);

    expect(findByIdSpy).not.toHaveBeenCalled();
    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('User not found');
  });

  it('rejects when user does not exist in database', async () => {
    jest.spyOn(User, 'findById').mockResolvedValue(null);

    const token = signAccessToken({ userId: validMongoId, role: UserRole.SECURITY_ANALYST });
    req.headers = { authorization: `Bearer ${token}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('User not found');
  });

  it('rejects when user is inactive / deactivated', async () => {
    const mockUser = {
      _id: new mongoose.Types.ObjectId(validMongoId),
      email: 'deactivated@f-ids.internal',
      role: UserRole.SECURITY_ANALYST,
      isActive: false,
    };
    jest.spyOn(User, 'findById').mockResolvedValue(mockUser as any);

    const token = signAccessToken({ userId: validMongoId, role: UserRole.SECURITY_ANALYST });
    req.headers = { authorization: `Bearer ${token}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith(expect.any(ApiError));
    const err = next.mock.calls[0][0] as unknown as ApiError;
    expect(err.statusCode).toBe(401);
    expect(err.message).toBe('Account has been deactivated');
  });

  it('successfully authenticates active user and attaches strongly typed req.user context', async () => {
    const mockUser = {
      _id: new mongoose.Types.ObjectId(validMongoId),
      email: 'analyst@f-ids.internal',
      role: UserRole.SECURITY_ANALYST,
      isActive: true,
    };
    jest.spyOn(User, 'findById').mockResolvedValue(mockUser as any);

    const token = signAccessToken({ userId: validMongoId, role: UserRole.SECURITY_ANALYST });
    req.headers = { authorization: `Bearer ${token}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith();
    expect(req.user).toBeDefined();
    expect(req.user).toEqual({
      userId: validMongoId,
      id: validMongoId,
      _id: validMongoId,
      email: 'analyst@f-ids.internal',
      role: UserRole.SECURITY_ANALYST,
      isActive: true,
    });
  });

  it('gives precedence to current database role over stale JWT role claim', async () => {
    // JWT says SECURITY_ANALYST, but database was updated to SECURITY_ADMIN
    const mockUserInDb = {
      _id: new mongoose.Types.ObjectId(validMongoId),
      email: 'promoted@f-ids.internal',
      role: UserRole.SECURITY_ADMIN,
      isActive: true,
    };
    jest.spyOn(User, 'findById').mockResolvedValue(mockUserInDb as any);

    const staleToken = signAccessToken({
      userId: validMongoId,
      role: UserRole.SECURITY_ANALYST,
    });
    req.headers = { authorization: `Bearer ${staleToken}` };

    await authenticate(req as Request, res as Response, next);

    expect(next).toHaveBeenCalledWith();
    expect(req.user?.role).toBe(UserRole.SECURITY_ADMIN);
  });
});

