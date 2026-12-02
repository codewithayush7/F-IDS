import type { Request, Response, NextFunction } from 'express';
import {
  authorizeRoles,
  authorizePermission,
  requireAdmin,
} from '../../src/middlewares/role.middleware.js';
import { UserRole } from '../../src/constants/role.constants.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('Role Middleware (Unit: authorizeRoles & authorizePermission)', () => {
  let req: Partial<Request>;
  let res: Partial<Response>;
  let next: jest.MockedFunction<NextFunction>;

  beforeEach(() => {
    req = {};
    res = {};
    next = jest.fn();
    jest.clearAllMocks();
  });

  describe('authorizeRoles', () => {
    it('rejects with 401 if req.user is undefined (unauthenticated request)', () => {
      req.user = undefined;
      const middleware = authorizeRoles(UserRole.SECURITY_ADMIN);

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith(expect.any(ApiError));
      const err = next.mock.calls[0][0] as unknown as ApiError;
      expect(err.statusCode).toBe(401);
      expect(err.message).toBe('Authentication required');
    });

    it('rejects with 401 if req.user has no role', () => {
      req.user = {
        userId: '123',
        id: '123',
        _id: '123',
        email: 'test@internal',
        role: undefined as any,
        isActive: true,
      };
      const middleware = authorizeRoles(UserRole.SECURITY_ADMIN);

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith(expect.any(ApiError));
      const err = next.mock.calls[0][0] as unknown as ApiError;
      expect(err.statusCode).toBe(401);
    });

    it('allows Security Admin to access admin-only endpoint', () => {
      req.user = {
        userId: 'admin-123',
        id: 'admin-123',
        _id: 'admin-123',
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };
      const middleware = authorizeRoles(UserRole.SECURITY_ADMIN);

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith();
    });

    it('denies Security Analyst access to admin-only endpoint with 403 Forbidden', () => {
      req.user = {
        userId: 'analyst-123',
        id: 'analyst-123',
        _id: 'analyst-123',
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };
      const middleware = authorizeRoles(UserRole.SECURITY_ADMIN);

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith(expect.any(ApiError));
      const err = next.mock.calls[0][0] as unknown as ApiError;
      expect(err.statusCode).toBe(403);
      expect(err.message).toBe('Forbidden: insufficient permissions');
    });

    it('allows Security Analyst to access analyst-permitted endpoint', () => {
      req.user = {
        userId: 'analyst-123',
        id: 'analyst-123',
        _id: 'analyst-123',
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };
      const middleware = authorizeRoles(UserRole.SECURITY_ANALYST);

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith();
    });

    it('allows both Admin and Analyst when multiple roles are configured', () => {
      const middleware = authorizeRoles(UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST);

      // Test with Analyst
      req.user = {
        userId: 'analyst-123',
        id: 'analyst-123',
        _id: 'analyst-123',
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };
      middleware(req as Request, res as Response, next);
      expect(next).toHaveBeenLastCalledWith();

      // Test with Admin
      req.user = {
        userId: 'admin-123',
        id: 'admin-123',
        _id: 'admin-123',
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };
      middleware(req as Request, res as Response, next);
      expect(next).toHaveBeenLastCalledWith();
    });

    it('supports array argument syntax', () => {
      const middleware = authorizeRoles([UserRole.SECURITY_ADMIN]);
      req.user = {
        userId: 'admin-123',
        id: 'admin-123',
        _id: 'admin-123',
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith();
    });

    it('fails closed with 403 Forbidden when invalid / unrecognized role is configured', () => {
      const middleware = authorizeRoles('INVALID_ROLE_NOT_IN_SYSTEM' as any);
      req.user = {
        userId: 'admin-123',
        id: 'admin-123',
        _id: 'admin-123',
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith(expect.any(ApiError));
      const err = next.mock.calls[0][0] as unknown as ApiError;
      expect(err.statusCode).toBe(403);
      expect(err.message).toBe('Forbidden: no valid roles configured');
    });

    it('fails closed with 403 Forbidden when no roles are configured', () => {
      const middleware = authorizeRoles();
      req.user = {
        userId: 'admin-123',
        id: 'admin-123',
        _id: 'admin-123',
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith(expect.any(ApiError));
      const err = next.mock.calls[0][0] as unknown as ApiError;
      expect(err.statusCode).toBe(403);
      expect(err.message).toBe('Forbidden: no valid roles configured');
    });

    it('requireAdmin convenience shortcut permits Admin and denies Analyst', () => {
      // Admin check
      req.user = {
        userId: 'admin-123',
        id: 'admin-123',
        _id: 'admin-123',
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };
      requireAdmin(req as Request, res as Response, next);
      expect(next).toHaveBeenLastCalledWith();

      // Analyst check
      req.user = {
        userId: 'analyst-123',
        id: 'analyst-123',
        _id: 'analyst-123',
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };
      requireAdmin(req as Request, res as Response, next);
      const err = next.mock.calls[1][0] as unknown as ApiError;
      expect(err.statusCode).toBe(403);
    });
  });

  describe('authorizePermission', () => {
    it('permits Admin with admin-only permission users:write', () => {
      req.user = {
        userId: 'admin-123',
        id: 'admin-123',
        _id: 'admin-123',
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };
      const middleware = authorizePermission('users:write');

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith();
    });

    it('denies Analyst when accessing admin-only permission users:write with 403', () => {
      req.user = {
        userId: 'analyst-123',
        id: 'analyst-123',
        _id: 'analyst-123',
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };
      const middleware = authorizePermission('users:write');

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith(expect.any(ApiError));
      const err = next.mock.calls[0][0] as unknown as ApiError;
      expect(err.statusCode).toBe(403);
    });

    it('permits Analyst when accessing analyst-allowed permission attacks:read', () => {
      req.user = {
        userId: 'analyst-123',
        id: 'analyst-123',
        _id: 'analyst-123',
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };
      const middleware = authorizePermission('attacks:read');

      middleware(req as Request, res as Response, next);

      expect(next).toHaveBeenCalledWith();
    });
  });
});

