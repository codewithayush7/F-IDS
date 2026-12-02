import type { Request, Response, NextFunction, RequestHandler } from 'express';
import {
  UserRole,
  ALL_ROLES,
  type RolePermission,
  hasPermission,
} from '../constants/role.constants.js';
import { ApiError } from '../utils/apiError.js';

/**
 * Reusable role-based authorization middleware.
 *
 * Requirements:
 * - Authentication must run before role authorization.
 * - Unauthenticated requests receive 401 Unauthorized.
 * - Authenticated users lacking the required role receive 403 Forbidden.
 * - Only existing documented roles are allowed.
 * - Invalid or empty role configurations fail closed with 403 Forbidden.
 *
 * Example usage:
 *   router.get('/admin-example', authenticate, authorizeRoles(UserRole.SECURITY_ADMIN), handler);
 */
export const authorizeRoles = (
  ...roles: (UserRole | readonly UserRole[] | UserRole[])[]
): RequestHandler => {
  const flatRoles = roles.flat();
  const validRoles = flatRoles.filter((r): r is UserRole =>
    ALL_ROLES.includes(r as UserRole)
  );

  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user || !req.user.role) {
      return next(ApiError.unauthorized('Authentication required'));
    }

    if (validRoles.length === 0) {
      return next(ApiError.forbidden('Forbidden: no valid roles configured'));
    }

    if (!validRoles.includes(req.user.role)) {
      return next(ApiError.forbidden('Forbidden: insufficient permissions'));
    }

    next();
  };
};

/**
 * Optional granular permission authorization middleware using role constants.
 */
export const authorizePermission = (permission: RolePermission): RequestHandler => {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user || !req.user.role) {
      return next(ApiError.unauthorized('Authentication required'));
    }

    if (!hasPermission(req.user.role, permission)) {
      return next(ApiError.forbidden('Forbidden: insufficient permissions'));
    }

    next();
  };
};

export const requireAdmin = authorizeRoles(UserRole.SECURITY_ADMIN);
export const requireRoles = authorizeRoles;
export default authorizeRoles;
