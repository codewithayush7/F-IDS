/**
 * Human Security Roles for F-IDS Backend
 *
 * Security Admin: Full management access including users, nodes, and system configuration.
 * Security Analyst: Read-only observation, telemetry analysis, and alert triage.
 *
 * Note: IDS nodes authenticate via mTLS and are NOT human user roles.
 */
export const UserRole = {
  SECURITY_ADMIN: 'SECURITY_ADMIN',
  SECURITY_ANALYST: 'SECURITY_ANALYST',
} as const;

export type UserRole = (typeof UserRole)[keyof typeof UserRole];

/**
 * Array of all valid human user roles
 */
export const ALL_ROLES: readonly UserRole[] = [
  UserRole.SECURITY_ADMIN,
  UserRole.SECURITY_ANALYST,
] as const;

/**
 * Convenience aliases for backwards and shorthand compatibility
 */
export const ROLES = {
  ...UserRole,
  ADMIN: UserRole.SECURITY_ADMIN,
  ANALYST: UserRole.SECURITY_ANALYST,
} as const;

/**
 * Granular permissions mapped to human roles.
 * Security Analyst does not have administrative permissions.
 */
export const ROLE_PERMISSIONS = {
  [UserRole.SECURITY_ADMIN]: [
    'users:read',
    'users:write',
    'nodes:read',
    'nodes:write',
    'attacks:read',
    'attacks:write',
    'models:read',
    'models:write',
    'alerts:read',
    'alerts:write',
    'system:configure',
  ],
  [UserRole.SECURITY_ANALYST]: [
    'nodes:read',
    'attacks:read',
    'models:read',
    'alerts:read',
    'alerts:write',
  ],
} as const;

export type RolePermission =
  (typeof ROLE_PERMISSIONS)[typeof UserRole.SECURITY_ADMIN][number];

/**
 * Role checking helpers
 */
export const isAdmin = (role?: string | null): boolean =>
  role === UserRole.SECURITY_ADMIN;

export const isAnalyst = (role?: string | null): boolean =>
  role === UserRole.SECURITY_ANALYST;

export const hasPermission = (
  role: UserRole,
  permission: RolePermission
): boolean => {
  const permissions: readonly string[] = ROLE_PERMISSIONS[role] || [];
  return permissions.includes(permission);
};