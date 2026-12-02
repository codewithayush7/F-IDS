import {
  UserRole,
  ALL_ROLES,
  ROLES,
  ROLE_PERMISSIONS,
  isAdmin,
  isAnalyst,
  hasPermission,
} from '../../src/constants/role.constants.js';

describe('Role Constants and RBAC Definitions (role.constants.ts)', () => {
  it('defines stable, typed role constants for Security Admin and Security Analyst', () => {
    expect(UserRole.SECURITY_ADMIN).toBe('SECURITY_ADMIN');
    expect(UserRole.SECURITY_ANALYST).toBe('SECURITY_ANALYST');
    expect(ROLES.ADMIN).toBe('SECURITY_ADMIN');
    expect(ROLES.ANALYST).toBe('SECURITY_ANALYST');
  });

  it('contains only human user roles in ALL_ROLES and excludes IDS nodes', () => {
    expect(ALL_ROLES).toEqual(['SECURITY_ADMIN', 'SECURITY_ANALYST']);
    expect(ALL_ROLES).not.toContain('IDS_NODE');
    expect(ALL_ROLES).not.toContain('NODE');
    expect(ALL_ROLES).toHaveLength(2);
  });

  it('correctly identifies admin and analyst roles via helper predicates', () => {
    expect(isAdmin(UserRole.SECURITY_ADMIN)).toBe(true);
    expect(isAdmin(UserRole.SECURITY_ANALYST)).toBe(false);
    expect(isAdmin(null)).toBe(false);
    expect(isAdmin(undefined)).toBe(false);

    expect(isAnalyst(UserRole.SECURITY_ANALYST)).toBe(true);
    expect(isAnalyst(UserRole.SECURITY_ADMIN)).toBe(false);
    expect(isAnalyst(null)).toBe(false);
  });

  it('ensures analysts do NOT receive administrator-only permissions', () => {
    // Admin has user and node management, attack dataset write, and model management
    expect(hasPermission(UserRole.SECURITY_ADMIN, 'users:write')).toBe(true);
    expect(hasPermission(UserRole.SECURITY_ADMIN, 'nodes:write')).toBe(true);
    expect(hasPermission(UserRole.SECURITY_ADMIN, 'attacks:write')).toBe(true);
    expect(hasPermission(UserRole.SECURITY_ADMIN, 'models:write')).toBe(true);
    expect(hasPermission(UserRole.SECURITY_ADMIN, 'system:configure')).toBe(true);

    // Analyst must NOT have admin write/management permissions
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'users:write')).toBe(false);
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'nodes:write')).toBe(false);
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'attacks:write')).toBe(false);
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'models:write')).toBe(false);
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'system:configure')).toBe(false);
  });

  it('grants analysts read observation and alert triage permissions', () => {
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'nodes:read')).toBe(true);
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'attacks:read')).toBe(true);
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'models:read')).toBe(true);
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'alerts:read')).toBe(true);
    expect(hasPermission(UserRole.SECURITY_ANALYST, 'alerts:write')).toBe(true);
  });
});

