import type { UserRole } from '../../constants/role.constants.js';

/**
 * Public, sanitized user representation returned by administrative endpoints.
 * Never includes password hashes or session tokens.
 */
export interface UserPublicDto {
  id: string;
  email: string;
  role: UserRole;
  isActive: boolean;
  lastLoginAt?: Date;
  createdAt?: Date;
  updatedAt?: Date;
}

export interface ListUsersQuery {
  page: number;
  limit: number;
}

export interface PaginatedUsersResult {
  users: UserPublicDto[];
  pagination: {
    page: number;
    limit: number;
    totalUsers: number;
    totalPages: number;
    hasNextPage: boolean;
    hasPrevPage: boolean;
  };
}

export interface CreateUserInput {
  email: string;
  password: string;
  role: UserRole;
}

export interface UpdateUserRoleParams {
  targetUserId: string;
  newRole: UserRole;
  requestingAdminId: string;
}

export interface UpdateUserStatusParams {
  targetUserId: string;
  isActive: boolean;
  requestingAdminId: string;
}

