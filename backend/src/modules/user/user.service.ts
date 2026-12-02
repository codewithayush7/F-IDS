import { User, type IUserDocument } from '../auth/auth.model.js';
import { hashPassword } from '../auth/password.util.js';
import { revokeAllUserSessions } from '../auth/auth.service.js';
import { UserRole } from '../../constants/role.constants.js';
import { ApiError } from '../../utils/apiError.js';
import type {
  UserPublicDto,
  ListUsersQuery,
  PaginatedUsersResult,
  CreateUserInput,
  UpdateUserRoleParams,
  UpdateUserStatusParams,
} from './user.types.js';

/**
 * Sanitizes a User document into a public DTO.
 * Explicitly excludes password hashes, password aliases, and internal properties.
 */
export const toPublicUser = (user: IUserDocument | Record<string, any>): UserPublicDto => {
  const id = user._id ? user._id.toString() : user.id;
  return {
    id,
    email: user.email,
    role: user.role,
    isActive: user.isActive,
    lastLoginAt: user.lastLoginAt,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
  };
};

/**
 * Lists users with bounded pagination and deterministic sorting.
 */
export const listUsers = async (
  query: ListUsersQuery
): Promise<PaginatedUsersResult> => {
  const page = Math.max(1, query.page || 1);
  const limit = Math.min(100, Math.max(1, query.limit || 10));
  const skip = (page - 1) * limit;

  const [users, totalUsers] = await Promise.all([
    User.find()
      .select('email role isActive lastLoginAt createdAt updatedAt')
      .sort({ createdAt: -1, _id: -1 })
      .skip(skip)
      .limit(limit)
      .lean(),
    User.countDocuments(),
  ]);

  const totalPages = Math.ceil(totalUsers / limit) || 1;

  return {
    users: users.map((u) => toPublicUser(u as unknown as IUserDocument)),
    pagination: {
      page,
      limit,
      totalUsers,
      totalPages,
      hasNextPage: page < totalPages,
      hasPrevPage: page > 1,
    },
  };
};

/**
 * Retrieves a single user by MongoDB ID.
 */
export const getUserById = async (id: string): Promise<UserPublicDto> => {
  const user = await User.findById(id).select(
    'email role isActive lastLoginAt createdAt updatedAt'
  );

  if (!user) {
    throw ApiError.notFound('User not found');
  }

  return toPublicUser(user);
};

/**
 * Creates a new user with hashed password and explicit role assignment.
 */
export const createUser = async (
  input: CreateUserInput
): Promise<UserPublicDto> => {
  const normalizedEmail = input.email.trim().toLowerCase();

  const existingUser = await User.findOne({ email: normalizedEmail });
  if (existingUser) {
    throw ApiError.conflict('Email address is already in use');
  }

  const passwordHash = await hashPassword(input.password);

  try {
    const newUser = await User.create({
      email: normalizedEmail,
      passwordHash,
      role: input.role,
      isActive: true,
    });

    return toPublicUser(newUser);
  } catch (err: any) {
    if (err && (err.code === 11000 || err.name === 'MongoServerError')) {
      throw ApiError.conflict('Email address is already in use');
    }
    throw err;
  }
};

/**
 * Updates a user's role with self-demotion and last-admin protections.
 *
 * Concurrency Note: The active admin count check protects against routine administrative
 * demotion of the final admin. In high-concurrency multi-admin race conditions without
 * distributed locks or transactions, concurrent demotions could technically pass the read check.
 */
export const updateUserRole = async (
  params: UpdateUserRoleParams
): Promise<UserPublicDto> => {
  const { targetUserId, newRole, requestingAdminId } = params;

  const user = await User.findById(targetUserId);
  if (!user) {
    throw ApiError.notFound('User not found');
  }

  // Prevent administrator self-demotion
  if (targetUserId === requestingAdminId && newRole !== UserRole.SECURITY_ADMIN) {
    throw ApiError.badRequest('Administrators cannot demote their own account');
  }

  // Prevent demotion of the last active Security Admin
  if (
    user.role === UserRole.SECURITY_ADMIN &&
    user.isActive &&
    newRole !== UserRole.SECURITY_ADMIN
  ) {
    const activeAdminCount = await User.countDocuments({
      role: UserRole.SECURITY_ADMIN,
      isActive: true,
    });

    if (activeAdminCount <= 1) {
      throw ApiError.badRequest('Cannot demote the last active Security Admin');
    }
  }

  user.role = newRole;
  await user.save();

  return toPublicUser(user);
};

/**
 * Activates or deactivates a user with self-deactivation and last-admin protections.
 * Revokes all active refresh sessions when a user is deactivated.
 *
 * Concurrency Note: The active admin count check protects against routine administrative
 * deactivation of the final admin.
 */
export const updateUserStatus = async (
  params: UpdateUserStatusParams
): Promise<UserPublicDto> => {
  const { targetUserId, isActive, requestingAdminId } = params;

  const user = await User.findById(targetUserId);
  if (!user) {
    throw ApiError.notFound('User not found');
  }

  // Prevent administrator self-deactivation
  if (targetUserId === requestingAdminId && !isActive) {
    throw ApiError.badRequest('Administrators cannot deactivate their own account');
  }

  // Prevent deactivation of the last active Security Admin
  if (user.role === UserRole.SECURITY_ADMIN && user.isActive && !isActive) {
    const activeAdminCount = await User.countDocuments({
      role: UserRole.SECURITY_ADMIN,
      isActive: true,
    });

    if (activeAdminCount <= 1) {
      throw ApiError.badRequest('Cannot deactivate the last active Security Admin');
    }
  }

  user.isActive = isActive;
  await user.save();

  // Revoke all active refresh sessions when an account is deactivated
  if (!isActive) {
    await revokeAllUserSessions(user._id);
  }

  return toPublicUser(user);
};

