import mongoose from 'mongoose';
import {
  listUsers,
  getUserById,
  createUser,
  updateUserRole,
  updateUserStatus,
  toPublicUser,
} from '../../src/modules/user/user.service.js';
import { User } from '../../src/modules/auth/auth.model.js';
import * as authService from '../../src/modules/auth/auth.service.js';
import * as passwordUtil from '../../src/modules/auth/password.util.js';
import { UserRole } from '../../src/constants/role.constants.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('User Service (Unit)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const analystId = new mongoose.Types.ObjectId().toString();
  const otherAdminId = new mongoose.Types.ObjectId().toString();

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe('toPublicUser', () => {
    it('sanitizes user and excludes passwordHash, password, and internal fields', () => {
      const mockDoc = {
        _id: new mongoose.Types.ObjectId(analystId),
        email: 'analyst@f-ids.internal',
        passwordHash: '$2a$10$insecureFakeHashValue',
        password: '$2a$10$insecureFakeHashValue',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
        lastLoginAt: new Date(),
        createdAt: new Date(),
        updatedAt: new Date(),
        __v: 0,
      };

      const result = toPublicUser(mockDoc as any);

      expect(result.id).toBe(analystId);
      expect(result.email).toBe('analyst@f-ids.internal');
      expect(result.role).toBe(UserRole.SECURITY_ANALYST);
      expect(result.isActive).toBe(true);
      expect(result.lastLoginAt).toBeDefined();
      expect((result as any).passwordHash).toBeUndefined();
      expect((result as any).password).toBeUndefined();
      expect((result as any).__v).toBeUndefined();
    });
  });

  describe('listUsers', () => {
    it('returns paginated users with deterministic sort and default bounds', async () => {
      const mockUsers = [
        {
          _id: new mongoose.Types.ObjectId(adminId),
          email: 'admin@f-ids.internal',
          role: UserRole.SECURITY_ADMIN,
          isActive: true,
          createdAt: new Date(),
        },
        {
          _id: new mongoose.Types.ObjectId(analystId),
          email: 'analyst@f-ids.internal',
          role: UserRole.SECURITY_ANALYST,
          isActive: true,
          createdAt: new Date(),
        },
      ];

      const leanSpy = jest.fn().mockResolvedValue(mockUsers);
      const limitSpy = jest.fn().mockReturnValue({ lean: leanSpy });
      const skipSpy = jest.fn().mockReturnValue({ limit: limitSpy });
      const sortSpy = jest.fn().mockReturnValue({ skip: skipSpy });
      const selectSpy = jest.fn().mockReturnValue({ sort: sortSpy });

      jest.spyOn(User, 'find').mockReturnValue({ select: selectSpy } as any);
      jest.spyOn(User, 'countDocuments').mockResolvedValue(2 as any);

      const result = await listUsers({ page: 1, limit: 10 });

      expect(selectSpy).toHaveBeenCalledWith('email role isActive lastLoginAt createdAt updatedAt');
      expect(sortSpy).toHaveBeenCalledWith({ createdAt: -1, _id: -1 });
      expect(skipSpy).toHaveBeenCalledWith(0);
      expect(limitSpy).toHaveBeenCalledWith(10);
      expect(result.users.length).toBe(2);
      expect(result.pagination).toEqual({
        page: 1,
        limit: 10,
        totalUsers: 2,
        totalPages: 1,
        hasNextPage: false,
        hasPrevPage: false,
      });
      expect((result.users[0] as any).passwordHash).toBeUndefined();
    });

    it('caps limit at 100 and ensures minimum page of 1', async () => {
      const leanSpy = jest.fn().mockResolvedValue([]);
      const limitSpy = jest.fn().mockReturnValue({ lean: leanSpy });
      const skipSpy = jest.fn().mockReturnValue({ limit: limitSpy });
      const sortSpy = jest.fn().mockReturnValue({ skip: skipSpy });
      const selectSpy = jest.fn().mockReturnValue({ sort: sortSpy });

      jest.spyOn(User, 'find').mockReturnValue({ select: selectSpy } as any);
      jest.spyOn(User, 'countDocuments').mockResolvedValue(0 as any);

      await listUsers({ page: -5, limit: 500 });

      expect(skipSpy).toHaveBeenCalledWith(0); // page 1 -> skip 0
      expect(limitSpy).toHaveBeenCalledWith(100); // capped at 100
    });
  });

  describe('getUserById', () => {
    it('returns sanitized public user when found', async () => {
      const mockUser = {
        _id: new mongoose.Types.ObjectId(analystId),
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      };

      jest.spyOn(User, 'findById').mockReturnValue({
        select: jest.fn().mockResolvedValue(mockUser),
      } as any);

      const result = await getUserById(analystId);

      expect(result.id).toBe(analystId);
      expect(result.email).toBe('analyst@f-ids.internal');
      expect((result as any).passwordHash).toBeUndefined();
    });

    it('throws 404 when user is not found', async () => {
      jest.spyOn(User, 'findById').mockReturnValue({
        select: jest.fn().mockResolvedValue(null),
      } as any);

      await expect(getUserById(analystId)).rejects.toThrow(ApiError);
      await expect(getUserById(analystId)).rejects.toMatchObject({
        statusCode: 404,
        message: 'User not found',
      });
    });
  });

  describe('createUser', () => {
    it('hashes password, normalizes email, and creates user with isActive: true', async () => {
      const rawPassword = 'StrongPassword123!';
      const hashedPassword = '$2a$10$hashedPasswordValue123';

      jest.spyOn(User, 'findOne').mockResolvedValue(null);
      const hashSpy = jest
        .spyOn(passwordUtil, 'hashPassword')
        .mockResolvedValue(hashedPassword);

      const mockCreated = {
        _id: new mongoose.Types.ObjectId(),
        email: 'newuser@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const createSpy = jest
        .spyOn(User, 'create')
        .mockResolvedValue(mockCreated as any);

      const result = await createUser({
        email: '  NewUser@F-IDS.Internal ',
        password: rawPassword,
        role: UserRole.SECURITY_ANALYST,
      });

      expect(hashSpy).toHaveBeenCalledWith(rawPassword);
      expect(createSpy).toHaveBeenCalledWith({
        email: 'newuser@f-ids.internal',
        passwordHash: hashedPassword,
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      });
      expect(result.email).toBe('newuser@f-ids.internal');
      expect((result as any).passwordHash).toBeUndefined();
    });

    it('throws 409 Conflict if email is already registered', async () => {
      jest.spyOn(User, 'findOne').mockResolvedValue({ _id: 'existing-id' } as any);

      await expect(
        createUser({
          email: 'duplicate@f-ids.internal',
          password: 'Password123!',
          role: UserRole.SECURITY_ANALYST,
        })
      ).rejects.toMatchObject({
        statusCode: 409,
        message: 'Email address is already in use',
      });
    });

    it('catches MongoDB duplicate key error and throws 409 Conflict', async () => {
      jest.spyOn(User, 'findOne').mockResolvedValue(null);
      jest.spyOn(passwordUtil, 'hashPassword').mockResolvedValue('hash123');

      const mongoDuplicateError: any = new Error('E11000 duplicate key error');
      mongoDuplicateError.code = 11000;
      jest.spyOn(User, 'create').mockRejectedValue(mongoDuplicateError);

      await expect(
        createUser({
          email: 'race-duplicate@f-ids.internal',
          password: 'Password123!',
          role: UserRole.SECURITY_ANALYST,
        })
      ).rejects.toMatchObject({
        statusCode: 409,
        message: 'Email address is already in use',
      });
    });
  });

  describe('updateUserRole', () => {
    it('successfully updates user role', async () => {
      const mockUser = {
        _id: new mongoose.Types.ObjectId(analystId),
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
        save: jest.fn().mockResolvedValue(true),
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockUser as any);

      const result = await updateUserRole({
        targetUserId: analystId,
        newRole: UserRole.SECURITY_ADMIN,
        requestingAdminId: adminId,
      });

      expect(mockUser.role).toBe(UserRole.SECURITY_ADMIN);
      expect(mockUser.save).toHaveBeenCalled();
      expect(result.role).toBe(UserRole.SECURITY_ADMIN);
    });

    it('prevents administrator self-demotion with 400 Bad Request', async () => {
      const mockAdmin = {
        _id: new mongoose.Types.ObjectId(adminId),
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockAdmin as any);

      await expect(
        updateUserRole({
          targetUserId: adminId,
          newRole: UserRole.SECURITY_ANALYST,
          requestingAdminId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 400,
        message: 'Administrators cannot demote their own account',
      });
    });

    it('prevents demoting the last active Security Admin with 400 Bad Request', async () => {
      const mockTargetAdmin = {
        _id: new mongoose.Types.ObjectId(otherAdminId),
        email: 'otheradmin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockTargetAdmin as any);
      // Only 1 active admin remains in the system
      jest.spyOn(User, 'countDocuments').mockResolvedValue(1 as any);

      await expect(
        updateUserRole({
          targetUserId: otherAdminId,
          newRole: UserRole.SECURITY_ANALYST,
          requestingAdminId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 400,
        message: 'Cannot demote the last active Security Admin',
      });
    });

    it('allows demoting an admin when another active admin exists', async () => {
      const mockTargetAdmin = {
        _id: new mongoose.Types.ObjectId(otherAdminId),
        email: 'otheradmin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
        save: jest.fn().mockResolvedValue(true),
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockTargetAdmin as any);
      // 2 active admins exist in the system
      jest.spyOn(User, 'countDocuments').mockResolvedValue(2 as any);

      const result = await updateUserRole({
        targetUserId: otherAdminId,
        newRole: UserRole.SECURITY_ANALYST,
        requestingAdminId: adminId,
      });

      expect(mockTargetAdmin.role).toBe(UserRole.SECURITY_ANALYST);
      expect(result.role).toBe(UserRole.SECURITY_ANALYST);
    });

    it('throws 404 when target user does not exist', async () => {
      jest.spyOn(User, 'findById').mockResolvedValue(null);

      await expect(
        updateUserRole({
          targetUserId: 'nonexistent-id',
          newRole: UserRole.SECURITY_ADMIN,
          requestingAdminId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 404,
        message: 'User not found',
      });
    });
  });

  describe('updateUserStatus', () => {
    it('deactivates user and revokes all active refresh sessions', async () => {
      const mockUser = {
        _id: new mongoose.Types.ObjectId(analystId),
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
        save: jest.fn().mockResolvedValue(true),
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      const revokeSpy = jest
        .spyOn(authService, 'revokeAllUserSessions')
        .mockResolvedValue(3);

      const result = await updateUserStatus({
        targetUserId: analystId,
        isActive: false,
        requestingAdminId: adminId,
      });

      expect(mockUser.isActive).toBe(false);
      expect(mockUser.save).toHaveBeenCalled();
      expect(revokeSpy).toHaveBeenCalledWith(mockUser._id);
      expect(result.isActive).toBe(false);
    });

    it('reactivates user without revoking sessions', async () => {
      const mockUser = {
        _id: new mongoose.Types.ObjectId(analystId),
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: false,
        save: jest.fn().mockResolvedValue(true),
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockUser as any);
      const revokeSpy = jest.spyOn(authService, 'revokeAllUserSessions');

      const result = await updateUserStatus({
        targetUserId: analystId,
        isActive: true,
        requestingAdminId: adminId,
      });

      expect(mockUser.isActive).toBe(true);
      expect(mockUser.save).toHaveBeenCalled();
      expect(revokeSpy).not.toHaveBeenCalled();
      expect(result.isActive).toBe(true);
    });

    it('prevents administrator self-deactivation with 400 Bad Request', async () => {
      const mockAdmin = {
        _id: new mongoose.Types.ObjectId(adminId),
        email: 'admin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockAdmin as any);

      await expect(
        updateUserStatus({
          targetUserId: adminId,
          isActive: false,
          requestingAdminId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 400,
        message: 'Administrators cannot deactivate their own account',
      });
    });

    it('prevents deactivating the last active Security Admin with 400 Bad Request', async () => {
      const mockTargetAdmin = {
        _id: new mongoose.Types.ObjectId(otherAdminId),
        email: 'otheradmin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockTargetAdmin as any);
      // Only 1 active admin exists
      jest.spyOn(User, 'countDocuments').mockResolvedValue(1 as any);

      await expect(
        updateUserStatus({
          targetUserId: otherAdminId,
          isActive: false,
          requestingAdminId: adminId,
        })
      ).rejects.toMatchObject({
        statusCode: 400,
        message: 'Cannot deactivate the last active Security Admin',
      });
    });

    it('allows deactivating an admin when multiple active admins exist', async () => {
      const mockTargetAdmin = {
        _id: new mongoose.Types.ObjectId(otherAdminId),
        email: 'otheradmin@f-ids.internal',
        role: UserRole.SECURITY_ADMIN,
        isActive: true,
        save: jest.fn().mockResolvedValue(true),
      };

      jest.spyOn(User, 'findById').mockResolvedValue(mockTargetAdmin as any);
      jest.spyOn(User, 'countDocuments').mockResolvedValue(2 as any);
      jest.spyOn(authService, 'revokeAllUserSessions').mockResolvedValue(1);

      const result = await updateUserStatus({
        targetUserId: otherAdminId,
        isActive: false,
        requestingAdminId: adminId,
      });

      expect(mockTargetAdmin.isActive).toBe(false);
      expect(result.isActive).toBe(false);
    });
  });
});

