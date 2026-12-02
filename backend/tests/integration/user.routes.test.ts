import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/app.js';
import { User } from '../../src/modules/auth/auth.model.js';
import * as authService from '../../src/modules/auth/auth.service.js';
import { UserRole } from '../../src/constants/role.constants.js';
import { signAccessToken } from '../../src/utils/generateToken.js';

describe('User Management Routes (Integration: /api/v1/users)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const analystId = new mongoose.Types.ObjectId().toString();
  const targetUserId = new mongoose.Types.ObjectId().toString();
  const secondAdminId = new mongoose.Types.ObjectId().toString();

  let adminToken: string;
  let analystToken: string;

  const app = createApp({
    checkMongoHealth: async () => ({
      status: 'up',
      connected: true,
      readyState: 1,
      supportsTransactions: false,
    }),
    checkRedisHealth: async () => ({
      status: 'up',
      connected: true,
    }),
  });

  beforeAll(() => {
    adminToken = signAccessToken({
      userId: adminId,
      role: UserRole.SECURITY_ADMIN,
    });
    analystToken = signAccessToken({
      userId: analystId,
      role: UserRole.SECURITY_ANALYST,
    });
  });

  beforeEach(() => {
    jest.clearAllMocks();

    // Default mock user resolver for auth middleware
    (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
      const idStr = id?.toString();
      if (idStr === adminId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(adminId),
          email: 'admin@f-ids.internal',
          role: UserRole.SECURITY_ADMIN,
          isActive: true,
        });
      }
      if (idStr === secondAdminId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(secondAdminId),
          email: 'admin2@f-ids.internal',
          role: UserRole.SECURITY_ADMIN,
          isActive: true,
        });
      }
      if (idStr === analystId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(analystId),
          email: 'analyst@f-ids.internal',
          role: UserRole.SECURITY_ANALYST,
          isActive: true,
        });
      }
      if (idStr === targetUserId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(targetUserId),
          email: 'target@f-ids.internal',
          role: UserRole.SECURITY_ANALYST,
          isActive: true,
          save: jest.fn().mockResolvedValue(true),
        });
      }
      return Promise.resolve(null);
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe('RBAC Route Protection', () => {
    it('denies unauthenticated access with 401 Unauthorized', async () => {
      const res = await request(app).get('/api/v1/users');
      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Authorization header is required');
    });

    it('denies Security Analyst access with 403 Forbidden', async () => {
      const res = await request(app)
        .get('/api/v1/users')
        .set('Authorization', `Bearer ${analystToken}`);

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Forbidden: insufficient permissions');
    });
  });

  describe('GET /api/v1/users (List Users)', () => {
    it('returns paginated users with deterministic sorting and bounds', async () => {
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

      const res = await request(app)
        .get('/api/v1/users?page=1&limit=10')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.users.length).toBe(2);
      expect(res.body.data.pagination).toEqual({
        page: 1,
        limit: 10,
        totalUsers: 2,
        totalPages: 1,
        hasNextPage: false,
        hasPrevPage: false,
      });

      // Assert that passwordHash is never returned
      res.body.data.users.forEach((u: any) => {
        expect(u.passwordHash).toBeUndefined();
        expect(u.password).toBeUndefined();
      });
    });

    it('rejects invalid query parameters with 400 Validation Error', async () => {
      const res = await request(app)
        .get('/api/v1/users?page=-1&limit=200')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Validation failed');
    });
  });

  describe('GET /api/v1/users/:id (Retrieve User)', () => {
    it('returns 400 when user ID parameter is not a valid MongoDB ObjectId', async () => {
      const res = await request(app)
        .get('/api/v1/users/invalid-non-object-id')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.details).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ field: 'id', message: 'Invalid user ID format' }),
        ])
      );
    });

    it('returns 404 when user is not found', async () => {
      const nonExistentId = new mongoose.Types.ObjectId().toString();

      // auth middleware finds admin, but getUserById returns null
      (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
        if (id?.toString() === adminId) {
          return Promise.resolve({
            _id: new mongoose.Types.ObjectId(adminId),
            email: 'admin@f-ids.internal',
            role: UserRole.SECURITY_ADMIN,
            isActive: true,
          });
        }
        return {
          select: jest.fn().mockResolvedValue(null),
        };
      });

      const res = await request(app)
        .get(`/api/v1/users/${nonExistentId}`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(404);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('User not found');
    });

    it('returns public user DTO without password hashes', async () => {
      (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
        if (id?.toString() === adminId) {
          return Promise.resolve({
            _id: new mongoose.Types.ObjectId(adminId),
            email: 'admin@f-ids.internal',
            role: UserRole.SECURITY_ADMIN,
            isActive: true,
          });
        }
        return {
          select: jest.fn().mockResolvedValue({
            _id: new mongoose.Types.ObjectId(targetUserId),
            email: 'target@f-ids.internal',
            role: UserRole.SECURITY_ANALYST,
            isActive: true,
            createdAt: new Date(),
          }),
        };
      });

      const res = await request(app)
        .get(`/api/v1/users/${targetUserId}`)
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.id).toBe(targetUserId);
      expect(res.body.data.email).toBe('target@f-ids.internal');
      expect(res.body.data.passwordHash).toBeUndefined();
      expect(res.body.data.password).toBeUndefined();
    });
  });

  describe('POST /api/v1/users (Create User)', () => {
    it('successfully creates user and returns 201 with public DTO', async () => {
      jest.spyOn(User, 'findOne').mockResolvedValue(null);

      const mockCreated = {
        _id: new mongoose.Types.ObjectId(),
        email: 'analyst_new@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
        createdAt: new Date(),
        updatedAt: new Date(),
      };
      jest.spyOn(User, 'create').mockResolvedValue(mockCreated as any);

      const res = await request(app)
        .post('/api/v1/users')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          email: 'analyst_new@f-ids.internal',
          password: 'SecureP@ssword123',
          role: UserRole.SECURITY_ANALYST,
        });

      expect(res.status).toBe(201);
      expect(res.body.success).toBe(true);
      expect(res.body.data.email).toBe('analyst_new@f-ids.internal');
      expect(res.body.data.role).toBe(UserRole.SECURITY_ANALYST);
      expect(res.body.data.passwordHash).toBeUndefined();
      expect(res.body.data.password).toBeUndefined();
    });

    it('returns 400 when request body fails validation (weak password or invalid role)', async () => {
      const res = await request(app)
        .post('/api/v1/users')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          email: 'bad@f-ids.internal',
          password: 'short', // < 8 characters
          role: 'SUPERUSER', // not an allowed role
        });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Validation failed');
    });

    it('returns 409 Conflict when email is already in use', async () => {
      jest.spyOn(User, 'findOne').mockResolvedValue({ _id: 'existing-user' } as any);

      const res = await request(app)
        .post('/api/v1/users')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          email: 'duplicate@f-ids.internal',
          password: 'SecureP@ssword123',
          role: UserRole.SECURITY_ANALYST,
        });

      expect(res.status).toBe(409);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Email address is already in use');
    });
  });

  describe('PATCH /api/v1/users/:id/role (Change User Role)', () => {
    it('successfully changes user role and returns 200', async () => {
      const targetUserDoc = {
        _id: new mongoose.Types.ObjectId(targetUserId),
        email: 'target@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
        save: jest.fn().mockResolvedValue(true),
      };

      (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
        if (id?.toString() === adminId) {
          return Promise.resolve({
            _id: new mongoose.Types.ObjectId(adminId),
            email: 'admin@f-ids.internal',
            role: UserRole.SECURITY_ADMIN,
            isActive: true,
          });
        }
        return Promise.resolve(targetUserDoc);
      });

      const res = await request(app)
        .patch(`/api/v1/users/${targetUserId}/role`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: UserRole.SECURITY_ADMIN });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.role).toBe(UserRole.SECURITY_ADMIN);
      expect(targetUserDoc.save).toHaveBeenCalled();
    });

    it('returns 400 when administrator attempts self-demotion', async () => {
      const res = await request(app)
        .patch(`/api/v1/users/${adminId}/role`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: UserRole.SECURITY_ANALYST });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Administrators cannot demote their own account');
    });

    it('returns 400 when attempting to demote the last active Security Admin', async () => {
      (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
        if (id?.toString() === adminId) {
          return Promise.resolve({
            _id: new mongoose.Types.ObjectId(adminId),
            email: 'admin@f-ids.internal',
            role: UserRole.SECURITY_ADMIN,
            isActive: true,
          });
        }
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(secondAdminId),
          email: 'admin2@f-ids.internal',
          role: UserRole.SECURITY_ADMIN,
          isActive: true,
          save: jest.fn().mockResolvedValue(true),
        });
      });

      jest.spyOn(User, 'countDocuments').mockResolvedValue(1 as any);

      const res = await request(app)
        .patch(`/api/v1/users/${secondAdminId}/role`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: UserRole.SECURITY_ANALYST });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Cannot demote the last active Security Admin');
    });

    it('returns 400 when invalid role is provided', async () => {
      const res = await request(app)
        .patch(`/api/v1/users/${targetUserId}/role`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'ROOT' });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Validation failed');
    });
  });

  describe('PATCH /api/v1/users/:id/status (Activate / Deactivate User)', () => {
    it('deactivates user, revokes refresh sessions, and returns 200', async () => {
      const targetUserDoc = {
        _id: new mongoose.Types.ObjectId(targetUserId),
        email: 'target@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
        save: jest.fn().mockResolvedValue(true),
      };

      (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
        if (id?.toString() === adminId) {
          return Promise.resolve({
            _id: new mongoose.Types.ObjectId(adminId),
            email: 'admin@f-ids.internal',
            role: UserRole.SECURITY_ADMIN,
            isActive: true,
          });
        }
        return Promise.resolve(targetUserDoc);
      });

      const revokeSpy = jest
        .spyOn(authService, 'revokeAllUserSessions')
        .mockResolvedValue(2);

      const res = await request(app)
        .patch(`/api/v1/users/${targetUserId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ isActive: false });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.isActive).toBe(false);
      expect(targetUserDoc.save).toHaveBeenCalled();
      expect(revokeSpy).toHaveBeenCalledWith(targetUserDoc._id);
    });

    it('returns 400 when administrator attempts self-deactivation', async () => {
      const res = await request(app)
        .patch(`/api/v1/users/${adminId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ isActive: false });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Administrators cannot deactivate their own account');
    });

    it('returns 400 when attempting to deactivate the last active Security Admin', async () => {
      (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
        if (id?.toString() === adminId) {
          return Promise.resolve({
            _id: new mongoose.Types.ObjectId(adminId),
            email: 'admin@f-ids.internal',
            role: UserRole.SECURITY_ADMIN,
            isActive: true,
          });
        }
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(secondAdminId),
          email: 'admin2@f-ids.internal',
          role: UserRole.SECURITY_ADMIN,
          isActive: true,
          save: jest.fn().mockResolvedValue(true),
        });
      });

      jest.spyOn(User, 'countDocuments').mockResolvedValue(1 as any);

      const res = await request(app)
        .patch(`/api/v1/users/${secondAdminId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ isActive: false });

      expect(res.status).toBe(400);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Cannot deactivate the last active Security Admin');
    });

    it('reactivates user without revoking sessions and returns 200', async () => {
      const targetUserDoc = {
        _id: new mongoose.Types.ObjectId(targetUserId),
        email: 'target@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: false,
        save: jest.fn().mockResolvedValue(true),
      };

      (jest.spyOn(User, 'findById') as any).mockImplementation((id: any) => {
        if (id?.toString() === adminId) {
          return Promise.resolve({
            _id: new mongoose.Types.ObjectId(adminId),
            email: 'admin@f-ids.internal',
            role: UserRole.SECURITY_ADMIN,
            isActive: true,
          });
        }
        return Promise.resolve(targetUserDoc);
      });

      const revokeSpy = jest.spyOn(authService, 'revokeAllUserSessions');

      const res = await request(app)
        .patch(`/api/v1/users/${targetUserId}/status`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ isActive: true });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.isActive).toBe(true);
      expect(revokeSpy).not.toHaveBeenCalled();
    });
  });
});

