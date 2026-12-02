import request from 'supertest';
import mongoose from 'mongoose';
import { createApp } from '../../src/app.js';
import { authenticate } from '../../src/middlewares/auth.middleware.js';
import { authorizeRoles } from '../../src/middlewares/role.middleware.js';
import { User } from '../../src/modules/auth/auth.model.js';
import { UserRole } from '../../src/constants/role.constants.js';
import { signAccessToken, signRefreshToken } from '../../src/utils/generateToken.js';

describe('RBAC & Auth Middleware Integration (/test/*)', () => {
  const adminId = new mongoose.Types.ObjectId().toString();
  const analystId = new mongoose.Types.ObjectId().toString();
  const deactivatedId = new mongoose.Types.ObjectId().toString();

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
    customRoutes: (testApp) => {
      // Authenticated route returning user profile
      testApp.get('/test/profile', authenticate, (req, res) => {
        res.status(200).json({
          success: true,
          user: req.user,
        });
      });

      // Admin-only route
      testApp.get(
        '/test/admin-only',
        authenticate,
        authorizeRoles(UserRole.SECURITY_ADMIN),
        (req, res) => {
          res.status(200).json({
            success: true,
            message: 'Admin access granted',
            role: req.user?.role,
          });
        }
      );

      // Analyst-only route
      testApp.get(
        '/test/analyst-only',
        authenticate,
        authorizeRoles(UserRole.SECURITY_ANALYST),
        (req, res) => {
          res.status(200).json({
            success: true,
            message: 'Analyst access granted',
            role: req.user?.role,
          });
        }
      );

      // Shared route (Admin or Analyst)
      testApp.get(
        '/test/shared',
        authenticate,
        authorizeRoles(UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST),
        (req, res) => {
          res.status(200).json({
            success: true,
            message: 'Access granted to authorized role',
            role: req.user?.role,
          });
        }
      );

      // Unauthenticated endpoint attempting role check without authenticate middleware
      testApp.get(
        '/test/unauthenticated-check',
        authorizeRoles(UserRole.SECURITY_ADMIN),
        (_req, res) => {
          res.status(200).json({ success: true });
        }
      );

      // Misconfigured route with invalid role string
      testApp.get(
        '/test/misconfigured',
        authenticate,
        authorizeRoles('NONEXISTENT_ROLE' as any),
        (_req, res) => {
          res.status(200).json({ success: true });
        }
      );
    },
  });

  beforeEach(() => {
    jest.clearAllMocks();

    // Default mock user resolver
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
      if (idStr === analystId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(analystId),
          email: 'analyst@f-ids.internal',
          role: UserRole.SECURITY_ANALYST,
          isActive: true,
        });
      }
      if (idStr === deactivatedId) {
        return Promise.resolve({
          _id: new mongoose.Types.ObjectId(deactivatedId),
          email: 'inactive@f-ids.internal',
          role: UserRole.SECURITY_ANALYST,
          isActive: false,
        });
      }
      return Promise.resolve(null);
    });
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  describe('Authentication flow', () => {
    it('rejects requests missing the Authorization header with 401', async () => {
      const res = await request(app).get('/test/profile');

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Authorization header is required');
    });

    it('rejects requests with non-Bearer authentication schemes with 401', async () => {
      const res = await request(app)
        .get('/test/profile')
        .set('Authorization', 'Basic dXNlcjpwYXNz');

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toContain('Bearer token required');
    });

    it('rejects malformed Bearer tokens with 401', async () => {
      const res = await request(app)
        .get('/test/profile')
        .set('Authorization', 'Bearer not-a-valid-jwt');

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Invalid access token');
    });

    it('rejects expired access tokens with 401', async () => {
      const expiredToken = signAccessToken({
        userId: adminId,
        role: UserRole.SECURITY_ADMIN,
        expiresIn: '-10s',
      });

      const res = await request(app)
        .get('/test/profile')
        .set('Authorization', `Bearer ${expiredToken}`);

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Access token has expired');
    });

    it('rejects refresh token supplied as an access token with 401', async () => {
      const refreshToken = signRefreshToken({ userId: adminId });

      const res = await request(app)
        .get('/test/profile')
        .set('Authorization', `Bearer ${refreshToken}`);

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
    });

    it('rejects tokens when user does not exist in the database with 401', async () => {
      const nonExistentId = new mongoose.Types.ObjectId().toString();
      const token = signAccessToken({
        userId: nonExistentId,
        role: UserRole.SECURITY_ANALYST,
      });

      const res = await request(app)
        .get('/test/profile')
        .set('Authorization', `Bearer ${token}`);

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('User not found');
    });

    it('rejects tokens when user is deactivated in the database with 401', async () => {
      const token = signAccessToken({
        userId: deactivatedId,
        role: UserRole.SECURITY_ANALYST,
      });

      const res = await request(app)
        .get('/test/profile')
        .set('Authorization', `Bearer ${token}`);

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Account has been deactivated');
    });

    it('successfully authenticates active user and attaches user context', async () => {
      const token = signAccessToken({
        userId: analystId,
        role: UserRole.SECURITY_ANALYST,
      });

      const res = await request(app)
        .get('/test/profile')
        .set('Authorization', `Bearer ${token}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.user).toEqual({
        userId: analystId,
        id: analystId,
        _id: analystId,
        email: 'analyst@f-ids.internal',
        role: UserRole.SECURITY_ANALYST,
        isActive: true,
      });
    });
  });

  describe('RBAC authorization flow', () => {
    it('allows Security Admin to access admin-only endpoint', async () => {
      const adminToken = signAccessToken({
        userId: adminId,
        role: UserRole.SECURITY_ADMIN,
      });

      const res = await request(app)
        .get('/test/admin-only')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.role).toBe(UserRole.SECURITY_ADMIN);
    });

    it('denies Security Analyst access to admin-only endpoint with 403 Forbidden', async () => {
      const analystToken = signAccessToken({
        userId: analystId,
        role: UserRole.SECURITY_ANALYST,
      });

      const res = await request(app)
        .get('/test/admin-only')
        .set('Authorization', `Bearer ${analystToken}`);

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Forbidden: insufficient permissions');
    });

    it('allows Security Analyst to access analyst-only endpoint', async () => {
      const analystToken = signAccessToken({
        userId: analystId,
        role: UserRole.SECURITY_ANALYST,
      });

      const res = await request(app)
        .get('/test/analyst-only')
        .set('Authorization', `Bearer ${analystToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.role).toBe(UserRole.SECURITY_ANALYST);
    });

    it('allows both Admin and Analyst to access shared multi-role endpoint', async () => {
      const adminToken = signAccessToken({
        userId: adminId,
        role: UserRole.SECURITY_ADMIN,
      });
      const analystToken = signAccessToken({
        userId: analystId,
        role: UserRole.SECURITY_ANALYST,
      });

      const resAdmin = await request(app)
        .get('/test/shared')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(resAdmin.status).toBe(200);

      const resAnalyst = await request(app)
        .get('/test/shared')
        .set('Authorization', `Bearer ${analystToken}`);
      expect(resAnalyst.status).toBe(200);
    });

    it('gives database role precedence over a stale JWT role claim (promoted analyst)', async () => {
      // User was issued a token with SECURITY_ANALYST claim, but DB now has SECURITY_ADMIN
      const staleToken = signAccessToken({
        userId: adminId, // DB returns SECURITY_ADMIN for adminId
        role: UserRole.SECURITY_ANALYST, // Stale token claim
      });

      const res = await request(app)
        .get('/test/admin-only')
        .set('Authorization', `Bearer ${staleToken}`);

      expect(res.status).toBe(200);
      expect(res.body.role).toBe(UserRole.SECURITY_ADMIN);
    });

    it('gives database role precedence over a stale JWT role claim (demoted admin)', async () => {
      // User was issued a token with SECURITY_ADMIN claim, but DB now has SECURITY_ANALYST
      const staleToken = signAccessToken({
        userId: analystId, // DB returns SECURITY_ANALYST for analystId
        role: UserRole.SECURITY_ADMIN, // Stale token claim
      });

      const res = await request(app)
        .get('/test/admin-only')
        .set('Authorization', `Bearer ${staleToken}`);

      expect(res.status).toBe(403);
      expect(res.body.message).toBe('Forbidden: insufficient permissions');
    });

    it('rejects with 401 when role middleware is invoked without authentication', async () => {
      const res = await request(app).get('/test/unauthenticated-check');

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Authentication required');
    });

    it('fails closed with 403 Forbidden when route has misconfigured roles', async () => {
      const adminToken = signAccessToken({
        userId: adminId,
        role: UserRole.SECURITY_ADMIN,
      });

      const res = await request(app)
        .get('/test/misconfigured')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(403);
      expect(res.body.success).toBe(false);
      expect(res.body.message).toBe('Forbidden: no valid roles configured');
    });
  });
});
