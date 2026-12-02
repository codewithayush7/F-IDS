import mongoose from 'mongoose';
import { User, userSchema } from '../../src/modules/auth/auth.model.js';
import { UserRole } from '../../src/constants/role.constants.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('User Model and Schema (auth.model.ts)', () => {
  it('validates a valid User document with all required fields', async () => {
    const validUser = new User({
      email: 'analyst@f-ids.local',
      passwordHash: '$2a$12$e80yvxg/5F7FpU5R4V/6veW3sT6rN6xI/3Gz8o8U7qY2wA.MockHash',
      role: UserRole.SECURITY_ANALYST,
    });

    const validationError = validUser.validateSync();
    expect(validationError).toBeUndefined();
    expect(validUser.email).toBe('analyst@f-ids.local');
    expect(validUser.role).toBe(UserRole.SECURITY_ANALYST);
    expect(validUser.isActive).toBe(true);
  });

  describe('Email normalization and validation', () => {
    it('normalizes email to lowercase and trims whitespace', () => {
      const user = new User({
        email: '  SECURITY.Analyst@Domain.COM  ',
        passwordHash: 'valid_hashed_string_placeholder_123456',
      });

      expect(user.email).toBe('security.analyst@domain.com');
    });

    it('rejects missing or empty email', () => {
      const user = new User({
        passwordHash: 'valid_hashed_string_placeholder_123456',
      });

      const error = user.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.email).toBeDefined();
      expect(error?.errors.email.message).toContain('Email is required');
    });

    it('rejects invalid email formats', () => {
      const invalidEmails = [
        'notanemail',
        '@domain.com',
        'analyst@',
        'analyst@domain',
        'analyst domain.com',
      ];

      for (const invalidEmail of invalidEmails) {
        const user = new User({
          email: invalidEmail,
          passwordHash: 'valid_hashed_string_placeholder_123456',
        });

        const error = user.validateSync();
        expect(error).toBeDefined();
        expect(error?.errors.email).toBeDefined();
        expect(error?.errors.email.message).toContain('Invalid email address format');
      }
    });

    it('accepts valid standard email formats', () => {
      const validEmails = [
        'analyst@f-ids.internal',
        'admin.sec_ops@sub.domain.org',
        'first.last+tag@company.co.uk',
      ];

      for (const validEmail of validEmails) {
        const user = new User({
          email: validEmail,
          passwordHash: 'valid_hashed_string_placeholder_123456',
        });

        const error = user.validateSync();
        expect(error).toBeUndefined();
      }
    });
  });

  describe('Role enum restrictions and least-privilege default', () => {
    it('defaults role to SECURITY_ANALYST (least privilege)', () => {
      const user = new User({
        email: 'default.analyst@f-ids.local',
        passwordHash: 'valid_hashed_string_placeholder_123456',
      });

      expect(user.role).toBe(UserRole.SECURITY_ANALYST);
    });

    it('allows valid human roles: SECURITY_ADMIN and SECURITY_ANALYST', () => {
      const admin = new User({
        email: 'admin@f-ids.local',
        passwordHash: 'valid_hashed_string_placeholder_123456',
        role: UserRole.SECURITY_ADMIN,
      });
      expect(admin.validateSync()).toBeUndefined();

      const analyst = new User({
        email: 'analyst@f-ids.local',
        passwordHash: 'valid_hashed_string_placeholder_123456',
        role: UserRole.SECURITY_ANALYST,
      });
      expect(analyst.validateSync()).toBeUndefined();
    });

    it('rejects non-human and unauthorized roles', () => {
      const unauthorizedRoles = ['SUPER_ADMIN', 'NODE', 'IDS_NODE', 'GUEST', 'OPERATOR'];

      for (const role of unauthorizedRoles) {
        const user = new User({
          email: 'test@f-ids.local',
          passwordHash: 'valid_hashed_string_placeholder_123456',
          role: role as unknown as UserRole,
        });

        const error = user.validateSync();
        expect(error).toBeDefined();
        expect(error?.errors.role).toBeDefined();
      }
    });
  });

  describe('Password hash exclusion & security', () => {
    it('declares select: false on the passwordHash schema path', () => {
      const passwordPath = userSchema.path('passwordHash');
      expect(passwordPath).toBeDefined();
      expect((passwordPath as unknown as { options?: { select?: boolean } }).options?.select).toBe(
        false
      );
    });

    it('requires passwordHash and rejects empty values', () => {
      const user = new User({
        email: 'user@f-ids.local',
      });

      const error = user.validateSync();
      expect(error).toBeDefined();
      expect(error?.errors.passwordHash).toBeDefined();
      expect(error?.errors.passwordHash.message).toContain('Password hash is required');
    });

    it('strips passwordHash and password from toJSON output', () => {
      const rawUser = new User({
        email: 'analyst@f-ids.local',
        passwordHash: 'super_secret_argon_or_bcrypt_hash_123',
        role: UserRole.SECURITY_ANALYST,
      });

      const json = rawUser.toJSON() as Record<string, unknown>;
      expect(json.email).toBe('analyst@f-ids.local');
      expect(json.role).toBe(UserRole.SECURITY_ANALYST);
      expect(json.passwordHash).toBeUndefined();
      expect(json.password).toBeUndefined();
      expect(json.__v).toBeUndefined();
    });

    it('strips passwordHash and password from toObject output', () => {
      const rawUser = new User({
        email: 'analyst@f-ids.local',
        passwordHash: 'super_secret_argon_or_bcrypt_hash_123',
        role: UserRole.SECURITY_ANALYST,
      });

      const obj = rawUser.toObject() as unknown as Record<string, unknown>;
      expect(obj.email).toBe('analyst@f-ids.local');
      expect(obj.passwordHash).toBeUndefined();
      expect(obj.password).toBeUndefined();
      expect(obj.__v).toBeUndefined();
    });
  });

  describe('Index and schema configuration', () => {
    it('declares a unique index for normalized email on the schema', () => {
      const indexes = userSchema.indexes();
      const emailIndex = indexes.find(
        ([fields, options]) => fields.email === 1 && options?.unique === true
      );

      expect(emailIndex).toBeDefined();
      expect(emailIndex?.[0]).toEqual({ email: 1 });
      expect(emailIndex?.[1]?.unique).toBe(true);
    });

    it('has timestamps enabled in schema options', () => {
      expect(userSchema.get('timestamps')).toBe(true);
    });

    it('prevents model re-compilation error when imported multiple times', () => {
      expect(User).toBeDefined();
      expect(mongoose.models.User).toBe(User);
    });
  });

  describe('Duplicate email database error translation hook', () => {
    it('translates code 11000 duplicate key error into a 409 ApiError', (done) => {
      // Find the error handler post-save middleware registered on userSchema
      const s = userSchema as unknown as {
        s?: { hooks?: { _posts?: Map<string, Array<{ fn: Function }>> } };
      };
      const postHooks = s.s?.hooks?._posts?.get('save') || [];
      const errorHandlerHook = postHooks.find((h) => h.fn.length === 3);

      expect(errorHandlerHook).toBeDefined();

      const duplicateError = {
        name: 'MongoServerError',
        code: 11000,
        message: 'E11000 duplicate key error collection',
      };

      errorHandlerHook?.fn.call(
        new User(),
        duplicateError,
        null,
        (translatedError: unknown) => {
          expect(translatedError).toBeInstanceOf(ApiError);
          const apiErr = translatedError as ApiError;
          expect(apiErr.statusCode).toBe(409);
          expect(apiErr.message).toBe('Email address is already in use');
          done();
        }
      );
    });

    it('passes through non-duplicate errors without altering them', (done) => {
      const s = userSchema as unknown as {
        s?: { hooks?: { _posts?: Map<string, Array<{ fn: Function }>> } };
      };
      const postHooks = s.s?.hooks?._posts?.get('save') || [];
      const errorHandlerHook = postHooks.find((h) => h.fn.length === 3);

      const standardError = new Error('Database connection failure');

      errorHandlerHook?.fn.call(
        new User(),
        standardError,
        null,
        (passedError: unknown) => {
          expect(passedError).toBe(standardError);
          done();
        }
      );
    });
  });
});
