import {
  loginSchema,
  refreshTokenSchema,
  emailSchema,
  passwordSchema,
  strongPasswordSchema,
} from '../../src/modules/auth/auth.validator.js';

describe('Auth Validators (auth.validator.ts)', () => {
  describe('emailSchema', () => {
    it('normalizes valid emails by trimming and converting to lowercase', () => {
      const parsed = emailSchema.parse('  Security.Analyst@Domain.COM  ');
      expect(parsed).toBe('security.analyst@domain.com');
    });

    it('rejects invalid email formats', () => {
      const invalidEmails = ['invalid-email', 'user@', '@domain.com', 'user@domain'];

      for (const email of invalidEmails) {
        expect(() => emailSchema.parse(email)).toThrow();
      }
    });

    it('rejects empty email string', () => {
      expect(() => emailSchema.parse('')).toThrow();
    });
  });

  describe('passwordSchema', () => {
    it('accepts non-empty passwords without logging or mutating them', () => {
      const password = 'mySecretP@ssword123!';
      const parsed = passwordSchema.parse(password);
      expect(parsed).toBe(password);
    });

    it('rejects empty password string', () => {
      expect(() => passwordSchema.parse('')).toThrow();
    });
  });

  describe('strongPasswordSchema', () => {
    it('accepts passwords of 8 or more characters', () => {
      expect(strongPasswordSchema.parse('8charMin!')).toBe('8charMin!');
    });

    it('rejects passwords shorter than 8 characters', () => {
      expect(() => strongPasswordSchema.parse('short12')).toThrow();
    });

    it('rejects passwords exceeding 128 characters', () => {
      const tooLong = 'a'.repeat(129);
      expect(() => strongPasswordSchema.parse(tooLong)).toThrow();
    });
  });

  describe('loginSchema', () => {
    it('successfully parses and normalizes valid login payloads', () => {
      const input = {
        email: '  Admin.User@F-IDS.Internal  ',
        password: 'ValidSecretPassword123!',
      };

      const result = loginSchema.parse(input);
      expect(result).toEqual({
        email: 'admin.user@f-ids.internal',
        password: 'ValidSecretPassword123!',
      });
    });

    it('rejects missing email or missing password', () => {
      expect(() => loginSchema.parse({ password: 'PasswordOnly' })).toThrow();
      expect(() => loginSchema.parse({ email: 'user@f-ids.internal' })).toThrow();
    });

    it('rejects invalid email formats in login payload', () => {
      expect(() =>
        loginSchema.parse({
          email: 'not-an-email',
          password: 'ValidPassword',
        })
      ).toThrow();
    });
  });

  describe('refreshTokenSchema', () => {
    it('successfully parses valid refresh token payload', () => {
      const token = 'header.payload.signature_jwt_token_sample';
      const result = refreshTokenSchema.parse({ refreshToken: token });
      expect(result.refreshToken).toBe(token);
    });

    it('rejects missing or empty refresh token', () => {
      expect(() => refreshTokenSchema.parse({})).toThrow();
      expect(() => refreshTokenSchema.parse({ refreshToken: '' })).toThrow();
    });
  });
});

