import {
  hashPassword,
  comparePassword,
  DEFAULT_BCRYPT_ROUNDS,
} from '../../src/modules/auth/password.util.js';

describe('Password Hashing and Comparison Utility (password.util.ts)', () => {
  it('exports a secure default bcrypt work factor of 12', () => {
    expect(DEFAULT_BCRYPT_ROUNDS).toBe(12);
  });

  describe('hashPassword', () => {
    it('successfully hashes a valid plaintext password', async () => {
      // Use 6 rounds in unit tests for fast execution
      const hash = await hashPassword('SuperSecureP@ssw0rd2026', 6);

      expect(typeof hash).toBe('string');
      expect(hash.startsWith('$2a$') || hash.startsWith('$2b$')).toBe(true);
      expect(hash).not.toContain('SuperSecureP@ssw0rd2026');
    });

    it('generates distinct salt and hash outputs for the same password', async () => {
      const hash1 = await hashPassword('IdenticalPassword123!', 6);
      const hash2 = await hashPassword('IdenticalPassword123!', 6);

      expect(hash1).not.toBe(hash2);
    });

    it('rejects empty or whitespace-only passwords', async () => {
      await expect(hashPassword('')).rejects.toThrow('Password must be a non-empty string');
      await expect(hashPassword('   ')).rejects.toThrow('Password must be a non-empty string');
    });

    it('rejects non-string inputs', async () => {
      await expect(hashPassword(null as unknown as string)).rejects.toThrow(
        'Password must be a non-empty string'
      );
      await expect(hashPassword(undefined as unknown as string)).rejects.toThrow(
        'Password must be a non-empty string'
      );
      await expect(hashPassword(12345 as unknown as string)).rejects.toThrow(
        'Password must be a non-empty string'
      );
    });

    it('rejects invalid or out-of-range salt rounds', async () => {
      await expect(hashPassword('ValidPassword', 3)).rejects.toThrow(
        'Salt rounds must be an integer between 4 and 31'
      );
      await expect(hashPassword('ValidPassword', 32)).rejects.toThrow(
        'Salt rounds must be an integer between 4 and 31'
      );
      await expect(hashPassword('ValidPassword', 10.5)).rejects.toThrow(
        'Salt rounds must be an integer between 4 and 31'
      );
    });
  });

  describe('comparePassword', () => {
    it('returns true when candidate password matches stored hash', async () => {
      const plaintext = 'CorrectAnalystPassword#2026';
      const hash = await hashPassword(plaintext, 6);

      const isMatch = await comparePassword(plaintext, hash);
      expect(isMatch).toBe(true);
    });

    it('returns false when candidate password does not match stored hash', async () => {
      const correctPassword = 'CorrectAnalystPassword#2026';
      const incorrectPassword = 'WrongAnalystPassword#2026';
      const hash = await hashPassword(correctPassword, 6);

      const isMatch = await comparePassword(incorrectPassword, hash);
      expect(isMatch).toBe(false);
    });

    it('rejects empty candidate passwords with an explicit error', async () => {
      const hash = await hashPassword('ValidPassword123', 6);

      await expect(comparePassword('', hash)).rejects.toThrow(
        'Candidate password must be a non-empty string'
      );
    });

    it('rejects empty or whitespace-only hashes with an explicit error', async () => {
      await expect(comparePassword('CandidatePassword', '')).rejects.toThrow(
        'Password hash must be a non-empty string'
      );
      await expect(comparePassword('CandidatePassword', '   ')).rejects.toThrow(
        'Password hash must be a non-empty string'
      );
    });

    it('rejects non-string candidate or hash inputs', async () => {
      const hash = await hashPassword('ValidPassword123', 6);

      await expect(comparePassword(null as unknown as string, hash)).rejects.toThrow(
        'Candidate password must be a non-empty string'
      );
      await expect(
        comparePassword('CandidatePassword', null as unknown as string)
      ).rejects.toThrow('Password hash must be a non-empty string');
    });
  });
});

