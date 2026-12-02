import bcrypt from 'bcryptjs';

/**
 * Default bcrypt work factor (salt rounds).
 * A work factor of 12 provides robust defense against brute-force and GPU/ASIC
 * cracking attacks while maintaining acceptable request processing latency.
 */
export const DEFAULT_BCRYPT_ROUNDS = 12;

/**
 * Hash a plaintext password using bcrypt.
 * Plaintext passwords and generated hashes are never logged.
 *
 * @param password Plaintext password to hash
 * @param saltRounds Bcrypt salt work factor (default: 12)
 * @returns Promise resolving to the hashed password string
 */
export const hashPassword = async (
  password: string,
  saltRounds: number = DEFAULT_BCRYPT_ROUNDS
): Promise<string> => {
  if (typeof password !== 'string' || password.trim().length === 0) {
    throw new Error('Password must be a non-empty string');
  }

  if (
    typeof saltRounds !== 'number' ||
    !Number.isInteger(saltRounds) ||
    saltRounds < 4 ||
    saltRounds > 31
  ) {
    throw new Error('Salt rounds must be an integer between 4 and 31');
  }

  return bcrypt.hash(password, saltRounds);
};

/**
 * Compare a candidate plaintext password with a stored bcrypt hash.
 * Returns false on mismatch without throwing.
 *
 * @param candidate Plaintext candidate password
 * @param hash Stored bcrypt hash
 * @returns Promise resolving to true if matching, false otherwise
 */
export const comparePassword = async (
  candidate: string,
  hash: string
): Promise<boolean> => {
  if (typeof candidate !== 'string' || candidate.length === 0) {
    throw new Error('Candidate password must be a non-empty string');
  }

  if (typeof hash !== 'string' || hash.trim().length === 0) {
    throw new Error('Password hash must be a non-empty string');
  }

  return bcrypt.compare(candidate, hash);
};

