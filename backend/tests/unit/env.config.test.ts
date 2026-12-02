import { validateEnv, ConfigError } from '../../src/configs/env.config.js';

describe('Environment Configuration (env.config.ts)', () => {
  const validBaseEnv = {
    PORT: '5000',
    NODE_ENV: 'development',
    CLIENT_URL: 'http://localhost:3000',
    MONGO_URI: 'mongodb://localhost:27017/f_ids_db',
    REDIS_HOST: 'localhost',
    REDIS_PORT: '6379',
    REDIS_PASSWORD: '',
    JWT_SECRET: 'development_jwt_secret_key_123456',
    JWT_EXPIRES_IN: '7d',
    JWT_REFRESH_SECRET: 'development_refresh_jwt_secret_key_123456',
    JWT_REFRESH_EXPIRES_IN: '30d',
    ML_SERVICE_URL: 'http://localhost:8000',
  };

  it('successfully validates a complete valid environment config in development', () => {
    const config = validateEnv(validBaseEnv);
    expect(config.PORT).toBe(5000);
    expect(config.NODE_ENV).toBe('development');
    expect(config.CLIENT_URL).toBe('http://localhost:3000');
    expect(config.MONGO_URI).toBe('mongodb://localhost:27017/f_ids_db');
    expect(config.REDIS_HOST).toBe('localhost');
    expect(config.REDIS_PORT).toBe(6379);
    expect(config.REDIS_PASSWORD).toBeUndefined();
    expect(config.REDIS_TLS).toBe(false);
    expect(config.ML_SERVICE_URL).toBe('http://localhost:8000');
  });

  describe('REDIS_TLS configuration', () => {
    it('defaults REDIS_TLS to false when omitted or empty', () => {
      const configOmitted = validateEnv({ ...validBaseEnv });
      expect(configOmitted.REDIS_TLS).toBe(false);

      const configEmpty = validateEnv({ ...validBaseEnv, REDIS_TLS: '' });
      expect(configEmpty.REDIS_TLS).toBe(false);
    });

    it('parses truthy boolean-like strings and booleans to true', () => {
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: 'true' }).REDIS_TLS).toBe(true);
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: 'TRUE' }).REDIS_TLS).toBe(true);
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: '1' }).REDIS_TLS).toBe(true);
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: 'yes' }).REDIS_TLS).toBe(true);
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: true as unknown as string }).REDIS_TLS).toBe(true);
    });

    it('parses falsy boolean-like strings and booleans to false', () => {
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: 'false' }).REDIS_TLS).toBe(false);
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: 'FALSE' }).REDIS_TLS).toBe(false);
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: '0' }).REDIS_TLS).toBe(false);
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: 'no' }).REDIS_TLS).toBe(false);
      expect(validateEnv({ ...validBaseEnv, REDIS_TLS: false as unknown as string }).REDIS_TLS).toBe(false);
    });

    it('rejects invalid boolean-like string values', () => {
      expect(() => validateEnv({ ...validBaseEnv, REDIS_TLS: 'invalid-boolean' })).toThrow(ConfigError);
      expect(() => validateEnv({ ...validBaseEnv, REDIS_TLS: 'maybe' })).toThrow(ConfigError);
    });
  });

  it('rejects invalid PORT formats and out-of-range ports', () => {
    expect(() => validateEnv({ ...validBaseEnv, PORT: 'abc' })).toThrow(ConfigError);
    expect(() => validateEnv({ ...validBaseEnv, PORT: '0' })).toThrow(ConfigError);
    expect(() => validateEnv({ ...validBaseEnv, PORT: '70000' })).toThrow(ConfigError);
    expect(() => validateEnv({ ...validBaseEnv, PORT: '3000.5' })).toThrow(ConfigError);
  });

  it('rejects invalid NODE_ENV values', () => {
    expect(() => validateEnv({ ...validBaseEnv, NODE_ENV: 'staging' })).toThrow(ConfigError);
  });

  it('rejects invalid MONGO_URI formats', () => {
    expect(() => validateEnv({ ...validBaseEnv, MONGO_URI: 'postgres://localhost:5432/db' })).toThrow(
      ConfigError
    );
    expect(() => validateEnv({ ...validBaseEnv, MONGO_URI: 'not-a-valid-uri' })).toThrow(ConfigError);
  });

  it('rejects invalid URLs for CLIENT_URL and ML_SERVICE_URL', () => {
    expect(() => validateEnv({ ...validBaseEnv, CLIENT_URL: 'invalid-url' })).toThrow(ConfigError);
    expect(() => validateEnv({ ...validBaseEnv, ML_SERVICE_URL: 'invalid-url' })).toThrow(ConfigError);
  });

  it('rejects identical JWT_SECRET and JWT_REFRESH_SECRET', () => {
    const identicalSecret = 'identical_secret_value_for_both_keys_123';
    expect(() =>
      validateEnv({
        ...validBaseEnv,
        JWT_SECRET: identicalSecret,
        JWT_REFRESH_SECRET: identicalSecret,
      })
    ).toThrow(ConfigError);
  });

  describe('Production security enforcement', () => {
    const prodValidEnv = {
      ...validBaseEnv,
      NODE_ENV: 'production',
      JWT_SECRET: 'production_super_strong_jwt_access_secret_1234567890',
      JWT_REFRESH_SECRET: 'production_super_strong_jwt_refresh_secret_1234567890',
    };

    it('accepts strong, distinct secrets in production', () => {
      const config = validateEnv(prodValidEnv);
      expect(config.NODE_ENV).toBe('production');
    });

    it('rejects example placeholder secrets in production', () => {
      expect(() =>
        validateEnv({
          ...prodValidEnv,
          JWT_SECRET: 'super_secret_jwt_key_f_ids_2026',
        })
      ).toThrow(ConfigError);

      expect(() =>
        validateEnv({
          ...prodValidEnv,
          JWT_REFRESH_SECRET: 'super_secret_refresh_jwt_key_2026',
        })
      ).toThrow(ConfigError);
    });

    it('rejects secrets shorter than 32 characters in production', () => {
      expect(() =>
        validateEnv({
          ...prodValidEnv,
          JWT_SECRET: 'too_short_prod_secret_123',
        })
      ).toThrow(ConfigError);
    });

    it('NEVER logs or exposes raw secret values in ConfigError messages', () => {
      const sensitiveLeakCandidate = 'my_super_ultra_sensitive_forbidden_secret_123';
      try {
        validateEnv({
          ...prodValidEnv,
          JWT_SECRET: sensitiveLeakCandidate,
          JWT_REFRESH_SECRET: sensitiveLeakCandidate, // Triggers error
        });
        fail('Expected validateEnv to throw ConfigError');
      } catch (err) {
        expect(err).toBeInstanceOf(ConfigError);
        const configError = err as ConfigError;
        const fullErrorMessage = configError.message;

        // The error message must NOT contain the sensitive value
        expect(fullErrorMessage).not.toContain(sensitiveLeakCandidate);
        for (const issue of configError.issues) {
          expect(issue).not.toContain(sensitiveLeakCandidate);
        }
      }
    });
  });
});
