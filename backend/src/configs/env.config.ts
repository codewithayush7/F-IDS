import dotenv from 'dotenv';
import { z } from 'zod';

// Load .env file silently
dotenv.config();

const KNOWN_PLACEHOLDER_SECRETS = new Set([
  'super_secret_jwt_key_f_ids_2026',
  'super_secret_refresh_jwt_key_2026',
  'your_jwt_secret_here',
  'your_refresh_jwt_secret_here',
  'secret',
  'changeme',
  'password',
  'admin',
]);

export class ConfigError extends Error {
  public readonly issues: string[];

  constructor(issues: string[]) {
    super(`Invalid environment configuration:\n${issues.map((i) => `  - ${i}`).join('\n')}`);
    this.name = 'ConfigError';
    this.issues = issues;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export const envSchema = z
  .object({
    PORT: z.coerce
      .number({ invalid_type_error: 'PORT must be a valid integer' })
      .int('PORT must be an integer')
      .min(1, 'PORT must be at least 1')
      .max(65535, 'PORT must be at most 65535')
      .default(5000),

    NODE_ENV: z
      .enum(['development', 'production', 'test'], {
        invalid_type_error: "NODE_ENV must be 'development', 'production', or 'test'",
      })
      .default('development'),

    CLIENT_URL: z
      .string({ required_error: 'CLIENT_URL is required' })
      .url('CLIENT_URL must be a valid URL'),

    MONGO_URI: z
      .string({ required_error: 'MONGO_URI is required' })
      .regex(
        /^mongodb(\+srv)?:\/\/.+/,
        'MONGO_URI must be a valid MongoDB connection string (mongodb:// or mongodb+srv://)'
      ),

    REDIS_HOST: z
      .string({ required_error: 'REDIS_HOST is required' })
      .min(1, 'REDIS_HOST is required')
      .default('localhost'),

    REDIS_PORT: z.coerce
      .number({ invalid_type_error: 'REDIS_PORT must be a valid integer' })
      .int('REDIS_PORT must be an integer')
      .min(1, 'REDIS_PORT must be at least 1')
      .max(65535, 'REDIS_PORT must be at most 65535')
      .default(6379),

    REDIS_PASSWORD: z
      .string()
      .optional()
      .transform((val) => (val === '' || val === undefined ? undefined : val)),

    REDIS_TLS: z
      .union([z.boolean(), z.string()])
      .optional()
      .transform((val, ctx) => {
        if (val === undefined || val === '') return false;
        if (typeof val === 'boolean') return val;
        const lower = val.trim().toLowerCase();
        if (lower === 'true' || lower === '1' || lower === 'yes') return true;
        if (lower === 'false' || lower === '0' || lower === 'no') return false;
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'REDIS_TLS must be a boolean-like value (true/false, 1/0)',
        });
        return false;
      })
      .default(false),

    JWT_SECRET: z
      .string({ required_error: 'JWT_SECRET is required' })
      .min(16, 'JWT_SECRET must be at least 16 characters long'),

    JWT_EXPIRES_IN: z
      .string({ required_error: 'JWT_EXPIRES_IN is required' })
      .min(1, 'JWT_EXPIRES_IN is required')
      .default('7d'),

    JWT_REFRESH_SECRET: z
      .string({ required_error: 'JWT_REFRESH_SECRET is required' })
      .min(16, 'JWT_REFRESH_SECRET must be at least 16 characters long'),

    JWT_REFRESH_EXPIRES_IN: z
      .string({ required_error: 'JWT_REFRESH_EXPIRES_IN is required' })
      .min(1, 'JWT_REFRESH_EXPIRES_IN is required')
      .default('30d'),

    ML_SERVICE_URL: z
      .string({ required_error: 'ML_SERVICE_URL is required' })
      .url('ML_SERVICE_URL must be a valid URL'),

    PRIVATE_CA_URL: z
      .string()
      .url('PRIVATE_CA_URL must be a valid URL')
      .default('http://localhost:8080'),

    PRIVATE_CA_API_KEY: z
      .string()
      .default(''),

    PRIVATE_CA_TIMEOUT_MS: z.coerce
      .number()
      .int()
      .min(100)
      .max(60000)
      .default(5000),

    CA_TRUSTED_ROOT_FINGERPRINT: z
      .string()
      .default(''),

    TRUSTED_PROXY_IPS: z
      .string()
      .default('127.0.0.1, ::1'),

    ENFORCE_HOST_SEPARATION: z
      .union([z.boolean(), z.string()])
      .optional()
      .transform((val) => {
        if (val === undefined || val === '') return false;
        if (typeof val === 'boolean') return val;
        const lower = val.trim().toLowerCase();
        return lower === 'true' || lower === '1' || lower === 'yes';
      })
      .default(false),

    NODE_ENROLLMENT_TOKEN_TTL_MS: z.coerce
      .number()
      .int()
      .min(1000)
      .default(900000),

    NODE_HEARTBEAT_INTERVAL_MS: z.coerce
      .number({ invalid_type_error: 'NODE_HEARTBEAT_INTERVAL_MS must be an integer' })
      .int()
      .min(1000)
      .default(30000),

    NODE_HEARTBEAT_TIMEOUT_MS: z.coerce
      .number({ invalid_type_error: 'NODE_HEARTBEAT_TIMEOUT_MS must be an integer' })
      .int()
      .min(1000)
      .default(90000),

    NODE_WATCHDOG_INTERVAL_MS: z.coerce
      .number({ invalid_type_error: 'NODE_WATCHDOG_INTERVAL_MS must be an integer' })
      .int()
      .min(1000)
      .default(30000),

    NODE_COMMAND_DEFAULT_TTL_SEC: z.coerce
      .number({ invalid_type_error: 'NODE_COMMAND_DEFAULT_TTL_SEC must be an integer' })
      .int()
      .min(1)
      .default(300),

    NODE_RATE_LIMIT_WINDOW_SEC: z.coerce
      .number({ invalid_type_error: 'NODE_RATE_LIMIT_WINDOW_SEC must be an integer' })
      .int()
      .min(1)
      .default(10),

    NODE_RATE_LIMIT_MAX_REQUESTS: z.coerce
      .number({ invalid_type_error: 'NODE_RATE_LIMIT_MAX_REQUESTS must be an integer' })
      .int()
      .min(1)
      .default(100),
  })
  .superRefine((data, ctx) => {
    // Check for identical access and refresh secrets
    if (data.JWT_SECRET && data.JWT_REFRESH_SECRET && data.JWT_SECRET === data.JWT_REFRESH_SECRET) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['JWT_REFRESH_SECRET'],
        message: 'JWT_REFRESH_SECRET must be distinct from JWT_SECRET',
      });
    }

    // Strict security requirements outside development
    if (data.NODE_ENV === 'production') {
      if (KNOWN_PLACEHOLDER_SECRETS.has(data.JWT_SECRET)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['JWT_SECRET'],
          message: 'JWT_SECRET must not use placeholder or example secrets in production',
        });
      }

      if (KNOWN_PLACEHOLDER_SECRETS.has(data.JWT_REFRESH_SECRET)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['JWT_REFRESH_SECRET'],
          message: 'JWT_REFRESH_SECRET must not use placeholder or example secrets in production',
        });
      }

      if (data.JWT_SECRET.length < 32) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['JWT_SECRET'],
          message: 'JWT_SECRET must be at least 32 characters long in production',
        });
      }

      if (data.JWT_REFRESH_SECRET.length < 32) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['JWT_REFRESH_SECRET'],
          message: 'JWT_REFRESH_SECRET must be at least 32 characters long in production',
        });
      }
    }
  });

export type EnvConfig = z.infer<typeof envSchema>;

export const formatZodIssues = (error: z.ZodError): string[] => {
  return error.issues.map((issue) => {
    const path = issue.path.join('.') || 'configuration';
    let message = issue.message;
    // Prevent any secret leakage from zod's default messages
    if (message.includes('received')) {
      message = message.replace(/received\s+["'].*?["']/gi, 'received [VALUE]');
    }
    return `${path}: ${message}`;
  });
};

export const validateEnv = (
  rawEnv: Record<string, string | undefined> = process.env
): EnvConfig => {
  const result = envSchema.safeParse(rawEnv);

  if (!result.success) {
    const issues = formatZodIssues(result.error);
    throw new ConfigError(issues);
  }

  return result.data;
};

let cachedEnv: EnvConfig | null = null;

export const getEnv = (forceReload = false): EnvConfig => {
  if (!cachedEnv || forceReload) {
    cachedEnv = validateEnv(process.env);
  }
  return cachedEnv;
};

export const resetEnvCache = (): void => {
  cachedEnv = null;
};

// Lazy getter proxy for exported env singleton
export const env = new Proxy({} as EnvConfig, {
  get(_target, prop: string | symbol) {
    const current = getEnv();
    return (current as unknown as Record<string | symbol, unknown>)[prop];
  },
  set(_target, prop: string | symbol, value: unknown) {
    const current = getEnv();
    (current as Record<string | symbol, unknown>)[prop] = value;
    return true;
  },
});

export const envConfig = env;
