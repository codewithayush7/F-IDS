import winston from 'winston';

const SENSITIVE_KEYS = new Set([
  'password',
  'token',
  'secret',
  'authorization',
  'cookie',
  'jwt',
  'jwt_secret',
  'jwt_refresh_secret',
  'mongo_uri',
  'redis_password',
]);

const sanitizeValue = (val: unknown, depth = 0): unknown => {
  if (depth > 5 || val === null || typeof val !== 'object') {
    return val;
  }

  if (Array.isArray(val)) {
    return val.map((item) => sanitizeValue(item, depth + 1));
  }

  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(val as Record<string, unknown>)) {
    if (SENSITIVE_KEYS.has(key.toLowerCase())) {
      result[key] = '[REDACTED]';
    } else if (typeof value === 'object' && value !== null) {
      result[key] = sanitizeValue(value, depth + 1);
    } else {
      result[key] = value;
    }
  }
  return result;
};

// Mutates info in-place so Winston internal Symbols are preserved
const sanitizeFormat = winston.format((info) => {
  for (const key of Object.keys(info)) {
    if (SENSITIVE_KEYS.has(key.toLowerCase())) {
      info[key] = '[REDACTED]';
    } else if (typeof info[key] === 'object' && info[key] !== null) {
      info[key] = sanitizeValue(info[key]);
    }
  }
  return info;
});

const isProduction = process.env.NODE_ENV === 'production';
const isTest = process.env.NODE_ENV === 'test';

export const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || (isProduction ? 'info' : 'debug'),
  format: winston.format.combine(
    sanitizeFormat(),
    winston.format.timestamp(),
    winston.format.errors({ stack: true }),
    isProduction || isTest
      ? winston.format.json()
      : winston.format.combine(
          winston.format.colorize(),
          winston.format.printf(({ level, message, timestamp, stack, ...meta }) => {
            const metaStr = Object.keys(meta).length ? ` ${JSON.stringify(meta)}` : '';
            return `${timestamp} [${level}]: ${stack || message}${metaStr}`;
          })
        )
  ),
  transports: [
    new winston.transports.Console({
      silent: isTest && !process.env.DEBUG_TESTS,
    }),
  ],
});
