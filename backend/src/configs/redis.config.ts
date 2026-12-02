import { Redis, type RedisOptions } from 'ioredis';
import { getEnv, type EnvConfig } from './env.config.js';
import { logger } from '../utils/logger.js';

export interface RedisHealth {
  status: 'up' | 'down';
  connected: boolean;
  pingMs?: number;
  error?: string;
}

let redisClient: Redis | null = null;

export const buildRedisOptions = (
  customOptions?: Partial<RedisOptions>,
  envConfigOverride?: EnvConfig
): RedisOptions => {
  const envConfig = envConfigOverride || getEnv();

  const options: RedisOptions = {
    host: envConfig.REDIS_HOST,
    port: envConfig.REDIS_PORT,
    password: envConfig.REDIS_PASSWORD,
    lazyConnect: true,
    maxRetriesPerRequest: 3,
    connectTimeout: 5000,
    retryStrategy(times) {
      if (times > 5) {
        return null;
      }
      return Math.min(times * 100, 2000);
    },
    ...(envConfig.REDIS_TLS ? { tls: {} } : {}),
    ...customOptions,
  };

  return options;
};

const createClientInstance = (customOptions?: Partial<RedisOptions>): Redis => {
  const options = buildRedisOptions(customOptions);
  const client = new Redis(options);

  client.on('ready', () => {
    logger.info('Redis connection established and ready');
  });

  client.on('error', (err: Error) => {
    logger.error('Redis client error', { error: err.message });
  });

  client.on('close', () => {
    logger.warn('Redis connection closed');
  });

  return client;
};

export const getRedisClient = (): Redis => {
  if (!redisClient) {
    redisClient = createClientInstance();
  }
  return redisClient;
};

export const setRedisClientForTesting = (client: Redis | null): void => {
  redisClient = client;
};

export const connectRedis = async (customOptions?: Partial<RedisOptions>): Promise<Redis> => {
  if (redisClient && (redisClient.status === 'ready' || redisClient.status === 'connecting')) {
    return redisClient;
  }

  if (!redisClient) {
    redisClient = createClientInstance(customOptions);
  }

  if (redisClient.status === 'wait') {
    try {
      await redisClient.connect();
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unknown Redis connection error';
      logger.error('Failed to connect to Redis', { error: message });
      throw err;
    }
  }

  return redisClient;
};

export const disconnectRedis = async (): Promise<void> => {
  if (redisClient) {
    try {
      if (redisClient.status !== 'end') {
        await redisClient.quit();
      }
    } catch {
      redisClient.disconnect();
    } finally {
      redisClient = null;
      logger.info('Redis disconnected cleanly');
    }
  }
};

export const checkRedisHealth = async (clientOverride?: Redis): Promise<RedisHealth> => {
  const targetClient = clientOverride ?? redisClient;

  if (!targetClient || targetClient.status !== 'ready') {
    return {
      status: 'down',
      connected: false,
    };
  }

  try {
    const start = Date.now();
    const result = await targetClient.ping();
    const pingMs = Date.now() - start;

    if (result === 'PONG') {
      return {
        status: 'up',
        connected: true,
        pingMs,
      };
    }

    return {
      status: 'down',
      connected: false,
      error: 'Unexpected ping response',
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Ping failed';
    return {
      status: 'down',
      connected: false,
      error: message,
    };
  }
};
