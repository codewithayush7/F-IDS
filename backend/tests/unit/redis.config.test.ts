import { Redis } from 'ioredis';
import {
  buildRedisOptions,
  checkRedisHealth,
  connectRedis,
  disconnectRedis,
  setRedisClientForTesting,
} from '../../src/configs/redis.config.js';
import type { EnvConfig } from '../../src/configs/env.config.js';

describe('Redis Configuration (redis.config.ts)', () => {
  afterEach(async () => {
    setRedisClientForTesting(null);
    jest.restoreAllMocks();
  });

  describe('TLS configuration & buildRedisOptions', () => {
    const baseMockEnv: EnvConfig = {
      PORT: 5000,
      NODE_ENV: 'test',
      CLIENT_URL: 'http://localhost:3000',
      MONGO_URI: 'mongodb://localhost:27017/f_ids_test',
      REDIS_HOST: 'upstash-example.upstash.io',
      REDIS_PORT: 6379,
      REDIS_PASSWORD: 'mock_upstash_password',
      REDIS_TLS: false,
      JWT_SECRET: 'super_secret_test_key_1234567890123',
      JWT_EXPIRES_IN: '1h',
      JWT_REFRESH_SECRET: 'super_secret_refresh_key_1234567890123',
      JWT_REFRESH_EXPIRES_IN: '1d',
      ML_SERVICE_URL: 'http://localhost:8000',
      PRIVATE_CA_URL: 'http://localhost:8080',
      PRIVATE_CA_API_KEY: '',
      PRIVATE_CA_TIMEOUT_MS: 5000,
      CA_TRUSTED_ROOT_FINGERPRINT: '',
      TRUSTED_PROXY_IPS: '127.0.0.1, ::1',
      ENFORCE_HOST_SEPARATION: false,
      NODE_ENROLLMENT_TOKEN_TTL_MS: 900000,
      NODE_HEARTBEAT_INTERVAL_MS: 30000,
      NODE_HEARTBEAT_TIMEOUT_MS: 90000,
      NODE_WATCHDOG_INTERVAL_MS: 30000,
      NODE_COMMAND_DEFAULT_TTL_SEC: 300,
      NODE_RATE_LIMIT_WINDOW_SEC: 10,
      NODE_RATE_LIMIT_MAX_REQUESTS: 100,
    };

    it('builds Redis options with TLS disabled when REDIS_TLS=false', () => {
      const options = buildRedisOptions(undefined, {
        ...baseMockEnv,
        REDIS_TLS: false,
      });

      expect(options.host).toBe('upstash-example.upstash.io');
      expect(options.port).toBe(6379);
      expect(options.password).toBe('mock_upstash_password');
      expect(options.lazyConnect).toBe(true);
      expect(options.maxRetriesPerRequest).toBe(3);
      expect(options.connectTimeout).toBe(5000);
      expect(options.tls).toBeUndefined();
    });

    it('builds Redis options with TLS enabled when REDIS_TLS=true', () => {
      const options = buildRedisOptions(undefined, {
        ...baseMockEnv,
        REDIS_TLS: true,
      });

      expect(options.host).toBe('upstash-example.upstash.io');
      expect(options.port).toBe(6379);
      expect(options.password).toBe('mock_upstash_password');
      expect(options.lazyConnect).toBe(true);
      expect(options.tls).toEqual({});
    });

    it('allows custom overrides over default TLS configuration', () => {
      const options = buildRedisOptions(
        { tls: { rejectUnauthorized: false } },
        { ...baseMockEnv, REDIS_TLS: true }
      );

      expect(options.tls).toEqual({ rejectUnauthorized: false });
    });

    it('verifies retry strategy stops after 5 attempts and scales linearly before that', () => {
      const options = buildRedisOptions(undefined, baseMockEnv);
      const retryFn = options.retryStrategy as (times: number) => number | null;

      expect(retryFn(1)).toBe(100);
      expect(retryFn(3)).toBe(300);
      expect(retryFn(5)).toBe(500);
      expect(retryFn(6)).toBeNull();
    });
  });

  describe('Health check & client connection lifecycle', () => {
    it('reports down when Redis client is not initialized or not ready', async () => {
      setRedisClientForTesting(null);
      const healthNull = await checkRedisHealth();
      expect(healthNull.status).toBe('down');
      expect(healthNull.connected).toBe(false);

      const mockConnectingClient = {
        status: 'connecting',
      } as unknown as Redis;

      const healthConnecting = await checkRedisHealth(mockConnectingClient);
      expect(healthConnecting.status).toBe('down');
      expect(healthConnecting.connected).toBe(false);
    });

    it('reports up when Redis client is ready and ping returns PONG', async () => {
      const mockReadyClient = {
        status: 'ready',
        ping: jest.fn().mockResolvedValue('PONG'),
      } as unknown as Redis;

      const health = await checkRedisHealth(mockReadyClient);
      expect(health.status).toBe('up');
      expect(health.connected).toBe(true);
      expect(health.pingMs).toBeGreaterThanOrEqual(0);
      expect(mockReadyClient.ping).toHaveBeenCalled();
    });

    it('reports down when ping throws an error', async () => {
      const mockFailingClient = {
        status: 'ready',
        ping: jest.fn().mockRejectedValue(new Error('Connection refused')),
      } as unknown as Redis;

      const health = await checkRedisHealth(mockFailingClient);
      expect(health.status).toBe('down');
      expect(health.connected).toBe(false);
      expect(health.error).toBe('Connection refused');
    });

    it('reports down when ping returns an unexpected response', async () => {
      const mockWeirdClient = {
        status: 'ready',
        ping: jest.fn().mockResolvedValue('UNKNOWN'),
      } as unknown as Redis;

      const health = await checkRedisHealth(mockWeirdClient);
      expect(health.status).toBe('down');
      expect(health.connected).toBe(false);
      expect(health.error).toBe('Unexpected ping response');
    });

    it('avoids starting duplicate connections if already ready or connecting', async () => {
      const mockReadyClient = {
        status: 'ready',
      } as unknown as Redis;

      setRedisClientForTesting(mockReadyClient);

      const client = await connectRedis();
      expect(client).toBe(mockReadyClient);
    });

    it('disconnects cleanly without throwing when disconnected', async () => {
      const mockClient = {
        status: 'ready',
        quit: jest.fn().mockResolvedValue('OK'),
        disconnect: jest.fn(),
      } as unknown as Redis;

      setRedisClientForTesting(mockClient);

      await disconnectRedis();
      expect(mockClient.quit).toHaveBeenCalled();
    });
  });
});
