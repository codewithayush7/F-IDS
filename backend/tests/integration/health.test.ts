import request from 'supertest';
import { createApp } from '../../src/app.js';
import type { DBHealth } from '../../src/configs/db.config.js';
import type { RedisHealth } from '../../src/configs/redis.config.js';

describe('Health Endpoints (Integration)', () => {
  describe('GET /health/live (Process Liveness)', () => {
    it('returns HTTP 200 with process liveness status', async () => {
      const app = createApp({
        checkMongoHealth: async (): Promise<DBHealth> => ({
          status: 'up',
          connected: true,
          readyState: 1,
          supportsTransactions: false,
        }),
        checkRedisHealth: async (): Promise<RedisHealth> => ({
          status: 'up',
          connected: true,
        }),
      });

      const response = await request(app).get('/health/live');

      expect(response.status).toBe(200);
      expect(response.body).toMatchObject({
        status: 'ok',
      });
      expect(typeof response.body.uptime).toBe('number');
      expect(typeof response.body.timestamp).toBe('string');
    });
  });

  describe('GET /health/ready (Readiness Check)', () => {
    it('returns HTTP 200 ready when all dependencies are healthy', async () => {
      const app = createApp({
        checkMongoHealth: async (): Promise<DBHealth> => ({
          status: 'up',
          connected: true,
          readyState: 1,
          supportsTransactions: false,
          pingMs: 2,
        }),
        checkRedisHealth: async (): Promise<RedisHealth> => ({
          status: 'up',
          connected: true,
          pingMs: 1,
        }),
      });

      const response = await request(app).get('/health/ready');

      expect(response.status).toBe(200);
      expect(response.body.status).toBe('ready');
      expect(response.body.dependencies.mongodb.status).toBe('up');
      expect(response.body.dependencies.redis.status).toBe('up');
    });

    it('returns HTTP 503 unavailable when MongoDB is disconnected', async () => {
      const app = createApp({
        checkMongoHealth: async (): Promise<DBHealth> => ({
          status: 'down',
          connected: false,
          readyState: 0,
          supportsTransactions: false,
        }),
        checkRedisHealth: async (): Promise<RedisHealth> => ({
          status: 'up',
          connected: true,
          pingMs: 1,
        }),
      });

      const response = await request(app).get('/health/ready');

      expect(response.status).toBe(503);
      expect(response.body.status).toBe('unavailable');
      expect(response.body.dependencies.mongodb.status).toBe('down');
      expect(response.body.dependencies.redis.status).toBe('up');
    });

    it('returns HTTP 503 unavailable when Redis is disconnected', async () => {
      const app = createApp({
        checkMongoHealth: async (): Promise<DBHealth> => ({
          status: 'up',
          connected: true,
          readyState: 1,
          supportsTransactions: false,
          pingMs: 2,
        }),
        checkRedisHealth: async (): Promise<RedisHealth> => ({
          status: 'down',
          connected: false,
        }),
      });

      const response = await request(app).get('/health/ready');

      expect(response.status).toBe(503);
      expect(response.body.status).toBe('unavailable');
      expect(response.body.dependencies.mongodb.status).toBe('up');
      expect(response.body.dependencies.redis.status).toBe('down');
    });

    it('returns HTTP 503 unavailable when all dependencies are disconnected', async () => {
      const app = createApp({
        checkMongoHealth: async (): Promise<DBHealth> => ({
          status: 'down',
          connected: false,
          readyState: 0,
          supportsTransactions: false,
        }),
        checkRedisHealth: async (): Promise<RedisHealth> => ({
          status: 'down',
          connected: false,
        }),
      });

      const response = await request(app).get('/health/ready');

      expect(response.status).toBe(503);
      expect(response.body.status).toBe('unavailable');
      expect(response.body.dependencies.mongodb.status).toBe('down');
      expect(response.body.dependencies.redis.status).toBe('down');
    });
  });
});

