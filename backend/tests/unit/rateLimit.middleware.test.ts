import type { Request, Response, NextFunction } from 'express';
import {
  createNodeRateLimiter,
  resetLocalRateLimiterState,
  getLocalRateLimiterStats,
} from '../../src/middlewares/rateLimit.middleware.js';
import { ApiError } from '../../src/utils/apiError.js';
import { logger } from '../../src/utils/logger.js';

describe('Node Ingress Rate Limiting Middleware (rateLimit.middleware.ts)', () => {
  let mockRequest: Partial<Request>;
  let mockResponse: Partial<Response>;
  let nextFn: jest.Mock;
  let headersSet: Record<string, string>;

  beforeEach(() => {
    resetLocalRateLimiterState();
    headersSet = {};

    mockResponse = {
      setHeader: jest.fn((name: string, value: string) => {
        headersSet[name.toLowerCase()] = value;
        return mockResponse as Response;
      }),
    };
    nextFn = jest.fn();
  });

  afterEach(() => {
    jest.restoreAllMocks();
    resetLocalRateLimiterState();
  });

  describe('Node Identity & Fail-Closed Guards', () => {
    it('fails closed with HTTP 401 when req.node is missing', async () => {
      mockRequest = { node: undefined };
      const limiter = createNodeRateLimiter();

      await limiter(mockRequest as Request, mockResponse as Response, nextFn);

      expect(nextFn).toHaveBeenCalledWith(expect.any(ApiError));
      const err = nextFn.mock.calls[0][0] as ApiError;
      expect(err.statusCode).toBe(401);
      expect(err.message).toContain('Node identity required for rate limiting');
    });

    it('fails closed with HTTP 401 when req.node.nodeId is empty or whitespace', async () => {
      mockRequest = { node: { nodeId: '   ' } as any };
      const limiter = createNodeRateLimiter();

      await limiter(mockRequest as Request, mockResponse as Response, nextFn);

      expect(nextFn).toHaveBeenCalledWith(expect.any(ApiError));
      const err = nextFn.mock.calls[0][0] as ApiError;
      expect(err.statusCode).toBe(401);
    });
  });

  describe('Atomic Redis Sliding-Window Enforcement', () => {
    it('allows requests within quota and attaches standard rate limit headers', async () => {
      mockRequest = { node: { nodeId: 'sensor-node-01' } as any };

      const mockRedis = {
        eval: jest.fn().mockResolvedValue([1, 45, 0]), // allowed, 45 remaining, 0 retryAfter
      };

      const limiter = createNodeRateLimiter({
        windowSec: 10,
        maxRequests: 50,
        redisClient: mockRedis as any,
      });

      await limiter(mockRequest as Request, mockResponse as Response, nextFn);

      expect(nextFn).toHaveBeenCalledWith();
      expect(mockRedis.eval).toHaveBeenCalledWith(
        expect.any(String), // Lua script
        1,
        'ratelimit:node:sensor-node-01',
        expect.any(Number),
        10000,
        50,
        expect.any(String)
      );

      expect(headersSet['x-ratelimit-limit']).toBe('50');
      expect(headersSet['x-ratelimit-remaining']).toBe('45');
      expect(headersSet['x-ratelimit-reset']).toBeDefined();
      expect(headersSet['retry-after']).toBeUndefined();
    });

    it('rejects requests exceeding quota with HTTP 429 and Retry-After header', async () => {
      mockRequest = { node: { nodeId: 'sensor-node-01' } as any };

      const mockRedis = {
        eval: jest.fn().mockResolvedValue([0, 0, 7]), // blocked, 0 remaining, 7s retryAfter
      };

      const limiter = createNodeRateLimiter({
        windowSec: 10,
        maxRequests: 50,
        redisClient: mockRedis as any,
      });

      await limiter(mockRequest as Request, mockResponse as Response, nextFn);

      expect(nextFn).toHaveBeenCalledWith(expect.any(ApiError));
      const err = nextFn.mock.calls[0][0] as ApiError;
      expect(err.statusCode).toBe(429);
      expect((err.details as any).code).toBe('RATE_LIMIT_EXCEEDED');
      expect((err.details as any).retryAfter).toBe(7);

      expect(headersSet['x-ratelimit-limit']).toBe('50');
      expect(headersSet['x-ratelimit-remaining']).toBe('0');
      expect(headersSet['retry-after']).toBe('7');
      expect(headersSet['x-ratelimit-reset']).toBeDefined();
    });

    it('enforces isolated per-node keys preventing cross-node quota contamination', async () => {
      const mockRedis = {
        eval: jest.fn().mockResolvedValue([1, 99, 0]),
      };

      const limiter = createNodeRateLimiter({
        redisClient: mockRedis as any,
      });

      // Request from node Alpha
      const reqAlpha = { node: { nodeId: 'node-alpha' } as any };
      await limiter(reqAlpha as Request, mockResponse as Response, nextFn);
      expect(mockRedis.eval).toHaveBeenLastCalledWith(
        expect.any(String),
        1,
        'ratelimit:node:node-alpha',
        expect.any(Number),
        expect.any(Number),
        expect.any(Number),
        expect.any(String)
      );

      // Request from node Beta
      const reqBeta = { node: { nodeId: 'node-beta' } as any };
      await limiter(reqBeta as Request, mockResponse as Response, nextFn);
      expect(mockRedis.eval).toHaveBeenLastCalledWith(
        expect.any(String),
        1,
        'ratelimit:node:node-beta',
        expect.any(Number),
        expect.any(Number),
        expect.any(Number),
        expect.any(String)
      );
    });
  });

  describe('Redis Outage & Bounded In-Process Local Fallback', () => {
    it('falls back to local bounded counter when Redis throws connection error and emits warning log', async () => {
      const warnSpy = jest.spyOn(logger, 'warn').mockImplementation(() => logger);

      const failingRedis = {
        eval: jest.fn().mockRejectedValue(new Error('ECONNREFUSED 127.0.0.1:6379')),
      };

      const limiter = createNodeRateLimiter({
        windowSec: 10,
        maxRequests: 100,
        localMaxRequests: 20,
        redisClient: failingRedis as any,
      });

      mockRequest = { node: { nodeId: 'sensor-fallback-01' } as any };

      await limiter(mockRequest as Request, mockResponse as Response, nextFn);

      expect(nextFn).toHaveBeenCalledWith(); // allowed under local limit
      expect(warnSpy).toHaveBeenCalledWith(
        expect.stringContaining('[SECURITY_DEGRADED] Redis rate limiting unavailable'),
        expect.any(Object)
      );

      const stats = getLocalRateLimiterStats();
      expect(stats.isDegraded).toBe(true);
      expect(stats.trackedNodes).toBe(1);

      expect(headersSet['x-ratelimit-limit']).toBe('20');
      expect(headersSet['x-ratelimit-remaining']).toBe('19');
    });

    it('enforces conservative local quota and blocks with HTTP 429 when local limit is breached', async () => {
      const failingRedis = {
        eval: jest.fn().mockRejectedValue(new Error('Redis connection failure')),
      };

      const limiter = createNodeRateLimiter({
        windowSec: 10,
        maxRequests: 100,
        localMaxRequests: 2, // strictly 2 requests allowed locally
        redisClient: failingRedis as any,
      });

      mockRequest = { node: { nodeId: 'flooding-node' } as any };

      // Request 1: allowed
      await limiter(mockRequest as Request, mockResponse as Response, nextFn);
      expect(nextFn).toHaveBeenLastCalledWith();

      // Request 2: allowed
      await limiter(mockRequest as Request, mockResponse as Response, nextFn);
      expect(nextFn).toHaveBeenLastCalledWith();

      // Request 3: blocked (local quota exhausted)
      await limiter(mockRequest as Request, mockResponse as Response, nextFn);
      expect(nextFn).toHaveBeenLastCalledWith(expect.any(ApiError));
      const err = nextFn.mock.calls[2][0] as ApiError;
      expect(err.statusCode).toBe(429);
      expect((err.details as any).isDegraded).toBe(true);
      expect(headersSet['retry-after']).toBeDefined();
    });

    it('bounds in-memory storage capacity to prevent memory exhaustion under spoofed identities', async () => {
      const failingRedis = {
        eval: jest.fn().mockRejectedValue(new Error('Redis offline')),
      };

      const limiter = createNodeRateLimiter({
        windowSec: 10,
        maxLocalNodes: 2, // Max 2 entries in memory cache
        redisClient: failingRedis as any,
      });

      // Submit from 3 distinct nodes
      await limiter({ node: { nodeId: 'node-1' } as any } as Request, mockResponse as Response, nextFn);
      await limiter({ node: { nodeId: 'node-2' } as any } as Request, mockResponse as Response, nextFn);
      await limiter({ node: { nodeId: 'node-3' } as any } as Request, mockResponse as Response, nextFn);

      const stats = getLocalRateLimiterStats();
      expect(stats.trackedNodes).toBeLessThanOrEqual(2);
    });

    it('times out cleanly on hanging Redis commands without blocking HTTP requests', async () => {
      const hangingRedis = {
        eval: jest.fn().mockImplementation(
          () =>
            new Promise((resolve) => {
              const timer = setTimeout(() => resolve([1, 10, 0]), 2000);
              if (typeof timer.unref === 'function') {
                timer.unref();
              }
            })
        ),
      };

      const limiter = createNodeRateLimiter({
        windowSec: 10,
        timeoutMs: 50, // 50ms timeout
        localMaxRequests: 10,
        redisClient: hangingRedis as any,
      });

      mockRequest = { node: { nodeId: 'node-timeout' } as any };

      await limiter(mockRequest as Request, mockResponse as Response, nextFn);

      expect(nextFn).toHaveBeenCalledWith(); // completed via fallback
      const stats = getLocalRateLimiterStats();
      expect(stats.isDegraded).toBe(true);
    });

    it('recovers cleanly from degraded state when Redis connectivity is restored', async () => {
      const infoSpy = jest.spyOn(logger, 'info').mockImplementation(() => logger);

      let redisFailing = true;
      const dynamicRedis = {
        eval: jest.fn().mockImplementation(async () => {
          if (redisFailing) {
            throw new Error('Temporary Redis outage');
          }
          return [1, 95, 0];
        }),
      };

      const limiter = createNodeRateLimiter({
        redisClient: dynamicRedis as any,
      });

      mockRequest = { node: { nodeId: 'node-recovering' } as any };

      // 1. Initial failing request -> enters degraded mode
      await limiter(mockRequest as Request, mockResponse as Response, nextFn);
      expect(getLocalRateLimiterStats().isDegraded).toBe(true);

      // 2. Redis recovers -> distributed mode resumes
      redisFailing = false;
      await limiter(mockRequest as Request, mockResponse as Response, nextFn);
      expect(getLocalRateLimiterStats().isDegraded).toBe(false);
      expect(infoSpy).toHaveBeenCalledWith(
        expect.stringContaining('[SECURITY_RESTORED] Redis rate limiting connection restored')
      );
    });
  });

  describe('Security & Observability Integrity', () => {
    it('does not log credentials, tokens, or raw request payloads during warnings', async () => {
      const warnSpy = jest.spyOn(logger, 'warn').mockImplementation(() => logger);

      const failingRedis = {
        eval: jest.fn().mockRejectedValue(new Error('Connection dropped')),
      };

      const limiter = createNodeRateLimiter({
        redisClient: failingRedis as any,
      });

      mockRequest = {
        node: { nodeId: 'sensor-node-safe' } as any,
        headers: { authorization: 'Bearer sensitive-token-secret' },
        body: { password: 'PlainTextPassword123' },
      };

      await limiter(mockRequest as Request, mockResponse as Response, nextFn);

      expect(warnSpy).toHaveBeenCalled();
      const loggedArg = JSON.stringify(warnSpy.mock.calls);
      expect(loggedArg).not.toContain('sensitive-token-secret');
      expect(loggedArg).not.toContain('PlainTextPassword123');
    });
  });
});
