import { randomUUID } from 'node:crypto';
import type { Request, Response, NextFunction, RequestHandler } from 'express';
import type { Redis } from 'ioredis';
import { getRedisClient } from '../configs/redis.config.js';
import { getEnv } from '../configs/env.config.js';
import { ApiError } from '../utils/apiError.js';
import { logger } from '../utils/logger.js';

export interface NodeRateLimiterOptions {
  windowSec?: number;
  maxRequests?: number;
  localMaxRequests?: number;
  maxLocalNodes?: number;
  timeoutMs?: number;
  redisClient?: Redis;
}

interface LocalEntry {
  timestamps: number[];
  lastAccessedAt: number;
}

// In-memory bounded fallback cache
const localNodeMap = new Map<string, LocalEntry>();
const DEFAULT_MAX_LOCAL_NODES = 5000;
let isCurrentlyDegraded = false;
let lastDegradedLogAt = 0;

/**
 * Resets the in-memory fallback state (primarily used in tests).
 */
export const resetLocalRateLimiterState = (): void => {
  localNodeMap.clear();
  isCurrentlyDegraded = false;
  lastDegradedLogAt = 0;
};

/**
 * Returns current internal telemetry for monitoring and test verification.
 */
export const getLocalRateLimiterStats = (): {
  trackedNodes: number;
  isDegraded: boolean;
} => ({
  trackedNodes: localNodeMap.size,
  isDegraded: isCurrentlyDegraded,
});

/**
 * Atomic sliding-window log Lua script executed inside Redis.
 * Guarantees zero race conditions during concurrent requests.
 *
 * KEYS[1]: ratelimit key (e.g. ratelimit:node:<nodeId>)
 * ARGV[1]: current timestamp in milliseconds
 * ARGV[2]: window duration in milliseconds
 * ARGV[3]: maximum allowed requests in window
 * ARGV[4]: unique member identifier for this request
 *
 * Returns: { allowed (1 or 0), remainingQuota, retryAfterSec }
 */
const SLIDING_WINDOW_LUA = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local maxRequests = tonumber(ARGV[3])
local clearBefore = now - windowMs

redis.call('ZREMRANGEBYSCORE', key, 0, clearBefore)
local currentCount = redis.call('ZCARD', key)

if currentCount < maxRequests then
  redis.call('ZADD', key, now, ARGV[4])
  redis.call('EXPIRE', key, math.ceil(windowMs / 1000) + 2)
  return {1, maxRequests - currentCount - 1, 0}
else
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retryAfter = 1
  if #oldest >= 2 then
    local oldestScore = tonumber(oldest[2])
    retryAfter = math.max(1, math.ceil((oldestScore + windowMs - now) / 1000))
  end
  return {0, 0, retryAfter}
end
`;

/**
 * Evaluates in-process bounded local fallback quota when Redis is disconnected.
 */
const evaluateLocalFallback = (
  nodeId: string,
  now: number,
  windowMs: number,
  localLimit: number,
  maxNodes: number
): { allowed: boolean; remaining: number; retryAfter: number } => {
  // Prune LRU / oldest entries if capacity threshold reached to prevent memory exhaustion
  if (localNodeMap.size >= maxNodes && !localNodeMap.has(nodeId)) {
    let oldestKey: string | null = null;
    let oldestAccess = Infinity;

    for (const [key, entry] of localNodeMap.entries()) {
      if (entry.lastAccessedAt < oldestAccess) {
        oldestAccess = entry.lastAccessedAt;
        oldestKey = key;
      }
    }

    if (oldestKey) {
      localNodeMap.delete(oldestKey);
    }
  }

  const clearBefore = now - windowMs;
  let entry = localNodeMap.get(nodeId);

  if (!entry) {
    entry = { timestamps: [], lastAccessedAt: now };
    localNodeMap.set(nodeId, entry);
  } else {
    entry.lastAccessedAt = now;
    // Prune expired timestamps outside sliding window
    entry.timestamps = entry.timestamps.filter((ts) => ts > clearBefore);
  }

  if (entry.timestamps.length < localLimit) {
    entry.timestamps.push(now);
    return {
      allowed: true,
      remaining: localLimit - entry.timestamps.length,
      retryAfter: 0,
    };
  }

  const oldest = entry.timestamps[0] || now;
  const retryAfter = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
  return {
    allowed: false,
    remaining: 0,
    retryAfter,
  };
};

/**
 * Factory creating an Express rate-limiting middleware for authenticated edge sensor nodes (Q47, Q72).
 *
 * Security Invariants:
 * 1. Derives node identity strictly from req.node.nodeId (established via mTLS). Never trusts client headers.
 * 2. Fails closed with HTTP 401 if node identity is missing or unauthenticated.
 * 3. Enforces an atomic sliding window in Redis via Lua scripting, preventing race conditions.
 * 4. When Redis is unavailable, cleanly falls back to a bounded in-memory counter with security warning logs.
 * 5. Returns standard rate limit headers (X-RateLimit-*, Retry-After) and structured HTTP 429 response on breach.
 */
export const createNodeRateLimiter = (
  options?: NodeRateLimiterOptions
): RequestHandler => {
  const env = getEnv();
  const windowSec = options?.windowSec ?? env.NODE_RATE_LIMIT_WINDOW_SEC ?? 10;
  const maxRequests = options?.maxRequests ?? env.NODE_RATE_LIMIT_MAX_REQUESTS ?? 100;
  const windowMs = windowSec * 1000;
  const localMaxRequests = options?.localMaxRequests ?? Math.max(10, Math.floor(maxRequests * 0.5));
  const maxLocalNodes = options?.maxLocalNodes ?? DEFAULT_MAX_LOCAL_NODES;
  const timeoutMs = options?.timeoutMs ?? 500;

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    // 1. Strict Identity Guard: Node identity MUST be established by upstream mTLS middleware
    const nodeId = req.node?.nodeId;
    if (!nodeId || typeof nodeId !== 'string' || nodeId.trim().length === 0) {
      return next(
        new ApiError(
          401,
          'Node identity required for rate limiting: unauthenticated request rejected',
          'UNAUTHORIZED'
        )
      );
    }

    const cleanNodeId = nodeId.trim();
    const rateLimitKey = `ratelimit:node:${cleanNodeId}`;
    const now = Date.now();
    const memberId = `${now}:${randomUUID()}`;

    let allowed = false;
    let remaining = 0;
    let retryAfter = 0;
    let usedLocalFallback = false;

    // 2. Attempt Redis Atomic Sliding-Window Execution
    try {
      const client = options?.redisClient || getRedisClient();

      // Wrap Redis command in short timeout so Express requests never hang on network partition
      const redisPromise = client.eval(
        SLIDING_WINDOW_LUA,
        1,
        rateLimitKey,
        now,
        windowMs,
        maxRequests,
        memberId
      );

      let timeoutHandle: NodeJS.Timeout | undefined;
      const timeoutPromise = new Promise<never>((_, reject) => {
        timeoutHandle = setTimeout(
          () => reject(new Error('Redis rate-limit query timed out')),
          timeoutMs
        );
        if (typeof timeoutHandle.unref === 'function') {
          timeoutHandle.unref();
        }
      });

      let result: [number, number, number];
      try {
        result = (await Promise.race([redisPromise, timeoutPromise])) as [
          number,
          number,
          number,
        ];
      } finally {
        if (timeoutHandle) clearTimeout(timeoutHandle);
      }

      allowed = result[0] === 1;
      remaining = result[1];
      retryAfter = result[2];

      // Recovery detection from prior degraded state
      if (isCurrentlyDegraded) {
        isCurrentlyDegraded = false;
        logger.info(
          '[SECURITY_RESTORED] Redis rate limiting connection restored; distributed quotas resumed.'
        );
      }
    } catch (err: unknown) {
      usedLocalFallback = true;
      const errorMsg = err instanceof Error ? err.message : String(err);

      // Transition to degraded mode & rate-limit warning logs (at most once every 30s)
      if (!isCurrentlyDegraded || now - lastDegradedLogAt > 30000) {
        isCurrentlyDegraded = true;
        lastDegradedLogAt = now;
        logger.warn(
          '[SECURITY_DEGRADED] Redis rate limiting unavailable; falling back to process-local bounded limits. Distributed quotas are degraded across cluster.',
          { error: errorMsg }
        );
      }

      // Execute conservative process-local fallback
      const fallbackResult = evaluateLocalFallback(
        cleanNodeId,
        now,
        windowMs,
        localMaxRequests,
        maxLocalNodes
      );

      allowed = fallbackResult.allowed;
      remaining = fallbackResult.remaining;
      retryAfter = fallbackResult.retryAfter;
    }

    // 3. Attach Standard Rate-Limiting Headers
    const effectiveLimit = usedLocalFallback ? localMaxRequests : maxRequests;
    res.setHeader('X-RateLimit-Limit', String(effectiveLimit));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, remaining)));

    if (!allowed) {
      res.setHeader('Retry-After', String(retryAfter));
      res.setHeader(
        'X-RateLimit-Reset',
        String(Math.ceil((now + retryAfter * 1000) / 1000))
      );

      return next(
        new ApiError(
          429,
          `Too many requests: rate limit exceeded for node ${cleanNodeId}. Please retry after ${retryAfter} seconds.`,
          {
            code: 'RATE_LIMIT_EXCEEDED',
            nodeId: cleanNodeId,
            limit: effectiveLimit,
            windowSec,
            retryAfter,
            isDegraded: usedLocalFallback,
          }
        )
      );
    }

    res.setHeader('X-RateLimit-Reset', String(Math.ceil((now + windowMs) / 1000)));
    return next();
  };
};

/**
 * Default singleton instance of the edge node rate limiter using environment configuration.
 */
export const defaultNodeRateLimiter: RequestHandler = createNodeRateLimiter();
