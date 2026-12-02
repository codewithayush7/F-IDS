import type { Redis } from 'ioredis';
import { Node } from './node.model.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from './node.types.js';
import { envConfig } from '../../configs/env.config.js';
import { logger } from '../../utils/logger.js';

export interface WatchdogSweepOptions {
  timeoutMs?: number;
  instanceId?: string;
  redisClient?: Redis | null;
  allowStandaloneFallback?: boolean;
}

export interface WatchdogSweepResult {
  executed: boolean;
  skippedReason?: 'LOCK_HELD' | 'REDIS_UNAVAILABLE' | 'DATABASE_ERROR';
  nodesMarkedOffline: number;
  evaluatedAt: Date;
  thresholdTime: Date;
}

export const WATCHDOG_LOCK_KEY = 'lock:heartbeat-watchdog';
export const WATCHDOG_LOCK_TTL_SEC = 25;

/**
 * Sweeps active nodes whose last heartbeat has exceeded the timeout threshold,
 * transitioning their connectivity status strictly to OFFLINE (Q40, Q41, Q65, Q66).
 *
 * Invariants:
 * 1. Modifies ONLY connectivityStatus; administrative lifecycleStatus remains untouched (ADR-020).
 * 2. Suspended, revoked, and pending nodes are excluded.
 * 3. In multi-instance deployments, coordinates via atomic Redis lock (SET NX EX).
 * 4. Fails safe when Redis is unavailable in coordinated mode: logs warning and refuses
 *    uncoordinated concurrent polling sweeps to avoid database lock contention.
 */
export async function sweepExpiredHeartbeats(
  options?: WatchdogSweepOptions
): Promise<WatchdogSweepResult> {
  const timeoutMs = options?.timeoutMs ?? envConfig.NODE_HEARTBEAT_TIMEOUT_MS;
  const instanceId = options?.instanceId ?? `watchdog-${process.pid}-${Date.now()}`;
  const now = new Date();
  const thresholdTime = new Date(now.getTime() - timeoutMs);

  // 1. Distributed coordination via Redis lock when client is configured
  if (options?.redisClient) {
    const redis = options.redisClient;
    const isReady = redis.status === 'ready' || redis.status === 'connect';

    if (!isReady) {
      if (!options.allowStandaloneFallback) {
        logger.warn(
          'Heartbeat watchdog sweep skipped: Redis coordination unavailable and standalone fallback disabled'
        );
        return {
          executed: false,
          skippedReason: 'REDIS_UNAVAILABLE',
          nodesMarkedOffline: 0,
          evaluatedAt: now,
          thresholdTime,
        };
      }
    } else {
      try {
        const lockAcquired = await redis.set(
          WATCHDOG_LOCK_KEY,
          instanceId,
          'EX',
          WATCHDOG_LOCK_TTL_SEC,
          'NX'
        );

        if (!lockAcquired) {
          logger.debug('Heartbeat watchdog sweep skipped: lock held by another coordinator');
          return {
            executed: false,
            skippedReason: 'LOCK_HELD',
            nodesMarkedOffline: 0,
            evaluatedAt: now,
            thresholdTime,
          };
        }
      } catch (redisErr) {
        if (!options.allowStandaloneFallback) {
          logger.error('Heartbeat watchdog lock acquisition error', { error: String(redisErr) });
          return {
            executed: false,
            skippedReason: 'REDIS_UNAVAILABLE',
            nodesMarkedOffline: 0,
            evaluatedAt: now,
            thresholdTime,
          };
        }
      }
    }
  }

  // 2. Perform idempotent database update matching only active nodes with expired heartbeats
  const filter = {
    lifecycleStatus: NodeLifecycleStatus.ACTIVE,
    connectivityStatus: { $ne: NodeConnectivityStatus.OFFLINE },
    $or: [
      { lastHeartbeatAt: { $lt: thresholdTime } },
      { lastHeartbeatAt: null, createdAt: { $lt: thresholdTime } },
    ],
  };

  const updateResult = await Node.updateMany(filter, {
    $set: { connectivityStatus: NodeConnectivityStatus.OFFLINE },
  });

  if (updateResult.modifiedCount > 0) {
    logger.info(
      `Heartbeat watchdog transitioned ${updateResult.modifiedCount} timed-out node(s) to OFFLINE`,
      { thresholdTime, modifiedCount: updateResult.modifiedCount }
    );
  }

  return {
    executed: true,
    nodesMarkedOffline: updateResult.modifiedCount,
    evaluatedAt: now,
    thresholdTime,
  };
}

export interface WatchdogController {
  stop: () => void;
  isRunning: () => boolean;
}

export interface WatchdogRunnerOptions extends WatchdogSweepOptions {
  intervalMs?: number;
}

/**
 * Starts a recurring background watchdog timer for the current process.
 */
export function startHeartbeatWatchdog(options?: WatchdogRunnerOptions): WatchdogController {
  const intervalMs = options?.intervalMs ?? envConfig.NODE_WATCHDOG_INTERVAL_MS;
  let running = true;

  const timer = setInterval(() => {
    if (!running) return;
    void sweepExpiredHeartbeats(options).catch((err) => {
      logger.error('Unexpected error in heartbeat watchdog interval execution', {
        error: err instanceof Error ? err.message : String(err),
      });
    });
  }, intervalMs);

  timer.unref();

  return {
    stop: () => {
      running = false;
      clearInterval(timer);
    },
    isRunning: () => running,
  };
}

