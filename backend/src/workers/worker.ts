import { connectDB, disconnectDB } from '../configs/db.config.js';
import { connectRedis, disconnectRedis, getRedisClient } from '../configs/redis.config.js';
import { startHeartbeatWatchdog } from '../modules/node/heartbeatWatchdog.service.js';
import { startOutboxPoller } from '../modules/attack/outbox.service.js';
import { closeAlertQueue } from './queues/alert.queue.js';
import { logger } from '../utils/logger.js';

let isShuttingDown = false;

export async function startWorker(): Promise<void> {
  try {
    logger.info('Starting F-IDS background worker process...');
    await connectDB();
    await connectRedis();

    const watchdog = startHeartbeatWatchdog({
      redisClient: getRedisClient(),
      allowStandaloneFallback: false,
    });
    logger.info('Heartbeat watchdog runner active in worker process');

    const outboxPoller = startOutboxPoller();
    logger.info('Outbox relay poller active in worker process');

    const gracefulStop = async (): Promise<void> => {
      if (isShuttingDown) return;
      isShuttingDown = true;
      logger.info('Shutting down background worker process...');
      await outboxPoller.stop();
      watchdog.stop();
      await closeAlertQueue();
      await disconnectRedis();
      await disconnectDB();
      logger.info('Worker process shutdown cleanly');
      process.exit(0);
    };

    process.on('SIGTERM', () => void gracefulStop());
    process.on('SIGINT', () => void gracefulStop());
  } catch (err) {
    logger.error('Worker failed to initialize', {
      error: err instanceof Error ? err.message : String(err),
    });
    process.exit(1);
  }
}

if (process.env.NODE_ENV !== 'test') {
  void startWorker();
}
