import { Queue, type QueueOptions } from 'bullmq';
import { buildRedisOptions } from '../../configs/redis.config.js';
import { logger } from '../../utils/logger.js';

export const ALERT_QUEUE_NAME = 'alert-processing';

let alertQueue: Queue | null = null;

/**
 * Returns or initializes the BullMQ alert processing queue.
 *
 * Job Retention & Deduplication Policy (Q18, Q20):
 * - removeOnComplete: Retained for 24 hours (86,400s) or up to 5,000 completed jobs.
 *   This ensures that BullMQ's native jobId-based deduplication is preserved during
 *   any worker crash recovery window.
 * - removeOnFail: Retained for 7 days (604,800s) for administrative inspection.
 */
export const getAlertQueue = (customOptions?: Partial<QueueOptions>): Queue => {
  if (!alertQueue) {
    const connection = buildRedisOptions();
    alertQueue = new Queue(ALERT_QUEUE_NAME, {
      connection,
      defaultJobOptions: {
        attempts: 3,
        backoff: {
          type: 'exponential',
          delay: 1000,
        },
        removeOnComplete: {
          age: 86400, // 24 hours
          count: 5000,
        },
        removeOnFail: {
          age: 604800, // 7 days
        },
      },
      ...customOptions,
    });

    alertQueue.on('error', (err) => {
      logger.error('BullMQ Alert Queue Error', { error: err.message });
    });
  }

  return alertQueue;
};

/**
 * Cleanly closes the alert queue connection on worker shutdown.
 */
export const closeAlertQueue = async (): Promise<void> => {
  if (alertQueue) {
    await alertQueue.close();
    alertQueue = null;
    logger.info('BullMQ Alert Queue closed cleanly');
  }
};
