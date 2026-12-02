import type { Server } from 'node:http';
import { createApp } from './app.js';
import { getEnv } from './configs/env.config.js';
import { connectDB, disconnectDB } from './configs/db.config.js';
import { connectRedis, disconnectRedis, getRedisClient } from './configs/redis.config.js';
import { initSocketServer, closeSocketServer } from './services/socket.service.js';
import {
  startHeartbeatWatchdog,
  type WatchdogController,
} from './modules/node/heartbeatWatchdog.service.js';
import { logger } from './utils/logger.js';

let server: Server | null = null;
let watchdogController: WatchdogController | null = null;
let isShuttingDown = false;

export const startServer = async (): Promise<Server> => {
  try {
    // 1. Load and validate configuration
    const config = getEnv();
    logger.info('Initializing application foundation', {
      nodeEnv: config.NODE_ENV,
      port: config.PORT,
    });

    // 2. Initialize database connection
    logger.info('Connecting to database...');
    await connectDB();

    // 3. Initialize cache/queue connection
    logger.info('Connecting to Redis...');
    await connectRedis();

    // 4. Create Express application
    const app = createApp();

    // 5. Start listening only after required infrastructure is initialized
    return await new Promise<Server>((resolve, reject) => {
      const s = app.listen(config.PORT, () => {
        logger.info(`Server successfully listening on port ${config.PORT}`);

        // 6. Initialize Socket.IO gateway on HTTP server (M3.3)
        initSocketServer(s);
        logger.info('Socket.IO gateway initialized on /nodes namespace');

        // 7. Start heartbeat watchdog timer (M3.3)
        let redisClient = null;
        try {
          redisClient = getRedisClient();
        } catch {
          // Redis client optional for standalone fallback
        }
        watchdogController = startHeartbeatWatchdog({
          redisClient,
          allowStandaloneFallback: true,
        });
        logger.info('Heartbeat watchdog service initialized');

        resolve(s);
      });

      s.on('error', (err) => {
        logger.error('Server listen error', { error: err.message });
        reject(err);
      });

      server = s;
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown startup error';
    logger.error('Fatal startup error during infrastructure initialization', { error: message });
    process.exit(1);
  }
};

export const stopServer = async (): Promise<void> => {
  if (isShuttingDown) {
    return;
  }
  isShuttingDown = true;
  logger.info('Graceful shutdown initiated');

  const shutdownTimer = setTimeout(() => {
    logger.error('Graceful shutdown timed out, forcing exit');
    process.exit(1);
  }, 10000);
  shutdownTimer.unref();

  try {
    if (watchdogController) {
      watchdogController.stop();
      watchdogController = null;
      logger.info('Heartbeat watchdog service stopped');
    }

    await closeSocketServer();
    logger.info('Socket.IO gateway closed');

    if (server) {
      await new Promise<void>((resolve, reject) => {
        server!.close((err) => {
          if (err) return reject(err);
          resolve();
        });
      });
      server = null;
      logger.info('HTTP server closed');
    }

    await disconnectRedis();
    await disconnectDB();

    logger.info('Graceful shutdown completed cleanly');
    process.exit(0);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Error during graceful shutdown';
    logger.error('Error during shutdown', { error: message });
    process.exit(1);
  }
};

process.on('SIGTERM', () => {
  logger.info('Received SIGTERM signal');
  void stopServer();
});

process.on('SIGINT', () => {
  logger.info('Received SIGINT signal');
  void stopServer();
});

// Start the server if this file is executed directly outside tests
if (process.env.NODE_ENV !== 'test') {
  void startServer();
}