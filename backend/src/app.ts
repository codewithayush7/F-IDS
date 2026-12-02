import express, { type Application } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { getEnv, type EnvConfig } from './configs/env.config.js';
import { checkDBHealth, type DBHealth } from './configs/db.config.js';
import { checkRedisHealth, type RedisHealth } from './configs/redis.config.js';
import { requestLogMiddleware } from './middlewares/requestLog.middleware.js';
import { notFoundHandler, errorHandler } from './middlewares/error.middleware.js';
import { authRoutes } from './modules/auth/auth.routes.js';
import { userRoutes } from './modules/user/user.routes.js';
import nodeRoutes from './modules/node/node.routes.js';
import nodeIngressRoutes from './modules/node/nodeIngress.routes.js';
import attackRoutes from './modules/attack/attack.routes.js';

export interface AppDependencies {
  checkMongoHealth?: () => Promise<DBHealth>;
  checkRedisHealth?: () => Promise<RedisHealth>;
  envConfig?: EnvConfig;
  customRoutes?: (app: Application) => void;
}

export const createApp = (dependencies?: AppDependencies): Application => {
  const config = dependencies?.envConfig || getEnv();
  const mongoHealthCheck = dependencies?.checkMongoHealth || checkDBHealth;
  const redisHealthCheck = dependencies?.checkRedisHealth || checkRedisHealth;

  const app: Application = express();

  // Basic security and parsing
  if (config.TRUSTED_PROXY_IPS) {
    app.set(
      'trust proxy',
      config.TRUSTED_PROXY_IPS.split(',').map((ip) => ip.trim())
    );
  } else {
    app.set('trust proxy', 'loopback');
  }

  app.use(helmet());
  app.use(
    cors({
      origin: config.CLIENT_URL,
      credentials: true,
    })
  );
  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: true, limit: '1mb' }));

  // Correlation IDs and structured HTTP logging
  app.use(requestLogMiddleware);

  // Liveness check
  app.get('/health/live', (_req, res) => {
    res.status(200).json({
      status: 'ok',
      uptime: process.uptime(),
      timestamp: new Date().toISOString(),
    });
  });

  // Readiness check - validates actual connectivity to MongoDB and Redis
  app.get('/health/ready', async (_req, res, next) => {
    try {
      const [mongoHealth, redisHealth] = await Promise.all([
        mongoHealthCheck(),
        redisHealthCheck(),
      ]);

      const isReady = mongoHealth.status === 'up' && redisHealth.status === 'up';
      const statusCode = isReady ? 200 : 503;

      res.status(statusCode).json({
        status: isReady ? 'ready' : 'unavailable',
        timestamp: new Date().toISOString(),
        dependencies: {
          mongodb: mongoHealth,
          redis: redisHealth,
        },
      });
    } catch (err) {
      next(err);
    }
  });

  // Temporary development-only diagnostic endpoint for staging peer-IP test
  // NOTE: This endpoint is temporary and must be removed after the staging peer-IP test.
  if (config.NODE_ENV === 'development') {
    app.get('/__diagnostics/peer', (req, res) => {
      res.status(200).json({
        remoteAddress: req.socket?.remoteAddress,
        ip: req.ip,
        protocol: req.protocol,
        hostname: req.hostname,
      });
    });
  }

  // API v1 routes
  const v1Router = express.Router();
  v1Router.use('/auth', authRoutes);
  v1Router.use('/users', userRoutes);
  v1Router.use('/nodes/ingress', nodeIngressRoutes);
  v1Router.use('/nodes', nodeRoutes);
  v1Router.use('/attacks', attackRoutes);
  app.use('/api/v1', v1Router);

  // Register optional custom routes (e.g. for testing error handlers)
  if (dependencies?.customRoutes) {
    dependencies.customRoutes(app);
  }

  // 404 handler for unknown routes
  app.use(notFoundHandler);

  // Global error handler
  app.use(errorHandler);

  return app;
};

export default createApp;