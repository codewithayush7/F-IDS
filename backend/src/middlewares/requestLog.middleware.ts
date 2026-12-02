import { randomUUID } from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import { logger } from '../utils/logger.js';

declare global {
  namespace Express {
    interface Request {
      id?: string;
    }
  }
}

export const requestLogMiddleware = (
  req: Request,
  res: Response,
  next: NextFunction
): void => {
  const incomingId = (req.headers['x-request-id'] || req.headers['x-correlation-id']) as
    | string
    | undefined;

  const requestId =
    incomingId && typeof incomingId === 'string' && incomingId.trim().length > 0
      ? incomingId.trim()
      : randomUUID();

  req.id = requestId;
  res.setHeader('X-Request-Id', requestId);

  const startTime = Date.now();

  res.on('finish', () => {
    const durationMs = Date.now() - startTime;

    // Log structured metadata without logging request bodies or authorization headers
    logger.http('HTTP Request', {
      requestId,
      method: req.method,
      url: req.originalUrl || req.url,
      statusCode: res.statusCode,
      durationMs,
      ip: req.ip || req.socket.remoteAddress,
      userAgent: req.get('user-agent'),
    });
  });

  next();
};