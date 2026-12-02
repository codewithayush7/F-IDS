import type { Request, Response, NextFunction, ErrorRequestHandler } from 'express';
import { ApiError } from '../utils/apiError.js';
import { logger } from '../utils/logger.js';

export const notFoundHandler = (
  req: Request,
  res: Response,
  _next: NextFunction
): void => {
  res.status(404).json({
    success: false,
    message: `Route not found: ${req.method} ${req.originalUrl}`,
    ...(req.id ? { requestId: req.id } : {}),
  });
};

export const errorHandler: ErrorRequestHandler = (
  err: unknown,
  req: Request,
  res: Response,
  _next: NextFunction
): void => {
  let statusCode = 500;
  let message = 'Internal server error';
  let details: unknown = undefined;

  if (err instanceof ApiError) {
    statusCode = err.statusCode;
    message = err.message;
    details = err.details;
  } else if (
    err instanceof SyntaxError &&
    'status' in err &&
    (err as { status: number }).status === 400
  ) {
    statusCode = 400;
    message = 'Malformed JSON body';
  } else if (err instanceof Error) {
    logger.error('Unhandled server error', {
      requestId: req.id,
      error: err.message,
      stack: err.stack,
    });

    if (process.env.NODE_ENV === 'development') {
      message = err.message;
    }
  } else {
    logger.error('Unknown server error thrown', {
      requestId: req.id,
      error: String(err),
    });
  }

  const responsePayload: {
    success: boolean;
    message: string;
    requestId?: string;
    details?: unknown;
  } = {
    success: false,
    message,
  };

  if (req.id) {
    responsePayload.requestId = req.id;
  }

  if (details !== undefined) {
    responsePayload.details = details;
  }

  // Never expose internal stack traces or internal secrets in HTTP responses
  res.status(statusCode).json(responsePayload);
};