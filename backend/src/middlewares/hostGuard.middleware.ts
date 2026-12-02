import type { Request, Response, NextFunction } from 'express';
import { ApiResponse } from '../utils/apiResponse.js';
import { envConfig } from '../configs/env.config.js';

/**
 * Middleware enforcing host-level separation (ADR-018 / Q34, Q59).
 * Fails closed with 404 Not Found if the derived hostname does not match allowed hosts.
 *
 * In test environment (NODE_ENV=test), host enforcement is bypassed unless
 * ENFORCE_HOST_SEPARATION is explicitly enabled, allowing dedicated host tests
 * to verify fail-closed behavior while ordinary tests execute without host mocking.
 */
export const requireHost = (allowedHosts: string[]) => {
  const normalizedAllowed = allowedHosts.map((h) => h.trim().toLowerCase());

  return (req: Request, res: Response, next: NextFunction): void => {
    if (envConfig.NODE_ENV === 'test' && !envConfig.ENFORCE_HOST_SEPARATION) {
      return next();
    }

    const currentHost = (req.hostname || '').trim().toLowerCase();
    const isAllowed = normalizedAllowed.includes(currentHost);

    if (!isAllowed) {
      res.status(404).json(ApiResponse.error('Endpoint not found', 404));
      return;
    }

    next();
  };
};

