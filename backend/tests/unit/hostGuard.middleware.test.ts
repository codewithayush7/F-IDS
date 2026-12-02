import type { Request, Response } from 'express';
import { requireHost } from '../../src/middlewares/hostGuard.middleware.js';
import { envConfig } from '../../src/configs/env.config.js';

describe('Host Guard Middleware (hostGuard.middleware.ts)', () => {
  let mockReq: Partial<Request>;
  let mockRes: Partial<Response>;
  let mockNext: jest.Mock;
  const originalSeparation = envConfig.ENFORCE_HOST_SEPARATION;

  beforeEach(() => {
    mockReq = {
      hostname: 'admin.fids.internal',
    };
    mockRes = {
      status: jest.fn().mockReturnThis(),
      json: jest.fn().mockReturnThis(),
    };
    mockNext = jest.fn();
  });

  afterEach(() => {
    (envConfig as any).ENFORCE_HOST_SEPARATION = originalSeparation;
  });

  it('bypasses host checking in test environment when ENFORCE_HOST_SEPARATION is false', () => {
    (envConfig as any).ENFORCE_HOST_SEPARATION = false;
    (mockReq as any).hostname = 'wrong-host.attacker.internal';

    const middleware = requireHost(['admin.fids.internal']);
    middleware(mockReq as Request, mockRes as Response, mockNext);

    expect(mockNext).toHaveBeenCalledTimes(1);
    expect(mockRes.status).not.toHaveBeenCalled();
  });

  it('allows access when ENFORCE_HOST_SEPARATION is true and hostname matches allowed list', () => {
    (envConfig as any).ENFORCE_HOST_SEPARATION = true;
    (mockReq as any).hostname = 'admin.fids.internal';

    const middleware = requireHost(['admin.fids.internal', 'api.fids.internal']);
    middleware(mockReq as Request, mockRes as Response, mockNext);

    expect(mockNext).toHaveBeenCalledTimes(1);
    expect(mockRes.status).not.toHaveBeenCalled();
  });

  it('fails closed with 404 when ENFORCE_HOST_SEPARATION is true and hostname does not match', () => {
    (envConfig as any).ENFORCE_HOST_SEPARATION = true;
    (mockReq as any).hostname = 'nodes.fids.internal'; // Node host trying to access admin endpoint

    const middleware = requireHost(['admin.fids.internal', 'api.fids.internal']);
    middleware(mockReq as Request, mockRes as Response, mockNext);

    expect(mockNext).not.toHaveBeenCalled();
    expect(mockRes.status).toHaveBeenCalledWith(404);
    expect(mockRes.json).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        message: 'Endpoint not found',
      })
    );
  });

  it('performs case-insensitive hostname comparisons', () => {
    (envConfig as any).ENFORCE_HOST_SEPARATION = true;
    (mockReq as any).hostname = 'ADMIN.FIDS.INTERNAL';

    const middleware = requireHost(['admin.fids.internal']);
    middleware(mockReq as Request, mockRes as Response, mockNext);

    expect(mockNext).toHaveBeenCalledTimes(1);
    expect(mockRes.status).not.toHaveBeenCalled();
  });
});
