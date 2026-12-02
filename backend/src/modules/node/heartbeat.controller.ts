import type { Request, Response } from 'express';
import { processHeartbeat } from './heartbeat.service.js';
import { ApiResponse } from '../../utils/apiResponse.js';
import { ApiError } from '../../utils/apiError.js';

/**
 * Handles edge node telemetry heartbeat submission.
 * Route: POST /api/v1/nodes/ingress/heartbeat
 * Pre-conditions: requireHost('nodes.fids.internal'), requireNodeMtls
 */
export async function heartbeatHandler(req: Request, res: Response): Promise<void> {
  const node = req.node;
  if (!node) {
    throw ApiError.unauthorized('Authenticated node context is missing');
  }

  const result = await processHeartbeat(node, req.body);
  res.status(200).json(ApiResponse.success('Heartbeat acknowledged', result));
}

