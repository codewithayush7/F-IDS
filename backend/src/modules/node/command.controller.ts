import type { Request, Response } from 'express';
import { issueNodeControlCommand } from './command.service.js';
import { NodeCommandType } from './nodeCommand.model.js';
import { ApiResponse } from '../../utils/apiResponse.js';
import { ApiError } from '../../utils/apiError.js';

/**
 * Dispatches a PAUSE command to an edge node.
 * Route: POST /api/v1/nodes/:id/pause
 * Access: SECURITY_ADMIN on admin.fids.internal
 */
export async function pauseNodeHandler(req: Request, res: Response): Promise<void> {
  const adminUserId = req.user?.userId;
  if (!adminUserId) {
    throw ApiError.unauthorized('Administrator identity required');
  }

  const id = String(req.params.id);
  const result = await issueNodeControlCommand(id, NodeCommandType.PAUSE, adminUserId, req.body);
  res.status(200).json(ApiResponse.success('Node pause command dispatched', result));
}

/**
 * Dispatches a RESUME command to an edge node.
 * Route: POST /api/v1/nodes/:id/resume
 * Access: SECURITY_ADMIN on admin.fids.internal
 */
export async function resumeNodeHandler(req: Request, res: Response): Promise<void> {
  const adminUserId = req.user?.userId;
  if (!adminUserId) {
    throw ApiError.unauthorized('Administrator identity required');
  }

  const id = String(req.params.id);
  const result = await issueNodeControlCommand(id, NodeCommandType.RESUME, adminUserId, req.body);
  res.status(200).json(ApiResponse.success('Node resume command dispatched', result));
}

/**
 * Dispatches a SHUTDOWN command to an edge node.
 * Route: POST /api/v1/nodes/:id/shutdown
 * Access: SECURITY_ADMIN on admin.fids.internal
 */
export async function shutdownNodeHandler(req: Request, res: Response): Promise<void> {
  const adminUserId = req.user?.userId;
  if (!adminUserId) {
    throw ApiError.unauthorized('Administrator identity required');
  }

  const id = String(req.params.id);
  const result = await issueNodeControlCommand(id, NodeCommandType.SHUTDOWN, adminUserId, req.body);
  res.status(200).json(ApiResponse.success('Node shutdown command dispatched', result));
}
