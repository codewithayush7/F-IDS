import type { Request, Response } from 'express';
import { ApiResponse } from '../../utils/apiResponse.js';
import { ApiError } from '../../utils/apiError.js';
import {
  issueEnrollmentToken,
  enrollNodeWithCsr,
  reconcileNodeEnrollment,
} from './enrollment.service.js';

export const issueEnrollmentTokenHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = req.params.id as string;
  const adminUserId = req.user?.userId;

  if (!adminUserId) {
    throw ApiError.unauthorized('Authentication context required');
  }

  const result = await issueEnrollmentToken(id, adminUserId);
  res
    .status(201)
    .json(ApiResponse.success('Enrollment token issued successfully', result, 201));
};

export const enrollNodeHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const { enrollmentToken, csr, nodeId } = req.body;
  const clientIp = req.ip || req.socket.remoteAddress;

  const result = await enrollNodeWithCsr({
    enrollmentToken,
    csr,
    claimedNodeId: nodeId,
    clientIp,
  });

  res
    .status(200)
    .json(ApiResponse.success('Node successfully enrolled and activated', result));
};

export const reconcileNodeEnrollmentHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = req.params.id as string;
  const adminUserId = req.user?.userId;

  if (!adminUserId) {
    throw ApiError.unauthorized('Authentication context required');
  }

  const result = await reconcileNodeEnrollment(id, adminUserId);
  res
    .status(200)
    .json(ApiResponse.success('Node enrollment reconciliation processed', result));
};
