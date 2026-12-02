import type { Request, Response } from 'express';
import {
  ingestAttackWithOutbox,
  listAttacksWithCursor,
  getAttackById,
  updateInvestigationStatus,
} from './attack.service.js';
import { retryDeadLetterEvent } from './outbox.service.js';
import type {
  AttackIngestInput,
  AttackQueryFilters,
  InvestigationUpdateInput,
} from './attack.types.js';
import { ApiResponse } from '../../utils/apiResponse.js';
import { ApiError } from '../../utils/apiError.js';

/**
 * Controller handling machine attack report ingestion from authenticated edge nodes (Q1, Q2, Q45, Q70).
 * Mounted behind mTLS and per-node rate limiting.
 */
export const ingestAttackHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const authenticatedNodeId = req.node?.nodeId;
  if (!authenticatedNodeId) {
    throw new ApiError(
      401,
      'Node identity required for attack ingestion: unauthenticated machine request rejected',
      'UNAUTHORIZED'
    );
  }

  const body = req.body as AttackIngestInput;
  const { attack, isDuplicate } = await ingestAttackWithOutbox(body, authenticatedNodeId);

  const statusCode = isDuplicate ? 200 : 201;
  const message = isDuplicate
    ? 'Attack telemetry already recorded (idempotent duplicate)'
    : 'Attack telemetry ingested successfully';

  const responseData = {
    attackId: attack._id.toString(),
    eventId: attack.eventId,
    nodeId: attack.nodeId,
    attackType: attack.attackType,
    severity: attack.severity,
    confidence: attack.confidence,
    modelVersion: attack.modelVersion,
    investigationStatus: attack.investigationStatus,
    detectedAt: attack.detectedAt.toISOString(),
    createdAt: attack.createdAt.toISOString(),
  };

  res.status(statusCode).json(ApiResponse.success(message, responseData, statusCode));
};

/**
 * Controller for listing attacks with deterministic cursor pagination and filters (Q11, Q12).
 * Accessible to Security Admins and Security Analysts.
 */
export const listAttacksHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const filters = req.query as unknown as AttackQueryFilters;
  const result = await listAttacksWithCursor(filters);

  res.status(200).json(ApiResponse.success('Attacks retrieved successfully', result));
};

/**
 * Controller for retrieving a single attack record by its ID.
 * Accessible to Security Admins and Security Analysts.
 */
export const getAttackByIdHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const attack = await getAttackById(id);

  res.status(200).json(ApiResponse.success('Attack retrieved successfully', attack));
};

/**
 * Controller for transitioning attack investigation status according to the state machine (Q6).
 * Accessible to Security Admins and Security Analysts with mandatory reason and audit logging.
 */
export const updateInvestigationHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const body = req.body as InvestigationUpdateInput;

  const user = (req as any).user;
  if (!user || !user.id || !user.role) {
    throw ApiError.unauthorized('Authenticated human identity required for investigation update');
  }

  const actor = {
    id: String(user.id),
    role: String(user.role),
  };

  const updatedAttack = await updateInvestigationStatus(id, body, actor);

  res.status(200).json(
    ApiResponse.success(
      'Attack investigation status updated successfully',
      updatedAttack
    )
  );
};

/**
 * Controller for manually retrying a dead-letter outbox event with auditing (Q22, Q23).
 * Accessible strictly to Security Administrators.
 */
export const retryDeadLetterHandler = async (
  req: Request,
  res: Response
): Promise<void> => {
  const id = String(req.params.id);
  const user = (req as any).user;
  if (!user || !user.id || !user.role) {
    throw ApiError.unauthorized(
      'Authenticated administrator identity required to retry dead-letter outbox event'
    );
  }

  const actor = {
    id: String(user.id),
    role: String(user.role),
  };

  const retriedEvent = await retryDeadLetterEvent(id, actor);

  res.status(200).json(
    ApiResponse.success('Dead-letter outbox event reset for retry', retriedEvent)
  );
};
