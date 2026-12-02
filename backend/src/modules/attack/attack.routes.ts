import { Router } from 'express';
import { authenticate } from '../../middlewares/auth.middleware.js';
import { authorizeRoles } from '../../middlewares/role.middleware.js';
import {
  validateBody,
  validateParams,
  validateQuery,
} from '../../middlewares/validate.middleware.js';
import { requireHost } from '../../middlewares/hostGuard.middleware.js';
import { requireNodeMtls } from '../../middlewares/nodeMtls.middleware.js';
import { defaultNodeRateLimiter } from '../../middlewares/rateLimit.middleware.js';
import { asyncHandler } from '../../utils/asyncHandler.js';
import { UserRole } from '../../constants/role.constants.js';
import {
  attackIngestSchema,
  attackQuerySchema,
  attackIdParamSchema,
  investigationUpdateSchema,
  outboxIdParamSchema,
} from './attack.validator.js';
import {
  ingestAttackHandler,
  listAttacksHandler,
  getAttackByIdHandler,
  updateInvestigationHandler,
  retryDeadLetterHandler,
} from './attack.controller.js';

const router = Router();

// Allowed hosts for human administrative and analyst endpoints
const HUMAN_ALLOWED_HOSTS = [
  'admin.fids.internal',
  'api.fids.internal',
  'localhost',
  '127.0.0.1',
];

// Allowed host for machine sensor ingress
const NODE_ALLOWED_HOSTS = ['nodes.fids.internal'];

/**
 * @route   POST /api/v1/attacks
 * @desc    Ingest security attack reports & flow telemetry from authenticated edge nodes (Q1, Q2, Q45, Q70)
 * @access  Machine Ingress (nodes.fids.internal + Nginx mTLS + Redis rate limit)
 */
router.post(
  '/',
  requireHost(NODE_ALLOWED_HOSTS),
  requireNodeMtls,
  defaultNodeRateLimiter,
  validateBody(attackIngestSchema),
  asyncHandler(ingestAttackHandler)
);

/**
 * @route   GET /api/v1/attacks
 * @desc    List attacks using deterministic cursor pagination and multi-field filters (Q11, Q12)
 * @access  Human API (admin.fids.internal / api.fids.internal + JWT + Security Admin / Security Analyst)
 */
router.get(
  '/',
  requireHost(HUMAN_ALLOWED_HOSTS),
  authenticate,
  authorizeRoles(UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST),
  validateQuery(attackQuerySchema),
  asyncHandler(listAttacksHandler)
);

/**
 * @route   GET /api/v1/attacks/:id
 * @desc    Retrieve a single attack record by its MongoDB ObjectId
 * @access  Human API (admin.fids.internal / api.fids.internal + JWT + Security Admin / Security Analyst)
 */
router.get(
  '/:id',
  requireHost(HUMAN_ALLOWED_HOSTS),
  authenticate,
  authorizeRoles(UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST),
  validateParams(attackIdParamSchema),
  asyncHandler(getAttackByIdHandler)
);

/**
 * @route   PATCH /api/v1/attacks/:id/investigation
 * @desc    Transition attack investigation status with mandatory reason and immutable audit log (Q6)
 * @access  Human API (admin.fids.internal / api.fids.internal + JWT + Security Admin / Security Analyst)
 */
router.patch(
  '/:id/investigation',
  requireHost(HUMAN_ALLOWED_HOSTS),
  authenticate,
  authorizeRoles(UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST),
  validateParams(attackIdParamSchema),
  validateBody(investigationUpdateSchema),
  asyncHandler(updateInvestigationHandler)
);

/**
 * @route   POST /api/v1/attacks/outbox/dead-letter/:id/retry
 * @desc    Manually retry a dead-letter outbox event with immutable audit trail (Q22, Q23)
 * @access  Human API (admin.fids.internal / api.fids.internal + JWT + Security Admin only)
 */
router.post(
  '/outbox/dead-letter/:id/retry',
  requireHost(HUMAN_ALLOWED_HOSTS),
  authenticate,
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateParams(outboxIdParamSchema),
  asyncHandler(retryDeadLetterHandler)
);

export default router;
