import { Router } from 'express';
import { asyncHandler } from '../../utils/asyncHandler.js';
import { validateBody } from '../../middlewares/validate.middleware.js';
import { requireHost } from '../../middlewares/hostGuard.middleware.js';
import { requireNodeMtls } from '../../middlewares/nodeMtls.middleware.js';
import { submitEnrollmentSchema } from './enrollment.validator.js';
import { enrollNodeHandler } from './enrollment.controller.js';
import { heartbeatPayloadSchema } from './heartbeat.validator.js';
import { heartbeatHandler } from './heartbeat.controller.js';

const router = Router();

// Machine ingress endpoints are restricted strictly to the node ingress host (nodes.fids.internal)
router.use(requireHost(['nodes.fids.internal']));

/**
 * @route   POST /api/v1/nodes/ingress/enroll
 * @desc    Submit one-time enrollment token and PKCS#10 CSR to obtain an authoritative X.509 client certificate
 * @access  Public ingress (authenticated via one-time enrollment token)
 */
router.post(
  '/enroll',
  validateBody(submitEnrollmentSchema),
  asyncHandler(enrollNodeHandler)
);

/**
 * @route   POST /api/v1/nodes/ingress/heartbeat
 * @desc    Submit periodic telemetry metrics and active model version (Q40, Q41, Q42)
 * @access  Machine ingress (authenticated via Nginx-terminated mTLS)
 */
router.post(
  '/heartbeat',
  requireNodeMtls,
  validateBody(heartbeatPayloadSchema),
  asyncHandler(heartbeatHandler)
);

export default router;
