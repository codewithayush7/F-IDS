import { Router } from 'express';
import { authenticate } from '../../middlewares/auth.middleware.js';
import { authorizeRoles } from '../../middlewares/role.middleware.js';
import {
  validateBody,
  validateParams,
  validateQuery,
} from '../../middlewares/validate.middleware.js';
import { requireHost } from '../../middlewares/hostGuard.middleware.js';
import { asyncHandler } from '../../utils/asyncHandler.js';
import { UserRole } from '../../constants/role.constants.js';
import {
  nodeIdParamSchema,
  createNodeSchema,
  updateNodeLifecycleSchema,
  listNodesQuerySchema,
} from './node.validator.js';
import {
  listNodesHandler,
  getNodeByIdHandler,
  preProvisionNodeHandler,
  updateNodeLifecycleHandler,
  decommissionNodeHandler,
} from './node.controller.js';
import {
  issueTokenParamSchema,
  reconcileEnrollmentParamSchema,
} from './enrollment.validator.js';
import {
  issueEnrollmentTokenHandler,
  reconcileNodeEnrollmentHandler,
} from './enrollment.controller.js';
import { issueCommandSchema } from './command.validator.js';
import {
  pauseNodeHandler,
  resumeNodeHandler,
  shutdownNodeHandler,
} from './command.controller.js';

const router = Router();

// Administrative node endpoints are restricted strictly to human administrative hosts (admin.fids.internal)
router.use(requireHost(['admin.fids.internal', 'api.fids.internal', 'localhost', '127.0.0.1']));

// Protect all administrative node endpoints with authentication
router.use(authenticate);

// List nodes - Accessible to Security Admins and Security Analysts
router.get(
  '/',
  authorizeRoles(UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST),
  validateQuery(listNodesQuerySchema),
  asyncHandler(listNodesHandler)
);

// Get node by ID / nodeId - Accessible to Security Admins and Security Analysts
router.get(
  '/:id',
  authorizeRoles(UserRole.SECURITY_ADMIN, UserRole.SECURITY_ANALYST),
  validateParams(nodeIdParamSchema),
  asyncHandler(getNodeByIdHandler)
);

// Pre-provision node profile - Restricted to Security Admins
router.post(
  '/',
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateBody(createNodeSchema),
  asyncHandler(preProvisionNodeHandler)
);

// Update lifecycle status - Restricted to Security Admins
router.patch(
  '/:id/lifecycle',
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateParams(nodeIdParamSchema),
  validateBody(updateNodeLifecycleSchema),
  asyncHandler(updateNodeLifecycleHandler)
);

// Decommission node (soft delete) - Restricted to Security Admins
router.delete(
  '/:id',
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateParams(nodeIdParamSchema),
  asyncHandler(decommissionNodeHandler)
);

// Issue temporary one-time enrollment token - Restricted to Security Admins
router.post(
  '/:id/enrollment-token',
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateParams(issueTokenParamSchema),
  asyncHandler(issueEnrollmentTokenHandler)
);

// Reconcile pending ambiguous CA timeout or pending revocation - Restricted to Security Admins
router.post(
  '/:id/reconcile-enrollment',
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateParams(reconcileEnrollmentParamSchema),
  asyncHandler(reconcileNodeEnrollmentHandler)
);

// Administrative node control commands (PAUSE, RESUME, SHUTDOWN) - Restricted to Security Admins (Q38, Q63)
router.post(
  '/:id/pause',
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateParams(nodeIdParamSchema),
  validateBody(issueCommandSchema),
  asyncHandler(pauseNodeHandler)
);

router.post(
  '/:id/resume',
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateParams(nodeIdParamSchema),
  validateBody(issueCommandSchema),
  asyncHandler(resumeNodeHandler)
);

router.post(
  '/:id/shutdown',
  authorizeRoles(UserRole.SECURITY_ADMIN),
  validateParams(nodeIdParamSchema),
  validateBody(issueCommandSchema),
  asyncHandler(shutdownNodeHandler)
);

export default router;
