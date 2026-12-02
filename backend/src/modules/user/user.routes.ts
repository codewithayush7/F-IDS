import { Router } from 'express';
import { authenticate } from '../../middlewares/auth.middleware.js';
import { authorizeRoles } from '../../middlewares/role.middleware.js';
import {
  validateBody,
  validateParams,
  validateQuery,
} from '../../middlewares/validate.middleware.js';
import { asyncHandler } from '../../utils/asyncHandler.js';
import { UserRole } from '../../constants/role.constants.js';
import {
  userIdParamSchema,
  listUsersQuerySchema,
  createUserSchema,
  updateUserRoleSchema,
  updateUserStatusSchema,
} from './user.validation.js';
import {
  listUsersHandler,
  getUserByIdHandler,
  createUserHandler,
  updateUserRoleHandler,
  updateUserStatusHandler,
} from './user.controller.js';

const router = Router();

// Protect all user management endpoints with authentication and Security Admin authorization
router.use(authenticate, authorizeRoles(UserRole.SECURITY_ADMIN));

router.get(
  '/',
  validateQuery(listUsersQuerySchema),
  asyncHandler(listUsersHandler)
);

router.get(
  '/:id',
  validateParams(userIdParamSchema),
  asyncHandler(getUserByIdHandler)
);

router.post(
  '/',
  validateBody(createUserSchema),
  asyncHandler(createUserHandler)
);

router.patch(
  '/:id/role',
  validateParams(userIdParamSchema),
  validateBody(updateUserRoleSchema),
  asyncHandler(updateUserRoleHandler)
);

router.patch(
  '/:id/status',
  validateParams(userIdParamSchema),
  validateBody(updateUserStatusSchema),
  asyncHandler(updateUserStatusHandler)
);

export const userRoutes = router;
export default userRoutes;

