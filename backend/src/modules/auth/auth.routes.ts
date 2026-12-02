import { Router } from 'express';
import { login, refresh, logout } from './auth.controller.js';
import { validateBody } from '../../middlewares/validate.middleware.js';
import { loginSchema } from './auth.validator.js';
import { asyncHandler } from '../../utils/asyncHandler.js';

const router = Router();

router.post('/login', validateBody(loginSchema), asyncHandler(login));
router.post('/refresh', asyncHandler(refresh));
router.post('/logout', asyncHandler(logout));

export { router as authRoutes };
export default router;
