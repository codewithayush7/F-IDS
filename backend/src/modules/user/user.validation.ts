import { z } from 'zod';
import mongoose from 'mongoose';
import { UserRole, ALL_ROLES } from '../../constants/role.constants.js';
import { emailSchema, strongPasswordSchema } from '../auth/auth.validator.js';

export const userIdParamSchema = z.object({
  id: z
    .string({ required_error: 'User ID is required' })
    .trim()
    .refine((val) => mongoose.Types.ObjectId.isValid(val), {
      message: 'Invalid user ID format',
    }),
});

export const listUsersQuerySchema = z.object({
  page: z.coerce
    .number({ invalid_type_error: 'Page must be a number' })
    .int('Page must be an integer')
    .min(1, 'Page must be greater than or equal to 1')
    .default(1),
  limit: z.coerce
    .number({ invalid_type_error: 'Limit must be a number' })
    .int('Limit must be an integer')
    .min(1, 'Limit must be greater than or equal to 1')
    .max(100, 'Limit cannot exceed 100')
    .default(10),
});

export const createUserSchema = z.object({
  email: emailSchema,
  password: strongPasswordSchema,
  role: z.enum(ALL_ROLES as [UserRole, ...UserRole[]], {
    errorMap: () => ({
      message: 'Invalid role: must be SECURITY_ADMIN or SECURITY_ANALYST',
    }),
  }),
});

export const updateUserRoleSchema = z.object({
  role: z.enum(ALL_ROLES as [UserRole, ...UserRole[]], {
    errorMap: () => ({
      message: 'Invalid role: must be SECURITY_ADMIN or SECURITY_ANALYST',
    }),
  }),
});

export const updateUserStatusSchema = z.object({
  isActive: z.boolean({
    required_error: 'isActive is required and must be a boolean',
    invalid_type_error: 'isActive must be a boolean',
  }),
});

export type UserIdParam = z.infer<typeof userIdParamSchema>;
export type ListUsersQueryInput = z.infer<typeof listUsersQuerySchema>;
export type CreateUserBodyInput = z.infer<typeof createUserSchema>;
export type UpdateUserRoleBodyInput = z.infer<typeof updateUserRoleSchema>;
export type UpdateUserStatusBodyInput = z.infer<typeof updateUserStatusSchema>;

