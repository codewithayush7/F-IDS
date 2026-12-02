import { z } from 'zod';
import { EMAIL_REGEX } from './auth.model.js';

/**
 * Normalized email validator matching User model requirements.
 * Automatically trims surrounding whitespace and downcases the email.
 */
export const emailSchema = z
  .string({ required_error: 'Email is required' })
  .trim()
  .toLowerCase()
  .min(1, 'Email is required')
  .regex(EMAIL_REGEX, 'Invalid email address format');

/**
 * Password input validator for authentication endpoints.
 * Validates presence of password without exposing or logging it.
 */
export const passwordSchema = z
  .string({ required_error: 'Password is required' })
  .min(1, 'Password is required');

/**
 * Strong password schema for internal administrative user provisioning.
 */
export const strongPasswordSchema = z
  .string({ required_error: 'Password is required' })
  .min(8, 'Password must be at least 8 characters long')
  .max(128, 'Password must not exceed 128 characters');

/**
 * Authentication login request payload schema.
 */
export const loginSchema = z.object({
  email: emailSchema,
  password: passwordSchema,
});

/**
 * Refresh token request payload schema.
 */
export const refreshTokenSchema = z.object({
  refreshToken: z
    .string({ required_error: 'Refresh token is required' })
    .min(1, 'Refresh token is required'),
});

export type LoginInput = z.infer<typeof loginSchema>;
export type RefreshTokenInput = z.infer<typeof refreshTokenSchema>;
export type EmailInput = z.infer<typeof emailSchema>;
export type PasswordInput = z.infer<typeof passwordSchema>;