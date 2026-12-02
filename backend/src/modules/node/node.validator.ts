import { z } from 'zod';
import mongoose from 'mongoose';
import { NodeLifecycleStatus, NodeConnectivityStatus } from './node.types.js';

const NODE_ID_REGEX = /^[a-zA-Z0-9_-]+$/;

/**
 * Validates request path parameter `id`.
 * Supports both 24-char hex MongoDB ObjectIds and alphanumeric machine `nodeId` strings.
 */
export const nodeIdParamSchema = z.object({
  id: z
    .string({ required_error: 'Node identifier is required' })
    .trim()
    .min(1, 'Node identifier cannot be empty')
    .max(64, 'Node identifier cannot exceed 64 characters')
    .refine(
      (val) => mongoose.Types.ObjectId.isValid(val) || NODE_ID_REGEX.test(val),
      {
        message: 'Invalid node identifier: must be a valid MongoDB ObjectId or alphanumeric nodeId',
      }
    ),
});

/**
 * Validates request body for pre-provisioning a new node profile.
 * Strictly rejects server-managed fields (certFingerprint, lifecycleStatus, connectivityStatus, metrics, etc.).
 */
export const createNodeSchema = z
  .object({
    nodeId: z
      .string({ required_error: 'nodeId is required' })
      .trim()
      .min(3, 'nodeId must be at least 3 characters long')
      .max(64, 'nodeId cannot exceed 64 characters')
      .regex(
        NODE_ID_REGEX,
        'nodeId must contain only alphanumeric characters, underscores, and hyphens'
      ),
    hostname: z
      .string({ required_error: 'hostname is required' })
      .trim()
      .min(3, 'hostname must be at least 3 characters long')
      .max(255, 'hostname cannot exceed 255 characters'),
    name: z
      .string({ required_error: 'name is required' })
      .trim()
      .min(1, 'name cannot be empty')
      .max(120, 'name cannot exceed 120 characters'),
    ipAddress: z
      .string()
      .trim()
      .ip({ message: 'Invalid IP address format' })
      .optional(),
    tags: z
      .array(
        z
          .string()
          .trim()
          .min(1, 'Tag cannot be empty')
          .max(30, 'Tag cannot exceed 30 characters')
      )
      .max(20, 'Cannot provide more than 20 tags')
      .optional(),
  })
  .strict({
    message: 'Request body contains unauthorized or server-managed fields',
  });

/**
 * Validates request body for administrative lifecycle status changes.
 * Strictly rejects server-managed fields.
 */
export const updateNodeLifecycleSchema = z
  .object({
    lifecycleStatus: z.enum(
      [
        NodeLifecycleStatus.ACTIVE,
        NodeLifecycleStatus.SUSPENDED,
        NodeLifecycleStatus.REVOKED,
      ],
      {
        errorMap: () => ({
          message: 'Invalid lifecycleStatus: must be ACTIVE, SUSPENDED, or REVOKED',
        }),
      }
    ),
    reason: z
      .string()
      .trim()
      .max(500, 'Reason cannot exceed 500 characters')
      .optional(),
  })
  .strict({
    message: 'Request body contains unauthorized fields',
  });

/**
 * Validates query parameters for bounded node pagination and filtering.
 */
export const listNodesQuerySchema = z.object({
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
  lifecycleStatus: z
    .enum(Object.values(NodeLifecycleStatus) as [string, ...string[]])
    .optional(),
  connectivityStatus: z
    .enum(Object.values(NodeConnectivityStatus) as [string, ...string[]])
    .optional(),
  search: z.string().trim().max(100).optional(),
});

export type NodeIdParam = z.infer<typeof nodeIdParamSchema>;
export type CreateNodeBodyInput = z.infer<typeof createNodeSchema>;
export type UpdateNodeLifecycleBodyInput = z.infer<typeof updateNodeLifecycleSchema>;
export type ListNodesQueryInput = z.infer<typeof listNodesQuerySchema>;
