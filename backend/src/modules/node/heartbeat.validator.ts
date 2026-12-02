import { z } from 'zod';

export const nodeMetricsSchema = z
  .object({
    cpuUsagePercent: z
      .number({ invalid_type_error: 'cpuUsagePercent must be a number' })
      .min(0, 'cpuUsagePercent must be at least 0')
      .max(100, 'cpuUsagePercent cannot exceed 100')
      .optional(),
    memoryUsagePercent: z
      .number({ invalid_type_error: 'memoryUsagePercent must be a number' })
      .min(0, 'memoryUsagePercent must be at least 0')
      .max(100, 'memoryUsagePercent cannot exceed 100')
      .optional(),
    diskUsagePercent: z
      .number({ invalid_type_error: 'diskUsagePercent must be a number' })
      .min(0, 'diskUsagePercent must be at least 0')
      .max(100, 'diskUsagePercent cannot exceed 100')
      .optional(),
    packetDropRate: z
      .number({ invalid_type_error: 'packetDropRate must be a number' })
      .min(0, 'packetDropRate cannot be negative')
      .max(1, 'packetDropRate cannot exceed 1.0 (100% loss)')
      .optional(),
    activeConnections: z
      .number({ invalid_type_error: 'activeConnections must be an integer' })
      .int('activeConnections must be an integer')
      .min(0, 'activeConnections cannot be negative')
      .optional(),
  })
  .strict();

export const heartbeatPayloadSchema = z
  .object({
    nodeId: z.string().trim().optional(),
    activeModelVersion: z.string().trim().min(1).max(100).optional(),
    metrics: nodeMetricsSchema.optional(),
  })
  .strict();

export type HeartbeatPayload = z.infer<typeof heartbeatPayloadSchema>;
export type NodeMetricsInput = z.infer<typeof nodeMetricsSchema>;

