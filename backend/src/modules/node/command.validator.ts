import { z } from 'zod';

export const issueCommandSchema = z
  .object({
    reason: z
      .string({ invalid_type_error: 'reason must be a string' })
      .trim()
      .max(500, 'reason cannot exceed 500 characters')
      .optional(),
    expirySeconds: z.coerce
      .number({ invalid_type_error: 'expirySeconds must be an integer' })
      .int('expirySeconds must be an integer')
      .min(10, 'expirySeconds must be at least 10 seconds')
      .max(86400, 'expirySeconds cannot exceed 86400 seconds (24 hours)')
      .default(300),
  })
  .strict();

export type IssueCommandInput = z.infer<typeof issueCommandSchema>;

