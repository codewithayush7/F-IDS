import { z } from 'zod';
import mongoose from 'mongoose';

const NODE_ID_REGEX = /^[a-zA-Z0-9_-]+$/;
const ENROLLMENT_TOKEN_REGEX = /^fids_enr_[a-f0-9]{64}$/;
const CSR_PEM_REGEX = /-----BEGIN CERTIFICATE REQUEST-----[\s\S]+-----END CERTIFICATE REQUEST-----/;

export const issueTokenParamSchema = z
  .object({
    id: z
      .string({ required_error: 'Node identifier is required' })
      .trim()
      .min(1, 'Node identifier cannot be empty')
      .refine(
        (val) => mongoose.Types.ObjectId.isValid(val) || NODE_ID_REGEX.test(val),
        {
          message: 'Node identifier must be a valid 24-character hexadecimal ObjectId or machine nodeId',
        }
      ),
  })
  .strict();

export const submitEnrollmentSchema = z
  .object({
    enrollmentToken: z
      .string({ required_error: 'Enrollment token is required' })
      .trim()
      .regex(ENROLLMENT_TOKEN_REGEX, {
        message: 'Enrollment token format must be fids_enr_<64 lowercase hex characters>',
      }),
    csr: z
      .string({ required_error: 'Certificate Signing Request (CSR) is required' })
      .trim()
      .min(100, 'CSR PEM string is too short')
      .max(8192, 'CSR PEM string exceeds maximum allowed length')
      .refine((val) => CSR_PEM_REGEX.test(val), {
        message: 'CSR must be a valid PEM-encoded PKCS#10 Certificate Signing Request',
      }),
    nodeId: z
      .string()
      .trim()
      .min(3, 'Node ID must be at least 3 characters')
      .max(64, 'Node ID cannot exceed 64 characters')
      .regex(NODE_ID_REGEX, 'Node ID may only contain alphanumeric characters, underscores, and hyphens')
      .optional(),
  })
  .strict();

export const reconcileEnrollmentParamSchema = issueTokenParamSchema;

export type IssueTokenParams = z.infer<typeof issueTokenParamSchema>;
export type SubmitEnrollmentInput = z.infer<typeof submitEnrollmentSchema>;
export type ReconcileEnrollmentParams = z.infer<typeof reconcileEnrollmentParamSchema>;

