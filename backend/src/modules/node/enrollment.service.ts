import crypto from 'node:crypto';
import mongoose from 'mongoose';
import { ApiError } from '../../utils/apiError.js';
import { logger } from '../../utils/logger.js';
import { envConfig } from '../../configs/env.config.js';
import { Node } from './node.model.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
  type NodePublicDto,
} from './node.types.js';
import { toPublicNode } from './node.model.js';
import {
  EnrollmentToken,
  EnrollmentTokenStatus,
  type IEnrollmentTokenDocument,
} from './enrollmentToken.model.js';
import {
  getCaClient,
  verifyCertificateChainAndPolicy,
  type CaIssueResult,
} from '../../services/ca.service.js';

export interface IssueEnrollmentTokenResult {
  enrollmentToken: string;
  nodeId: string;
  expiresAt: Date;
}

export interface EnrollNodeInput {
  enrollmentToken: string;
  csr: string;
  claimedNodeId?: string;
  clientIp?: string;
}

export interface EnrollNodeResult {
  certificate: string;
  caChain: string;
  fingerprint: string;
  serialNumber: string;
  node: NodePublicDto;
}

/**
 * Issues a short-lived, one-time enrollment token for a pre-provisioned node in PENDING_ENROLLMENT status.
 * Rejects ACTIVE, SUSPENDED, and REVOKED nodes. Invalidates any existing unused tokens for the node.
 */
export const issueEnrollmentToken = async (
  nodeIdentifier: string,
  adminUserId: string
): Promise<IssueEnrollmentTokenResult> => {
  const isObjectId = mongoose.Types.ObjectId.isValid(nodeIdentifier);
  const node = await Node.findOne(
    isObjectId
      ? { $or: [{ _id: new mongoose.Types.ObjectId(nodeIdentifier) }, { nodeId: nodeIdentifier }] }
      : { nodeId: nodeIdentifier }
  );

  if (!node) {
    throw ApiError.notFound('Node not found');
  }

  // Precondition: Node must be PENDING_ENROLLMENT
  if (node.lifecycleStatus === NodeLifecycleStatus.ACTIVE) {
    throw ApiError.conflict('Node is already enrolled and active');
  }
  if (node.lifecycleStatus === NodeLifecycleStatus.SUSPENDED) {
    throw ApiError.conflict('Node is suspended; re-enrollment is forbidden');
  }
  if (node.lifecycleStatus === NodeLifecycleStatus.REVOKED) {
    throw ApiError.conflict('Node is permanently revoked; re-enrollment is forbidden');
  }

  // Invalidate any existing unused tokens for this node
  await EnrollmentToken.updateMany(
    {
      nodeId: node.nodeId,
      status: EnrollmentTokenStatus.ISSUED,
    },
    {
      $set: {
        status: EnrollmentTokenStatus.REVOKED,
      },
    }
  );

  // Generate 256-bit cryptographically secure raw token
  const rawToken = `fids_enr_${crypto.randomBytes(32).toString('hex')}`;
  const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');

  const tokenId = new mongoose.Types.ObjectId();
  const idempotencyKey = `fids_ca_idem_${tokenId.toString()}`;
  const ttlMs = envConfig.NODE_ENROLLMENT_TOKEN_TTL_MS || 900000; // 15m default
  const expiresAt = new Date(Date.now() + ttlMs);

  await EnrollmentToken.create({
    _id: tokenId,
    tokenHash,
    nodeId: node.nodeId,
    nodeObjectId: node._id,
    issuedBy: new mongoose.Types.ObjectId(adminUserId),
    status: EnrollmentTokenStatus.ISSUED,
    idempotencyKey,
    expiresAt,
  });

  logger.info('Edge node enrollment token issued', {
    nodeId: node.nodeId,
    issuedBy: adminUserId,
    expiresAt,
  });

  return {
    enrollmentToken: rawToken,
    nodeId: node.nodeId,
    expiresAt,
  };
};

/**
 * Handles durable certificate revocation if verification or database binding fails.
 * Protects against revoking certificates that are already active on a node or whose
 * claim has been superseded by another worker.
 */
const handleDurableRevocation = async (
  tokenDoc: IEnrollmentTokenDocument,
  serialNumber: string,
  error: unknown,
  expectedClaimId?: string
): Promise<void> => {
  const errorMessage = error instanceof Error ? error.message : String(error);

  // 1. Guard against stale claims: if expectedClaimId is provided, verify worker still holds claim
  if (expectedClaimId) {
    const fresh = await EnrollmentToken.findOne({
      _id: tokenDoc._id,
      claimId: expectedClaimId,
    });
    if (!fresh) {
      logger.warn('Skipping certificate revocation: worker does not hold active claim on token', {
        tokenId: tokenDoc._id.toString(),
        expectedClaimId,
      });
      return;
    }
  }

  // 2. Guard against revoking active certificates: verify certificate is not bound to an ACTIVE node
  const activeNodeWithCert = await Node.findOne({
    certSerial: serialNumber,
    lifecycleStatus: NodeLifecycleStatus.ACTIVE,
  });
  if (activeNodeWithCert) {
    logger.warn('Skipping certificate revocation: certificate is already bound to an ACTIVE node', {
      nodeId: activeNodeWithCert.nodeId,
      serialNumber,
    });
    return;
  }

  logger.warn('Triggering durable certificate revocation following enrollment failure', {
    tokenId: tokenDoc._id.toString(),
    nodeId: tokenDoc.nodeId,
    serialNumber,
    reason: errorMessage,
  });

  const caClient = getCaClient();
  try {
    await caClient.revokeCertificate({
      serialNumber,
      reason: 'cessationOfOperation',
    });

    await EnrollmentToken.findByIdAndUpdate(tokenDoc._id, {
      status: EnrollmentTokenStatus.FAILED,
      failureReason: errorMessage,
      revocationPending: false,
    });
  } catch (revocationErr) {
    const revMessage = revocationErr instanceof Error ? revocationErr.message : String(revocationErr);
    logger.error('CRITICAL: Certificate revocation call to CA failed. Flagged for durable reconciliation.', {
      tokenId: tokenDoc._id.toString(),
      nodeId: tokenDoc.nodeId,
      serialNumber,
      revocationError: revMessage,
    });

    await EnrollmentToken.findByIdAndUpdate(tokenDoc._id, {
      status: EnrollmentTokenStatus.FAILED,
      failureReason: errorMessage,
      revocationPending: true,
      revocationError: revMessage,
      $inc: { revocationRetries: 1 },
    });
  }
};

/**
 * Consumes an enrollment token, acquires atomic processing lock, invokes CA with idempotency,
 * executes 7-stage certificate-chain verification, binds fingerprint, and activates the node.
 */
export const enrollNodeWithCsr = async (input: EnrollNodeInput): Promise<EnrollNodeResult> => {
  const tokenHash = crypto.createHash('sha256').update(input.enrollmentToken).digest('hex');
  const now = new Date();
  const claimId = crypto.randomUUID();
  const lockExpiresAt = new Date(now.getTime() + 60000); // 60-second processing lock

  // 1. Try to atomically claim an ISSUED token
  let tokenDoc = await EnrollmentToken.findOneAndUpdate(
    {
      tokenHash,
      status: EnrollmentTokenStatus.ISSUED,
      expiresAt: { $gt: now },
    },
    {
      $set: {
        status: EnrollmentTokenStatus.CLAIMED,
        claimId,
        claimedAt: now,
        lockExpiresAt,
        consumedByIp: input.clientIp || null,
      },
    },
    { new: true }
  );

  // 2. If atomic claim on ISSUED returned null, check for active claim, replay, or ambiguous timeout
  if (!tokenDoc) {
    const existing = await EnrollmentToken.findOne({ tokenHash });
    if (!existing || existing.expiresAt <= now) {
      throw ApiError.unauthorized('Invalid, expired, or previously used enrollment token');
    }

    if (existing.status === EnrollmentTokenStatus.COMPLETED) {
      throw ApiError.unauthorized('Enrollment token has already been consumed');
    }

    if (existing.status === EnrollmentTokenStatus.CLAIMED) {
      if (existing.lockExpiresAt && existing.lockExpiresAt > now) {
        throw ApiError.conflict('Enrollment is currently in progress for this token. Please retry shortly.');
      }

      // Expired lock recovery: re-claim preserving same claim window
      tokenDoc = await EnrollmentToken.findOneAndUpdate(
        {
          _id: existing._id,
          status: EnrollmentTokenStatus.CLAIMED,
          lockExpiresAt: { $lte: now },
        },
        {
          $set: {
            claimId,
            claimedAt: now,
            lockExpiresAt,
            consumedByIp: input.clientIp || null,
          },
        },
        { new: true }
      );
    } else if (existing.status === EnrollmentTokenStatus.CA_TIMEOUT) {
      // Ambiguous timeout recovery: re-claim under lock
      tokenDoc = await EnrollmentToken.findOneAndUpdate(
        {
          _id: existing._id,
          status: EnrollmentTokenStatus.CA_TIMEOUT,
        },
        {
          $set: {
            status: EnrollmentTokenStatus.CLAIMED,
            claimId,
            claimedAt: now,
            lockExpiresAt,
            consumedByIp: input.clientIp || null,
          },
        },
        { new: true }
      );
    }

    if (!tokenDoc) {
      throw ApiError.unauthorized('Invalid, expired, or previously used enrollment token');
    }
  }

  // 3. Untrusted body check: if client provided nodeId, it must match token binding
  if (input.claimedNodeId && input.claimedNodeId !== tokenDoc.nodeId) {
    throw ApiError.badRequest(
      `Node identity mismatch: Claimed nodeId '${input.claimedNodeId}' does not match enrollment token binding '${tokenDoc.nodeId}'`
    );
  }

  // 4. Verify targeted node exists and is in PENDING_ENROLLMENT
  const node = await Node.findById(tokenDoc.nodeObjectId);
  if (!node) {
    throw ApiError.notFound('Target node for enrollment token not found');
  }

  if (node.lifecycleStatus !== NodeLifecycleStatus.PENDING_ENROLLMENT) {
    throw ApiError.conflict(
      `Node cannot be enrolled: Current lifecycle status is '${node.lifecycleStatus}'`
    );
  }

  // 5. CA Resolution & Issuance Protocol (No Blind Retries)
  const caClient = getCaClient();
  let caResult: CaIssueResult | null = null;

  try {
    // Step 5A: Query CA by idempotency key first to resolve ambiguous in-flight state
    caResult = await caClient.getCertificateByIdempotencyKey(tokenDoc.idempotencyKey);
  } catch (err) {
    logger.warn('Initial CA idempotency inquiry failed, marking CA_TIMEOUT', { err });
    await EnrollmentToken.findByIdAndUpdate(tokenDoc._id, {
      status: EnrollmentTokenStatus.CA_TIMEOUT,
    });
    throw ApiError.serviceUnavailable('Certificate Authority inquiry timed out. Please retry shortly.');
  }

  if (!caResult) {
    // Step 5B: Certificate not yet minted. Transition to CA_SUBMITTED and dispatch issuance
    await EnrollmentToken.findByIdAndUpdate(tokenDoc._id, {
      status: EnrollmentTokenStatus.CA_SUBMITTED,
      caSubmittedAt: new Date(),
    });

    try {
      caResult = await caClient.issueCertificate({
        nodeId: tokenDoc.nodeId,
        csr: input.csr,
        idempotencyKey: tokenDoc.idempotencyKey,
      });
    } catch (err) {
      logger.error('CA certificate issuance request failed or timed out', { err });
      await EnrollmentToken.findByIdAndUpdate(tokenDoc._id, {
        status: EnrollmentTokenStatus.CA_TIMEOUT,
        failureReason: err instanceof Error ? err.message : String(err),
      });
      throw err;
    }
  }

  // 6. Complete Certificate-Chain & Policy Verification
  let verification;
  try {
    verification = verifyCertificateChainAndPolicy({
      leafPem: caResult.certificate,
      caChainPem: caResult.caChain,
      expectedNodeId: tokenDoc.nodeId,
      expectedFingerprint: caResult.fingerprintSha256,
      expectedSerial: caResult.serialNumber,
      trustedRootFingerprint: envConfig.CA_TRUSTED_ROOT_FINGERPRINT,
    });
  } catch (verificationErr) {
    await handleDurableRevocation(tokenDoc, caResult.serialNumber, verificationErr, claimId);
    throw verificationErr;
  }

  // Ownership-aware check: verify this worker still holds the active claim on the token
  const ownedToken = await EnrollmentToken.findOne({
    _id: tokenDoc._id,
    claimId,
    status: { $in: [EnrollmentTokenStatus.CLAIMED, EnrollmentTokenStatus.CA_SUBMITTED] },
  });

  if (!ownedToken) {
    logger.warn('Enrollment claim lost or superseded by newer worker; aborting worker execution without compensation', {
      tokenId: tokenDoc._id.toString(),
      nodeId: tokenDoc.nodeId,
      claimId,
    });
    throw ApiError.conflict('Enrollment claim was superseded by a concurrent operation. Please retry.');
  }

  // 7. Atomic Database Binding: PENDING_ENROLLMENT -> ACTIVE
  const updatedNode = await Node.findOneAndUpdate(
    {
      _id: tokenDoc.nodeObjectId,
      lifecycleStatus: NodeLifecycleStatus.PENDING_ENROLLMENT,
    },
    {
      $set: {
        certFingerprint: verification.fingerprint,
        certSerial: verification.serialNumber,
        lifecycleStatus: NodeLifecycleStatus.ACTIVE,
        connectivityStatus: NodeConnectivityStatus.OFFLINE,
        enrolledAt: new Date(),
      },
    },
    { new: true }
  );

  if (!updatedNode) {
    // Check if target node was already activated with this certificate (e.g. by concurrent claim)
    const existingActive = await Node.findOne({
      _id: tokenDoc.nodeObjectId,
      certFingerprint: verification.fingerprint,
      lifecycleStatus: NodeLifecycleStatus.ACTIVE,
    });

    if (existingActive) {
      logger.info('Node was already activated with this certificate; skipping compensation', {
        nodeId: tokenDoc.nodeId,
        fingerprint: verification.fingerprint,
      });
      return {
        certificate: caResult.certificate,
        caChain: caResult.caChain,
        fingerprint: verification.fingerprint,
        serialNumber: verification.serialNumber,
        node: toPublicNode(existingActive),
      };
    }

    // Check if token was already finalized to COMPLETED by another worker
    const freshToken = await EnrollmentToken.findById(tokenDoc._id);
    if (freshToken && freshToken.status === EnrollmentTokenStatus.COMPLETED) {
      logger.info('Token already finalized to COMPLETED; skipping revocation', {
        tokenId: tokenDoc._id.toString(),
      });
      throw ApiError.conflict('Node enrollment was completed by a concurrent worker');
    }

    // Only trigger compensation if this worker still holds the claim and certificate is unbound
    await handleDurableRevocation(
      tokenDoc,
      caResult.serialNumber,
      new Error('Node transition failed: Target node is no longer in PENDING_ENROLLMENT'),
      claimId
    );
    throw ApiError.conflict('Node enrollment failed: Node lifecycle status changed concurrently');
  }

  // 8. Finalize token state to COMPLETED matching this worker's claimId
  await EnrollmentToken.findOneAndUpdate(
    {
      _id: tokenDoc._id,
      claimId,
    },
    {
      $set: {
        status: EnrollmentTokenStatus.COMPLETED,
        consumedAt: new Date(),
        issuedCertFingerprint: verification.fingerprint,
        issuedCertSerial: verification.serialNumber,
      },
    }
  );

  logger.info('Edge node successfully enrolled and activated', {
    nodeId: updatedNode.nodeId,
    fingerprint: verification.fingerprint,
    serialNumber: verification.serialNumber,
  });

  return {
    certificate: caResult.certificate,
    caChain: caResult.caChain,
    fingerprint: verification.fingerprint,
    serialNumber: verification.serialNumber,
    node: toPublicNode(updatedNode),
  };
};

/**
 * Reconciles pending ambiguous CA timeouts or pending durable certificate revocations.
 */
export const reconcileNodeEnrollment = async (
  nodeIdentifier: string,
  _adminUserId: string
): Promise<{ reconciled: boolean; status: string; message: string }> => {
  const isObjectId = mongoose.Types.ObjectId.isValid(nodeIdentifier);
  const node = await Node.findOne(
    isObjectId
      ? { $or: [{ _id: new mongoose.Types.ObjectId(nodeIdentifier) }, { nodeId: nodeIdentifier }] }
      : { nodeId: nodeIdentifier }
  );

  if (!node) {
    throw ApiError.notFound('Node not found');
  }

  const caClient = getCaClient();

  // Handle durable pending revocation on Node document (e.g. from decommissioning failure)
  if (node.revocationPending && node.certSerial) {
    try {
      await caClient.revokeCertificate({
        serialNumber: node.certSerial,
        reason: 'cessationOfOperation',
      });
      node.revocationPending = false;
      node.revocationError = null;
      await node.save();
      return {
        reconciled: true,
        status: node.lifecycleStatus,
        message: 'Pending node certificate revocation successfully executed at CA',
      };
    } catch (err) {
      node.revocationRetries = (node.revocationRetries || 0) + 1;
      await node.save();
      throw ApiError.serviceUnavailable('Failed to execute node certificate revocation at CA during reconciliation');
    }
  }

  // Find any token for this node requiring reconciliation
  const pendingToken = await EnrollmentToken.findOne({
    nodeId: node.nodeId,
    $or: [{ status: EnrollmentTokenStatus.CA_TIMEOUT }, { revocationPending: true }],
  });

  if (!pendingToken) {
    return {
      reconciled: true,
      status: node.lifecycleStatus,
      message: 'No pending enrollment reconciliation required for this node',
    };
  }

  // Handle durable pending revocation retry
  if (pendingToken.revocationPending && pendingToken.issuedCertSerial) {
    try {
      await caClient.revokeCertificate({
        serialNumber: pendingToken.issuedCertSerial,
        reason: 'cessationOfOperation',
      });
      pendingToken.revocationPending = false;
      await pendingToken.save();
      return {
        reconciled: true,
        status: node.lifecycleStatus,
        message: 'Pending certificate revocation successfully executed at CA',
      };
    } catch (err) {
      pendingToken.revocationRetries = (pendingToken.revocationRetries || 0) + 1;
      await pendingToken.save();
      throw ApiError.serviceUnavailable('Failed to execute certificate revocation at CA during reconciliation');
    }
  }

  // Handle CA_TIMEOUT resolution
  if (pendingToken.status === EnrollmentTokenStatus.CA_TIMEOUT) {
    const caResult = await caClient.getCertificateByIdempotencyKey(pendingToken.idempotencyKey);
    if (!caResult) {
      pendingToken.status = EnrollmentTokenStatus.FAILED;
      pendingToken.failureReason = 'CA confirmed certificate was not minted prior to timeout';
      await pendingToken.save();
      return {
        reconciled: true,
        status: node.lifecycleStatus,
        message: 'CA confirmed certificate was not minted. Token marked failed.',
      };
    }

    // Verify and bind
    const verification = verifyCertificateChainAndPolicy({
      leafPem: caResult.certificate,
      caChainPem: caResult.caChain,
      expectedNodeId: pendingToken.nodeId,
      expectedFingerprint: caResult.fingerprintSha256,
      expectedSerial: caResult.serialNumber,
      trustedRootFingerprint: envConfig.CA_TRUSTED_ROOT_FINGERPRINT,
    });

    if (node.lifecycleStatus === NodeLifecycleStatus.PENDING_ENROLLMENT) {
      node.certFingerprint = verification.fingerprint;
      node.certSerial = verification.serialNumber;
      node.lifecycleStatus = NodeLifecycleStatus.ACTIVE;
      node.enrolledAt = new Date();
      await node.save();
    }

    pendingToken.status = EnrollmentTokenStatus.COMPLETED;
    pendingToken.issuedCertFingerprint = verification.fingerprint;
    pendingToken.issuedCertSerial = verification.serialNumber;
    await pendingToken.save();

    return {
      reconciled: true,
      status: node.lifecycleStatus,
      message: 'Certificate resolved from CA and bound to node successfully',
    };
  }

  return {
    reconciled: true,
    status: node.lifecycleStatus,
    message: 'Reconciliation completed',
  };
};

