import type { Request, Response, NextFunction, RequestHandler } from 'express';
import { Node } from '../modules/node/node.model.js';
import {
  type INode,
  NodeLifecycleStatus,
} from '../modules/node/node.types.js';
import { envConfig } from '../configs/env.config.js';
import { ApiError } from '../utils/apiError.js';

declare global {
  namespace Express {
    interface Request {
      node?: INode;
    }
  }
}

/**
 * Normalizes an IP string by stripping IPv4-mapped IPv6 prefix (::ffff:).
 */
export function normalizeIp(ip: string | undefined): string {
  if (!ip) return '';
  return ip.replace(/^::ffff:/, '').trim().toLowerCase();
}

/**
 * Checks whether an incoming remote IP is present in the configured TRUSTED_PROXY_IPS list.
 */
export function isTrustedProxyIp(
  remoteAddress: string | undefined,
  trustedConfig: string = envConfig.TRUSTED_PROXY_IPS
): boolean {
  if (!remoteAddress) return false;
  const normalizedRemote = normalizeIp(remoteAddress);
  const trustedList = trustedConfig
    .split(',')
    .map((ip) => normalizeIp(ip))
    .filter(Boolean);

  return trustedList.includes(normalizedRemote);
}

/**
 * Middleware that authenticates edge IDS nodes via Nginx-terminated mTLS headers (ADR-012, Q1, Q33, Q58).
 *
 * Security Invariants:
 * 1. Checks that the immediate connecting socket IP originates from TRUSTED_PROXY_IPS.
 * 2. Verifies that X-SSL-Client-Verify === 'SUCCESS'.
 * 3. Extracts and normalizes X-SSL-Client-SHA256 (64-character lowercase hex).
 * 4. Binds node identity strictly via matching certFingerprint in MongoDB (Q2 Guardrail).
 * 5. Rejects PENDING_ENROLLMENT (401), SUSPENDED (403), and REVOKED (403) nodes without state alteration.
 * 6. Attaches the verified active node document to req.node.
 */
export const requireNodeMtls: RequestHandler = async (
  req: Request,
  _res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    // 1. Verify proxy source IP
    const peerIp = req.socket?.remoteAddress || req.ip;
    if (!isTrustedProxyIp(peerIp)) {
      throw ApiError.unauthorized('Untrusted proxy connection: certificate headers rejected');
    }

    // 2. Verify mTLS termination status forwarded by Nginx
    const verifyHeader = req.headers['x-ssl-client-verify'];
    if (
      !verifyHeader ||
      typeof verifyHeader !== 'string' ||
      verifyHeader.trim().toUpperCase() !== 'SUCCESS'
    ) {
      throw ApiError.unauthorized('Client certificate verification failed or missing');
    }

    // 3. Extract and validate SHA-256 fingerprint
    const rawFingerprint = req.headers['x-ssl-client-sha256'];
    if (!rawFingerprint || typeof rawFingerprint !== 'string') {
      throw ApiError.unauthorized('Client certificate fingerprint header is required');
    }

    const fingerprint = rawFingerprint.trim().toLowerCase().replace(/[^a-f0-9]/g, '');
    if (fingerprint.length !== 64) {
      throw ApiError.unauthorized(
        'Invalid certificate fingerprint format: expected 64-character hex SHA-256'
      );
    }

    // 4. Query node by certificate fingerprint (Q2, Q55)
    const node = await Node.findOne({ certFingerprint: fingerprint });
    if (!node) {
      throw ApiError.unauthorized(
        'Certificate fingerprint is not associated with an enrolled edge node'
      );
    }

    // 5. Enforce administrative lifecycle status (ADR-020, Q60)
    if (node.lifecycleStatus === NodeLifecycleStatus.PENDING_ENROLLMENT) {
      throw ApiError.unauthorized('Edge node has not completed enrollment');
    }

    if (node.lifecycleStatus === NodeLifecycleStatus.SUSPENDED) {
      throw ApiError.forbidden('Edge node is administratively suspended');
    }

    if (node.lifecycleStatus === NodeLifecycleStatus.REVOKED) {
      throw ApiError.forbidden('Edge node is permanently revoked');
    }

    if (node.lifecycleStatus !== NodeLifecycleStatus.ACTIVE) {
      throw ApiError.forbidden('Edge node is not in active operational state');
    }

    // 6. Attach authenticated node context
    req.node = node;
    next();
  } catch (error) {
    next(error);
  }
};

/**
 * Helper to enforce that any candidate nodeId supplied in a payload or query param
 * strictly matches the authenticated certificate identity (Q2 Guardrail).
 */
export function assertNodeIdMatches(authenticatedNode: INode, candidateNodeId?: string): void {
  if (candidateNodeId && candidateNodeId.trim() !== authenticatedNode.nodeId) {
    throw ApiError.forbidden(
      'Client-supplied nodeId does not match authenticated certificate identity'
    );
  }
}

