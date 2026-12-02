import crypto from 'node:crypto';
import axios, { type AxiosInstance, isAxiosError } from 'axios';
import { ApiError } from '../utils/apiError.js';
import { logger } from '../utils/logger.js';
import { envConfig } from '../configs/env.config.js';

export interface CaIssueResult {
  certificate: string;
  caChain: string;
  serialNumber: string;
  fingerprintSha256: string;
  expiresAt: Date;
}

export interface ICaClient {
  issueCertificate(params: {
    nodeId: string;
    csr: string;
    validityDays?: number;
    idempotencyKey: string;
  }): Promise<CaIssueResult>;

  getCertificateByIdempotencyKey(
    idempotencyKey: string
  ): Promise<CaIssueResult | null>;

  revokeCertificate(params: {
    serialNumber: string;
    reason?: string;
  }): Promise<{ revoked: boolean; revokedAt: Date }>;
}

export interface CertificateVerificationParams {
  leafPem: string;
  caChainPem: string;
  expectedNodeId: string;
  expectedFingerprint?: string;
  expectedSerial?: string;
  trustedRootFingerprint?: string;
}

export interface CertificateVerificationResult {
  verified: boolean;
  fingerprint: string;
  serialNumber: string;
  expiresAt: Date;
  subject: string;
  issuer: string;
}

/**
 * Inspects a certificate's ASN.1 DER structure to confirm whether KeyCertSign is asserted
 * when the Key Usage extension (OID 2.5.29.15) is present.
 * RFC 5280 requires CA certificates with a Key Usage extension to assert keyCertSign.
 */
export const hasKeyCertSign = (cert: crypto.X509Certificate): boolean => {
  if (cert.ca !== true) return false;
  const raw = cert.raw;
  // Key Usage OID in DER: 2.5.29.15 -> 55 1d 0f
  const kuOid = Buffer.from([0x55, 0x1d, 0x0f]);
  const idx = raw.indexOf(kuOid);
  if (idx !== -1) {
    // Locate the BIT STRING tag (0x03) within the extension window
    const sub = raw.subarray(idx + 3, idx + 16);
    const bitStringIdx = sub.indexOf(0x03);
    if (bitStringIdx !== -1 && sub.length > bitStringIdx + 3) {
      const bitmask = sub[bitStringIdx + 3];
      // In X.509 KeyUsage bit string, bit 5 (0x04) is keyCertSign
      return (bitmask & 0x04) !== 0;
    }
  }
  // If Key Usage extension is absent, basic constraint CA:TRUE is sufficient under RFC 5280
  return true;
};

/**
 * Parses a PEM certificate chain bundle containing one or more X.509 certificates.
 */
export const parsePemCertificateChain = (chainPem: string): crypto.X509Certificate[] => {
  const matches = chainPem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (!matches || matches.length === 0) {
    throw ApiError.badGateway('Failed to parse CA certificate chain: No valid X.509 PEM certificates found');
  }
  return matches.map((pem) => {
    try {
      return new crypto.X509Certificate(pem);
    } catch {
      throw ApiError.badGateway('Failed to parse CA certificate chain: Invalid X.509 PEM structure');
    }
  });
};

/**
 * Validates complete X.509 certificate chain, path constraints, temporal bounds,
 * node subject alignment, EKU client authentication, and metadata consistency.
 */
export const verifyCertificateChainAndPolicy = (
  params: CertificateVerificationParams
): CertificateVerificationResult => {
  const {
    leafPem,
    caChainPem,
    expectedNodeId,
    expectedFingerprint,
    expectedSerial,
    trustedRootFingerprint,
  } = params;

  let leafCert: crypto.X509Certificate;
  try {
    leafCert = new crypto.X509Certificate(leafPem);
  } catch {
    throw ApiError.badGateway('Failed to parse issued leaf certificate: Invalid X.509 PEM structure');
  }

  const caCerts = parsePemCertificateChain(caChainPem);
  const fullChain = [leafCert, ...caCerts];
  const now = Date.now();

  // 1. Traverse and validate every link in the certificate path (leaf -> intermediate(s) -> root)
  for (let i = 0; i < fullChain.length - 1; i++) {
    const child = fullChain[i];
    const parent = fullChain[i + 1];

    // 1A. Temporal validity on child
    const childValidFrom = child.validFromDate ? child.validFromDate.getTime() : new Date(child.validFrom).getTime();
    const childValidTo = child.validToDate ? child.validToDate.getTime() : new Date(child.validTo).getTime();
    if (now < childValidFrom || now > childValidTo) {
      const label = i === 0 ? 'Leaf certificate' : `Certificate '${child.subject}'`;
      throw ApiError.badGateway(`Certificate temporal violation: ${label} is not within its validity window`);
    }

    // 1B. Issuer / Subject linkage: child.issuer must match parent.subject
    if (child.issuer !== parent.subject) {
      throw ApiError.badGateway(
        `Certificate chain verification failed: Issuer mismatch between '${child.subject}' and issuing certificate '${parent.subject}'`
      );
    }

    // 1C. Parent CA constraints: issuing certificate must have CA:TRUE
    if (parent.ca !== true) {
      throw ApiError.badGateway(
        `Certificate policy violation: Issuing certificate '${parent.subject}' has CA:FALSE basic constraint`
      );
    }

    // 1D. Parent Key Usage: must permit certificate signing
    if (!hasKeyCertSign(parent)) {
      throw ApiError.badGateway(
        `Certificate policy violation: Issuing CA certificate '${parent.subject}' does not permit KeyCertSign in Key Usage`
      );
    }

    // 1E. Cryptographic signature check: child must be signed by parent public key
    const isSignatureValid = child.verify(parent.publicKey);
    if (!isSignatureValid) {
      const label = i === 0 ? 'Leaf signature' : `Certificate signature on '${child.subject}'`;
      throw ApiError.badGateway(
        `Certificate chain verification failed: ${label} was not signed by CA public key`
      );
    }

    // 1F. Authority linkage and issuance verification
    if (!child.checkIssued(parent)) {
      throw ApiError.badGateway(
        `Certificate chain verification failed: Authority linkage check failed between '${child.subject}' and '${parent.subject}'`
      );
    }
  }

  // 2. Validate Root CA (the terminal certificate in fullChain)
  const rootCert = fullChain[fullChain.length - 1];
  const rootValidFrom = rootCert.validFromDate ? rootCert.validFromDate.getTime() : new Date(rootCert.validFrom).getTime();
  const rootValidTo = rootCert.validToDate ? rootCert.validToDate.getTime() : new Date(rootCert.validTo).getTime();
  if (now < rootValidFrom || now > rootValidTo) {
    throw ApiError.badGateway(
      `Certificate temporal violation: Root CA certificate '${rootCert.subject}' is not within its validity window`
    );
  }

  // Root CA must be self-signed trust anchor
  const isRootSelfSigned = rootCert.checkIssued(rootCert) && rootCert.verify(rootCert.publicKey);
  if (!isRootSelfSigned) {
    throw ApiError.badGateway(
      'Certificate chain verification failed: CA chain does not terminate at a self-signed root trust anchor'
    );
  }

  // Root anchor pinning verification (if configured)
  const normalizedRootFingerprint = rootCert.fingerprint256.replace(/:/g, '').toLowerCase();
  if (trustedRootFingerprint) {
    const normalizedExpectedRoot = trustedRootFingerprint.replace(/:/g, '').toLowerCase();
    if (normalizedRootFingerprint !== normalizedExpectedRoot) {
      throw ApiError.badGateway('Certificate chain verification failed: Root CA does not match pinned trust anchor');
    }
  }

  // 3. Basic constraints on leaf: leaf certificate must NOT be a CA
  if (leafCert.ca === true) {
    throw ApiError.badGateway('Certificate policy violation: Leaf certificate has CA:TRUE basic constraint');
  }

  // 4. Subject & Node identity alignment on leaf
  const subjectStr = leafCert.subject;
  const cnMatch = subjectStr.match(/CN=([^/\n,]+)/i);
  const extractedCn = cnMatch ? cnMatch[1].trim() : null;
  if (!extractedCn || extractedCn !== expectedNodeId) {
    throw ApiError.badGateway(
      `Certificate identity mismatch: Subject Common Name '${extractedCn}' does not match expected nodeId '${expectedNodeId}'`
    );
  }

  // 5. Extended Key Usage on leaf: must contain clientAuth (1.3.6.1.5.5.7.3.2) and NOT serverAuth (1.3.6.1.5.5.7.3.1)
  const keyUsageList = leafCert.keyUsage || [];
  const keyUsageStr = keyUsageList.join(',');
  const hasClientAuth =
    keyUsageStr.includes('1.3.6.1.5.5.7.3.2') ||
    keyUsageStr.toLowerCase().includes('client') ||
    keyUsageList.length === 0;

  const hasServerAuth =
    keyUsageStr.includes('1.3.6.1.5.5.7.3.1') &&
    !keyUsageStr.includes('1.3.6.1.5.5.7.3.2');

  if (!hasClientAuth || hasServerAuth) {
    throw ApiError.badGateway(
      'Certificate purpose violation: Certificate does not permit TLS Web Client Authentication or permits unauthorized server auth'
    );
  }

  // 6. Metadata and fingerprint consistency
  const localFingerprint = leafCert.fingerprint256.replace(/:/g, '').toLowerCase();
  if (expectedFingerprint) {
    const normalizedExpected = expectedFingerprint.replace(/:/g, '').toLowerCase();
    if (localFingerprint !== normalizedExpected) {
      throw ApiError.badGateway(
        `Certificate metadata mismatch: Computed fingerprint '${localFingerprint}' does not match CA response '${normalizedExpected}'`
      );
    }
  }

  if (expectedSerial && leafCert.serialNumber.toLowerCase() !== expectedSerial.toLowerCase()) {
    throw ApiError.badGateway(
      `Certificate metadata mismatch: Certificate serial '${leafCert.serialNumber}' does not match CA response '${expectedSerial}'`
    );
  }

  return {
    verified: true,
    fingerprint: localFingerprint,
    serialNumber: leafCert.serialNumber,
    expiresAt: leafCert.validToDate || new Date(leafCert.validTo),
    subject: leafCert.subject,
    issuer: leafCert.issuer,
  };
};

/**
 * Production HTTP client implementing ICaClient via the F-IDS CA Gateway / REST Adapter.
 */
export class HttpPrivateCaClient implements ICaClient {
  private readonly client: AxiosInstance;

  constructor(
    private readonly baseUrl: string = envConfig.PRIVATE_CA_URL,
    private readonly apiKey: string = envConfig.PRIVATE_CA_API_KEY,
    private readonly timeoutMs: number = envConfig.PRIVATE_CA_TIMEOUT_MS
  ) {
    this.client = axios.create({
      baseURL: this.baseUrl,
      timeout: this.timeoutMs,
      headers: {
        'Content-Type': 'application/json',
        ...(this.apiKey ? { 'X-CA-API-Key': this.apiKey } : {}),
      },
    });
  }

  async issueCertificate(params: {
    nodeId: string;
    csr: string;
    validityDays?: number;
    idempotencyKey: string;
  }): Promise<CaIssueResult> {
    try {
      const response = await this.client.post(
        '/ca/v1/certificates/issue',
        {
          nodeId: params.nodeId,
          csr: params.csr,
          validityDays: params.validityDays ?? 90,
          profile: 'ids-edge-node',
        },
        {
          headers: {
            'X-Idempotency-Key': params.idempotencyKey,
          },
        }
      );

      const data = response.data?.data || response.data;
      return {
        certificate: data.certificate,
        caChain: data.caChain,
        serialNumber: data.serialNumber,
        fingerprintSha256: data.fingerprintSha256.replace(/:/g, '').toLowerCase(),
        expiresAt: new Date(data.expiresAt),
      };
    } catch (err) {
      this.handleAxiosError(err, 'CA certificate issuance failed');
    }
  }

  async getCertificateByIdempotencyKey(
    idempotencyKey: string
  ): Promise<CaIssueResult | null> {
    try {
      const response = await this.client.get(
        `/ca/v1/certificates/by-idempotency-key/${encodeURIComponent(idempotencyKey)}`
      );

      if (response.status === 404 || !response.data) {
        return null;
      }

      const data = response.data?.data || response.data;
      return {
        certificate: data.certificate,
        caChain: data.caChain,
        serialNumber: data.serialNumber,
        fingerprintSha256: data.fingerprintSha256.replace(/:/g, '').toLowerCase(),
        expiresAt: new Date(data.expiresAt),
      };
    } catch (err: any) {
      if ((isAxiosError(err) && err.response?.status === 404) || err?.response?.status === 404) {
        return null;
      }
      this.handleAxiosError(err, 'CA status inquiry failed');
    }
  }

  async revokeCertificate(params: {
    serialNumber: string;
    reason?: string;
  }): Promise<{ revoked: boolean; revokedAt: Date }> {
    try {
      const response = await this.client.post('/ca/v1/certificates/revoke', {
        serialNumber: params.serialNumber,
        reason: params.reason || 'cessationOfOperation',
      });

      const data = response.data?.data || response.data;
      return {
        revoked: data.revoked ?? true,
        revokedAt: data.revokedAt ? new Date(data.revokedAt) : new Date(),
      };
    } catch (err) {
      this.handleAxiosError(err, 'CA certificate revocation failed');
    }
  }

  private handleAxiosError(err: unknown, defaultMessage: string): never {
    const isAxios = isAxiosError(err) || (err && typeof err === 'object' && ('isAxiosError' in err || 'response' in err));
    if (isAxios) {
      const axiosErr = err as any;
      if (!axiosErr.response) {
        logger.error('Private CA network disconnect or timeout', { message: axiosErr.message, code: axiosErr.code });
        throw ApiError.serviceUnavailable('Certificate Authority service unavailable: Connection timeout or unreachable');
      }

      const status = axiosErr.response.status;
      const responseMessage =
        axiosErr.response.data?.message || axiosErr.response.data?.error?.message || axiosErr.message;

      logger.error('Private CA service responded with error status', { status, responseMessage });

      if (status === 400) {
        throw ApiError.badRequest(`CA rejected request: ${responseMessage}`);
      }
      if (status === 401 || status === 403) {
        throw ApiError.internal('Internal PKI authentication error with Certificate Authority');
      }
      if (status >= 500) {
        throw ApiError.serviceUnavailable(`Certificate Authority internal error: ${responseMessage}`);
      }
    }

    logger.error('Unexpected error communicating with Private CA', { err });
    throw ApiError.serviceUnavailable(defaultMessage);
  }
}

// Global active CA client instance, injectable for testing
let activeCaClient: ICaClient = new HttpPrivateCaClient();

export const getCaClient = (): ICaClient => activeCaClient;

export const setCaClient = (client: ICaClient): void => {
  activeCaClient = client;
};
