import fs from 'node:fs';
import path from 'node:path';
import axios from 'axios';
import {
  verifyCertificateChainAndPolicy,
  HttpPrivateCaClient,
  type ICaClient,
  getCaClient,
  setCaClient,
} from '../../src/services/ca.service.js';
import { ApiError } from '../../src/utils/apiError.js';

jest.mock('axios');
const mockedAxios = axios as jest.Mocked<typeof axios>;

describe('Certificate Authority Service & X.509 Verification (ca.service.ts)', () => {
  const fixturesDir = path.resolve(__dirname, '../fixtures/pki');
  const rootPem = fs.readFileSync(path.join(fixturesDir, 'root-ca.crt'), 'utf8');
  const validLeafPem = fs.readFileSync(path.join(fixturesDir, 'valid-node-sensor.crt'), 'utf8');
  const untrustedLeafPem = fs.readFileSync(path.join(fixturesDir, 'untrusted-node-sensor.crt'), 'utf8');
  const serverAuthLeafPem = fs.readFileSync(path.join(fixturesDir, 'serverauth-node-sensor.crt'), 'utf8');
  const expiredLeafPem = fs.readFileSync(path.join(fixturesDir, 'expired-node-sensor.crt'), 'utf8');
  const chainRootPem = fs.readFileSync(path.join(fixturesDir, 'chain-root-ca.crt'), 'utf8');
  const chainIntPem = fs.readFileSync(path.join(fixturesDir, 'chain-intermediate-ca.crt'), 'utf8');
  const chainLeafPem = fs.readFileSync(path.join(fixturesDir, 'chain-leaf.crt'), 'utf8');
  const chainUntrustedIntPem = fs.readFileSync(path.join(fixturesDir, 'chain-untrusted-intermediate.crt'), 'utf8');
  const chainInvalidCaPem = fs.readFileSync(path.join(fixturesDir, 'chain-invalid-ca.crt'), 'utf8');

  describe('verifyCertificateChainAndPolicy', () => {
    it('successfully validates an authentic leaf certificate signed by trusted Root CA', () => {
      const result = verifyCertificateChainAndPolicy({
        leafPem: validLeafPem,
        caChainPem: rootPem,
        expectedNodeId: 'edge-sensor-east-01',
      });

      expect(result.verified).toBe(true);
      expect(result.fingerprint).toMatch(/^[a-f0-9]{64}$/);
      expect(result.serialNumber).toBeDefined();
      expect(result.subject).toContain('CN=edge-sensor-east-01');
    });

    it('rejects an untrusted leaf certificate signed by a rogue CA', () => {
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: untrustedLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: untrustedLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('Certificate chain verification failed');
      }
    });

    it('rejects a leaf certificate with expired validity', () => {
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: expiredLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: expiredLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('Leaf certificate is not within its validity window');
      }
    });

    it('rejects a certificate when Subject Common Name does not match expected nodeId', () => {
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: validLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'attacker-spoofed-node-99',
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: validLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'attacker-spoofed-node-99',
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('Subject Common Name');
      }
    });

    it('rejects a certificate that specifies serverAuth without clientAuth', () => {
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: serverAuthLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: serverAuthLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('Certificate purpose violation');
      }
    });

    it('rejects when computed fingerprint does not match CA response fingerprint', () => {
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: validLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
          expectedFingerprint: 'f'.repeat(64), // Mismatched
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: validLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
          expectedFingerprint: 'f'.repeat(64),
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('Computed fingerprint');
      }
    });

    it('rejects when certificate serial does not match CA response serial', () => {
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: validLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
          expectedSerial: '9999999999', // Mismatched
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: validLeafPem,
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
          expectedSerial: '9999999999',
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('Certificate serial');
      }
    });

    it('rejects malformed PEM data gracefully', () => {
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: 'NOT_A_VALID_PEM',
          caChainPem: rootPem,
          expectedNodeId: 'edge-sensor-east-01',
        })
      ).toThrow(ApiError);
    });

    it('successfully validates a full multi-tier certificate chain (leaf -> intermediate -> root)', () => {
      const fullCaChainPem = `${chainIntPem}\n${chainRootPem}`;
      const result = verifyCertificateChainAndPolicy({
        leafPem: chainLeafPem,
        caChainPem: fullCaChainPem,
        expectedNodeId: 'edge-sensor-intermediate-01',
      });

      expect(result.verified).toBe(true);
      expect(result.fingerprint).toMatch(/^[a-f0-9]{64}$/);
      expect(result.subject).toContain('CN=edge-sensor-intermediate-01');
    });

    it('rejects a chain with an untrusted intermediate signed by a rogue root', () => {
      const untrustedChainPem = `${chainUntrustedIntPem}\n${chainRootPem}`;
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: chainLeafPem,
          caChainPem: untrustedChainPem,
          expectedNodeId: 'edge-sensor-intermediate-01',
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: chainLeafPem,
          caChainPem: untrustedChainPem,
          expectedNodeId: 'edge-sensor-intermediate-01',
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('was not signed by CA public key');
      }
    });

    it('rejects a chain when an intermediate certificate has a tampered signature', () => {
      // Tamper with the intermediate certificate signature by corrupting a character in base64
      const lines = chainIntPem.trim().split(/\r?\n/);
      const midLine = Math.floor(lines.length / 2);
      const chars = lines[midLine].split('');
      chars[5] = chars[5] === 'A' ? 'B' : 'A';
      lines[midLine] = chars.join('');
      const tamperedIntPem = lines.join('\n');
      const tamperedChainPem = `${tamperedIntPem}\n${chainRootPem}`;

      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: chainLeafPem,
          caChainPem: tamperedChainPem,
          expectedNodeId: 'edge-sensor-intermediate-01',
        })
      ).toThrow(ApiError);
    });

    it('rejects a chain when an intermediate CA violates basic constraints (CA:FALSE)', () => {
      const invalidCaChainPem = `${chainInvalidCaPem}\n${chainRootPem}`;
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: chainLeafPem,
          caChainPem: invalidCaChainPem,
          expectedNodeId: 'edge-sensor-intermediate-01',
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: chainLeafPem,
          caChainPem: invalidCaChainPem,
          expectedNodeId: 'edge-sensor-intermediate-01',
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('CA:FALSE basic constraint');
      }
    });

    it('rejects a reordered or broken certificate chain where issuer and subject do not link', () => {
      // Reordered: Root CA placed before Intermediate CA in the chain bundle
      const reorderedChainPem = `${chainRootPem}\n${chainIntPem}`;
      expect(() =>
        verifyCertificateChainAndPolicy({
          leafPem: chainLeafPem,
          caChainPem: reorderedChainPem,
          expectedNodeId: 'edge-sensor-intermediate-01',
        })
      ).toThrow(ApiError);

      try {
        verifyCertificateChainAndPolicy({
          leafPem: chainLeafPem,
          caChainPem: reorderedChainPem,
          expectedNodeId: 'edge-sensor-intermediate-01',
        });
      } catch (err: any) {
        expect(err.statusCode).toBe(502);
        expect(err.message).toContain('Issuer mismatch');
      }
    });
  });

  describe('HttpPrivateCaClient', () => {
    let caClient: HttpPrivateCaClient;
    const mockAxiosInstance = {
      post: jest.fn(),
      get: jest.fn(),
    };

    beforeEach(() => {
      jest.clearAllMocks();
      mockedAxios.create.mockReturnValue(mockAxiosInstance as any);
      caClient = new HttpPrivateCaClient('http://localhost:8080', 'secret-key', 5000);
    });

    it('issueCertificate returns formatted result on successful CA response', async () => {
      mockAxiosInstance.post.mockResolvedValueOnce({
        data: {
          data: {
            certificate: validLeafPem,
            caChain: rootPem,
            serialNumber: '02',
            fingerprintSha256: 'ab:cd:ef:01',
            expiresAt: '2027-01-01T00:00:00Z',
          },
        },
      });

      const res = await caClient.issueCertificate({
        nodeId: 'edge-sensor-east-01',
        csr: 'dummy-csr',
        idempotencyKey: 'idem-123',
      });

      expect(res.serialNumber).toBe('02');
      expect(res.fingerprintSha256).toBe('abcdef01');
      expect(mockAxiosInstance.post).toHaveBeenCalledWith(
        '/ca/v1/certificates/issue',
        expect.objectContaining({ nodeId: 'edge-sensor-east-01' }),
        expect.objectContaining({ headers: { 'X-Idempotency-Key': 'idem-123' } })
      );
    });

    it('getCertificateByIdempotencyKey returns null on 404 response', async () => {
      const error: any = new Error('Not found');
      error.isAxiosError = true;
      error.response = { status: 404 };
      mockAxiosInstance.get.mockRejectedValueOnce(error);

      const res = await caClient.getCertificateByIdempotencyKey('idem-unknown');
      expect(res).toBeNull();
    });

    it('maps network disconnect or timeout to 503 Service Unavailable', async () => {
      const error: any = new Error('connect ECONNREFUSED');
      error.isAxiosError = true;
      error.response = undefined;
      mockAxiosInstance.post.mockRejectedValueOnce(error);

      await expect(
        caClient.issueCertificate({
          nodeId: 'edge-sensor-east-01',
          csr: 'dummy-csr',
          idempotencyKey: 'idem-123',
        })
      ).rejects.toThrow(ApiError);
    });

    it('allows registering and retrieving a custom ICaClient via setCaClient', () => {
      const mockCustomClient: ICaClient = {
        issueCertificate: jest.fn(),
        getCertificateByIdempotencyKey: jest.fn(),
        revokeCertificate: jest.fn(),
      };

      setCaClient(mockCustomClient);
      expect(getCaClient()).toBe(mockCustomClient);

      // Restore default
      setCaClient(new HttpPrivateCaClient());
    });
  });
});

