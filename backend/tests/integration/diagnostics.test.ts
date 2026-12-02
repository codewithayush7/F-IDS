import request from 'supertest';
import { createApp } from '../../src/app.js';
import { getEnv } from '../../src/configs/env.config.js';

describe('Diagnostic Peer Endpoint (GET /__diagnostics/peer)', () => {
  const baseEnv = getEnv();

  describe('When NODE_ENV === "development"', () => {
    const devApp = createApp({
      envConfig: {
        ...baseEnv,
        NODE_ENV: 'development',
      },
    });

    it('returns HTTP 200 with socket remoteAddress, ip, protocol, and hostname', async () => {
      const response = await request(devApp)
        .get('/__diagnostics/peer')
        .set('Host', 'dev.fids.internal');

      expect(response.status).toBe(200);
      expect(response.body).toHaveProperty('remoteAddress');
      expect(response.body).toHaveProperty('ip');
      expect(response.body).toHaveProperty('protocol');
      expect(response.body).toHaveProperty('hostname');

      expect(typeof response.body.remoteAddress).toBe('string');
      expect(typeof response.body.ip).toBe('string');
      expect(response.body.protocol).toBe('http');
      expect(response.body.hostname).toBe('dev.fids.internal');
    });

    it('does not expose environment variables, secrets, headers, tokens, or request bodies', async () => {
      const response = await request(devApp)
        .get('/__diagnostics/peer')
        .set('Authorization', 'Bearer secret-jwt-token')
        .set('X-Custom-Secret', 'super-secret-key')
        .send({ secretPayload: 'sensitive-body-content' });

      expect(response.status).toBe(200);

      const keys = Object.keys(response.body);
      expect(keys.sort()).toEqual(['hostname', 'ip', 'protocol', 'remoteAddress']);

      const responseString = JSON.stringify(response.body);
      expect(responseString).not.toContain('secret-jwt-token');
      expect(responseString).not.toContain('super-secret-key');
      expect(responseString).not.toContain('sensitive-body-content');
      expect(responseString).not.toContain(baseEnv.JWT_SECRET);
      expect(responseString).not.toContain(baseEnv.MONGO_URI);
    });
  });

  describe('When NODE_ENV !== "development"', () => {
    it('returns 404 Not Found when NODE_ENV === "production"', async () => {
      const prodApp = createApp({
        envConfig: {
          ...baseEnv,
          NODE_ENV: 'production',
        },
      });

      const response = await request(prodApp).get('/__diagnostics/peer');
      expect(response.status).toBe(404);
      expect(response.body).toEqual({
        success: false,
        message: 'Route not found: GET /__diagnostics/peer',
        requestId: expect.any(String),
      });
    });

    it('returns 404 Not Found when NODE_ENV === "test"', async () => {
      const testApp = createApp({
        envConfig: {
          ...baseEnv,
          NODE_ENV: 'test',
        },
      });

      const response = await request(testApp).get('/__diagnostics/peer');
      expect(response.status).toBe(404);
      expect(response.body).toEqual({
        success: false,
        message: 'Route not found: GET /__diagnostics/peer',
        requestId: expect.any(String),
      });
    });
  });
});

