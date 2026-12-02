import request from 'supertest';
import { createApp } from '../../src/app.js';
import { ApiError } from '../../src/utils/apiError.js';

describe('App Middleware & Error Handling (Integration)', () => {
  const app = createApp({
    checkMongoHealth: async () => ({
      status: 'up',
      connected: true,
      readyState: 1,
      supportsTransactions: false,
    }),
    checkRedisHealth: async () => ({
      status: 'up',
      connected: true,
    }),
    customRoutes: (testApp) => {
      testApp.get('/test/operational-error', () => {
        throw ApiError.badRequest('Invalid request payload parameters', { field: 'name' });
      });

      testApp.get('/test/internal-error', () => {
        const error = new Error('Database disk read failure with sensitive info: secret123');
        throw error;
      });
    },
  });

  describe('404 Not Found handling', () => {
    it('returns a standard JSON 404 response for unknown routes', async () => {
      const response = await request(app).get('/api/v1/non-existent-endpoint');

      expect(response.status).toBe(404);
      expect(response.body).toEqual({
        success: false,
        message: 'Route not found: GET /api/v1/non-existent-endpoint',
        requestId: expect.any(String),
      });
    });
  });

  describe('Operational error handling', () => {
    it('returns structured JSON for ApiError with status and details', async () => {
      const response = await request(app).get('/test/operational-error');

      expect(response.status).toBe(400);
      expect(response.body).toEqual({
        success: false,
        message: 'Invalid request payload parameters',
        requestId: expect.any(String),
        details: { field: 'name' },
      });
    });
  });

  describe('Internal (unexpected) error handling', () => {
    it('returns 500 without leaking stack traces or internal secrets in response', async () => {
      const response = await request(app).get('/test/internal-error');

      expect(response.status).toBe(500);
      expect(response.body.success).toBe(false);
      expect(response.body.requestId).toBeDefined();

      // Ensure internal stack traces and internal secrets are NEVER exposed in the response
      expect(response.body.stack).toBeUndefined();
      expect(JSON.stringify(response.body)).not.toContain('Database disk read failure');
      expect(JSON.stringify(response.body)).not.toContain('secret123');
    });
  });

  describe('Correlation ID / Request ID tracking', () => {
    it('generates an X-Request-Id header when none is provided in the request', async () => {
      const response = await request(app).get('/health/live');

      expect(response.status).toBe(200);
      expect(response.headers['x-request-id']).toBeDefined();
      expect(typeof response.headers['x-request-id']).toBe('string');
      expect(response.headers['x-request-id'].length).toBeGreaterThan(0);
    });

    it('reuses existing X-Request-Id header if provided in request', async () => {
      const clientReqId = 'custom-client-uuid-12345';
      const response = await request(app)
        .get('/health/live')
        .set('X-Request-Id', clientReqId);

      expect(response.status).toBe(200);
      expect(response.headers['x-request-id']).toBe(clientReqId);
    });
  });

  describe('Security and CORS headers', () => {
    it('includes Helmet security headers on responses', async () => {
      const response = await request(app).get('/health/live');

      expect(response.headers['x-dns-prefetch-control']).toBe('off');
      expect(response.headers['x-frame-options']).toBe('SAMEORIGIN');
      expect(response.headers['x-content-type-options']).toBe('nosniff');
    });

    it('includes CORS headers when requested with configured origin', async () => {
      const response = await request(app)
        .get('/health/live')
        .set('Origin', 'http://localhost:3000');

      expect(response.headers['access-control-allow-origin']).toBe('http://localhost:3000');
      expect(response.headers['access-control-allow-credentials']).toBe('true');
    });
  });
});
