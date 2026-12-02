import mongoose from 'mongoose';
import * as dbConfig from '../../src/configs/db.config.js';

describe('Database Configuration (db.config.ts)', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('reports down when mongoose is disconnected', async () => {
    jest.spyOn(dbConfig, 'getDBReadyState').mockReturnValue(0);

    const health = await dbConfig.checkDBHealth();
    expect(health.status).toBe('down');
    expect(health.connected).toBe(false);
    expect(health.supportsTransactions).toBe(false);
  });

  it('does NOT claim transactions are supported by standalone MongoDB servers', () => {
    jest.spyOn(dbConfig, 'getDBReadyState').mockReturnValue(1);

    const standaloneMockClient = {
      topology: {
        description: {
          type: 'Single',
        },
      },
    };

    const supported = dbConfig.isTransactionSupported(standaloneMockClient);
    expect(supported).toBe(false);
  });

  it('correctly recognizes transaction support for replica set topologies', () => {
    jest.spyOn(dbConfig, 'getDBReadyState').mockReturnValue(1);

    const replicaSetMockClient = {
      topology: {
        description: {
          type: 'ReplicaSetWithPrimary',
        },
      },
    };

    const supported = dbConfig.isTransactionSupported(replicaSetMockClient);
    expect(supported).toBe(true);
  });

  it('returns false for transactions if database is disconnected', () => {
    jest.spyOn(dbConfig, 'getDBReadyState').mockReturnValue(0);

    const replicaSetMockClient = {
      topology: {
        description: {
          type: 'ReplicaSetWithPrimary',
        },
      },
    };

    const supported = dbConfig.isTransactionSupported(replicaSetMockClient);
    expect(supported).toBe(false);
  });

  it('returns immediately without creating duplicate connections when already connected', async () => {
    jest.spyOn(dbConfig, 'getDBReadyState').mockReturnValue(1);
    const connectSpy = jest.spyOn(mongoose, 'connect');

    const result = await dbConfig.connectDB();
    expect(result).toBe(mongoose);
    expect(connectSpy).not.toHaveBeenCalled();
  });
});
