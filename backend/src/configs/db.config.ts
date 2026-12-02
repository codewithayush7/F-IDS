import mongoose from 'mongoose';
import { getEnv } from './env.config.js';
import { logger } from '../utils/logger.js';

export interface DBHealth {
  status: 'up' | 'down';
  connected: boolean;
  readyState: number;
  supportsTransactions: boolean;
  pingMs?: number;
  error?: string;
}

let connectingPromise: Promise<typeof mongoose> | null = null;

// Attach connection event listeners
mongoose.connection.on('connected', () => {
  logger.info('MongoDB connection established');
});

mongoose.connection.on('error', (err) => {
  logger.error('MongoDB connection error', { error: err.message });
});

mongoose.connection.on('disconnected', () => {
  logger.warn('MongoDB connection lost/disconnected');
});

export const getDBReadyState = (): number => mongoose.connection.readyState;

let cachedTransactionSupport: boolean | null = null;
let transactionSupportOverride: boolean | null = null;

export const setTransactionSupportOverride = (val: boolean | null): void => {
  transactionSupportOverride = val;
};

export const resetTransactionSupportCache = (): void => {
  cachedTransactionSupport = null;
  transactionSupportOverride = null;
};

export const isTransactionSupported = (client?: unknown): boolean => {
  if (transactionSupportOverride !== null) {
    return transactionSupportOverride;
  }

  if (getDBReadyState() !== 1) {
    return false;
  }

  try {
    const targetClient = (client || mongoose.connection.getClient()) as
      | { topology?: { description?: { type?: string } } }
      | undefined;

    // In MongoDB driver v6+, topology description identifies the cluster topology type
    // Standalone instances have type 'Single', which do NOT support transactions
    const topologyType = targetClient?.topology?.description?.type;

    if (topologyType === 'ReplicaSetWithPrimary' || topologyType === 'Sharded') {
      return true;
    }
  } catch {
    return false;
  }

  return false;
};

/**
 * Actively probes transaction capability against the live configured database
 * by executing a minimal session transaction lifecycle. Results are cached
 * to prevent high-latency session probes on subsequent calls.
 */
export const probeTransactionSupport = async (forceRefresh = false): Promise<boolean> => {
  if (transactionSupportOverride !== null) {
    return transactionSupportOverride;
  }

  if (getDBReadyState() !== 1) {
    return false;
  }

  if (!forceRefresh && cachedTransactionSupport !== null) {
    return cachedTransactionSupport;
  }

  let session: mongoose.mongo.ClientSession | null = null;
  try {
    session = await mongoose.startSession();
    session.startTransaction();
    await session.abortTransaction();
    cachedTransactionSupport = true;
  } catch {
    cachedTransactionSupport = false;
  } finally {
    if (session) {
      try {
        await session.endSession();
      } catch {
        // Ignore session end cleanup errors
      }
    }
  }

  return cachedTransactionSupport;
};

export const connectDB = async (customUri?: string): Promise<typeof mongoose> => {
  // If already connected, return existing connection
  if (getDBReadyState() === 1) {
    return mongoose;
  }

  // If connection is in progress, reuse the existing promise
  if (connectingPromise) {
    return connectingPromise;
  }

  const uri = customUri || getEnv().MONGO_URI;

  connectingPromise = mongoose
    .connect(uri, {
      serverSelectionTimeoutMS: 5000,
      connectTimeoutMS: 5000,
      autoIndex: process.env.NODE_ENV !== 'production',
    })
    .then((m) => {
      connectingPromise = null;
      return m;
    })
    .catch((err) => {
      connectingPromise = null;
      logger.error('Failed to connect to MongoDB', { error: err.message });
      throw err;
    });

  return connectingPromise;
};

export const disconnectDB = async (): Promise<void> => {
  resetTransactionSupportCache();
  if (getDBReadyState() !== 0) {
    await mongoose.disconnect();
    logger.info('MongoDB disconnected cleanly');
  }
};

export const checkDBHealth = async (overrideState?: number): Promise<DBHealth> => {
  const readyState = overrideState ?? getDBReadyState();

  if (readyState !== 1) {
    return {
      status: 'down',
      connected: false,
      readyState,
      supportsTransactions: false,
    };
  }

  try {
    const start = Date.now();
    await mongoose.connection.db?.admin().ping();
    const pingMs = Date.now() - start;
    const supportsTransactions = await probeTransactionSupport();

    return {
      status: 'up',
      connected: true,
      readyState: 1,
      supportsTransactions,
      pingMs,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Ping failed';
    return {
      status: 'down',
      connected: false,
      readyState,
      supportsTransactions: false,
      error: message,
    };
  }
};
