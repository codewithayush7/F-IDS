import {
  sweepExpiredHeartbeats,
  startHeartbeatWatchdog,
  WATCHDOG_LOCK_KEY,
  WATCHDOG_LOCK_TTL_SEC,
} from '../../src/modules/node/heartbeatWatchdog.service.js';
import { Node } from '../../src/modules/node/node.model.js';
import {
  NodeLifecycleStatus,
  NodeConnectivityStatus,
} from '../../src/modules/node/node.types.js';

jest.mock('../../src/modules/node/node.model.js');
const mockedNode = Node as jest.Mocked<typeof Node>;

describe('Heartbeat Watchdog Service (Unit: heartbeatWatchdog.service.ts)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  describe('sweepExpiredHeartbeats database sweep logic', () => {
    it('queries active non-offline nodes exceeding timeout and transitions to OFFLINE', async () => {
      mockedNode.updateMany.mockResolvedValueOnce({
        acknowledged: true,
        matchedCount: 2,
        modifiedCount: 2,
        upsertedCount: 0,
        upsertedId: null,
      });

      const result = await sweepExpiredHeartbeats({ timeoutMs: 60000 });

      expect(result.executed).toBe(true);
      expect(result.nodesMarkedOffline).toBe(2);
      expect(mockedNode.updateMany).toHaveBeenCalledTimes(1);

      const filterClause = mockedNode.updateMany.mock.calls[0][0] as any;
      expect(filterClause.lifecycleStatus).toBe(NodeLifecycleStatus.ACTIVE);
      expect(filterClause.connectivityStatus).toEqual({ $ne: NodeConnectivityStatus.OFFLINE });
      expect(filterClause.$or).toBeDefined();

      const updateClause = mockedNode.updateMany.mock.calls[0][1] as any;
      expect(updateClause.$set.connectivityStatus).toBe(NodeConnectivityStatus.OFFLINE);
      expect(updateClause.$set.lifecycleStatus).toBeUndefined(); // Invariant: lifecycleStatus is preserved
    });

    it('returns nodesMarkedOffline: 0 when all active nodes are healthy or already offline', async () => {
      mockedNode.updateMany.mockResolvedValueOnce({
        acknowledged: true,
        matchedCount: 0,
        modifiedCount: 0,
        upsertedCount: 0,
        upsertedId: null,
      });

      const result = await sweepExpiredHeartbeats();

      expect(result.executed).toBe(true);
      expect(result.nodesMarkedOffline).toBe(0);
    });
  });

  describe('Redis coordination and failure behavior', () => {
    it('executes sweep when Redis lock is successfully acquired', async () => {
      const mockRedis = {
        status: 'ready',
        set: jest.fn().mockResolvedValue('OK'),
      } as any;

      mockedNode.updateMany.mockResolvedValueOnce({
        acknowledged: true,
        matchedCount: 1,
        modifiedCount: 1,
        upsertedCount: 0,
        upsertedId: null,
      });

      const result = await sweepExpiredHeartbeats({
        redisClient: mockRedis,
        instanceId: 'worker-instance-01',
      });

      expect(mockRedis.set).toHaveBeenCalledWith(
        WATCHDOG_LOCK_KEY,
        'worker-instance-01',
        'EX',
        WATCHDOG_LOCK_TTL_SEC,
        'NX'
      );
      expect(result.executed).toBe(true);
      expect(result.nodesMarkedOffline).toBe(1);
      expect(mockedNode.updateMany).toHaveBeenCalledTimes(1);
    });

    it('skips sweep when Redis lock is held by another instance (SET NX returns null)', async () => {
      const mockRedis = {
        status: 'ready',
        set: jest.fn().mockResolvedValue(null), // Lock not acquired
      } as any;

      const result = await sweepExpiredHeartbeats({
        redisClient: mockRedis,
        instanceId: 'worker-instance-02',
      });

      expect(result.executed).toBe(false);
      expect(result.skippedReason).toBe('LOCK_HELD');
      expect(result.nodesMarkedOffline).toBe(0);
      expect(mockedNode.updateMany).not.toHaveBeenCalled();
    });

    it('refuses uncoordinated sweep when Redis is disconnected and standalone fallback is disabled', async () => {
      const mockRedis = {
        status: 'end', // Disconnected
        set: jest.fn(),
      } as any;

      const result = await sweepExpiredHeartbeats({
        redisClient: mockRedis,
        allowStandaloneFallback: false,
      });

      expect(result.executed).toBe(false);
      expect(result.skippedReason).toBe('REDIS_UNAVAILABLE');
      expect(result.nodesMarkedOffline).toBe(0);
      expect(mockRedis.set).not.toHaveBeenCalled();
      expect(mockedNode.updateMany).not.toHaveBeenCalled();
    });

    it('proceeds with sweep when Redis is disconnected if standalone fallback is explicitly enabled', async () => {
      const mockRedis = {
        status: 'end',
        set: jest.fn(),
      } as any;

      mockedNode.updateMany.mockResolvedValueOnce({
        acknowledged: true,
        matchedCount: 3,
        modifiedCount: 3,
        upsertedCount: 0,
        upsertedId: null,
      });

      const result = await sweepExpiredHeartbeats({
        redisClient: mockRedis,
        allowStandaloneFallback: true,
      });

      expect(result.executed).toBe(true);
      expect(result.nodesMarkedOffline).toBe(3);
      expect(mockedNode.updateMany).toHaveBeenCalledTimes(1);
    });
  });

  describe('startHeartbeatWatchdog timer control', () => {
    it('initializes timer and returns working controller with stop capability', () => {
      jest.useFakeTimers();

      const controller = startHeartbeatWatchdog({ intervalMs: 5000 });
      expect(controller.isRunning()).toBe(true);

      controller.stop();
      expect(controller.isRunning()).toBe(false);

      jest.useRealTimers();
    });
  });
});

