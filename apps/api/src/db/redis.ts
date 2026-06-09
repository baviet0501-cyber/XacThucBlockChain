import { Redis } from "ioredis";

export type RateStoreMode = "redis" | "memory";

export type RateStore = {
  mode: RateStoreMode;
  ping(): Promise<boolean>;
  increment(key: string, ttlSeconds: number): Promise<number>;
  setDenylist(key: string, ttlSeconds: number): Promise<void>;
  exists(key: string): Promise<boolean>;
};

export type RedisClient = Redis;

export const createRedisClient = (url: string) => {
  const redis = new Redis(url, {
    lazyConnect: true,
    maxRetriesPerRequest: 1,
    enableOfflineQueue: false,
    retryStrategy: () => null
  });

  redis.on("error", () => {
    // Health checks and safeRedis callers surface Redis availability without noisy ioredis events.
  });

  return redis;
};

export class RedisRateStore implements RateStore {
  readonly mode = "redis" as const;

  constructor(private readonly redis: RedisClient) {}

  private async connect() {
    if (this.redis.status === "ready") {
      return;
    }

    if (this.redis.status === "wait" || this.redis.status === "end") {
      await this.redis.connect();
    }
  }

  async ping(): Promise<boolean> {
    try {
      await this.connect();
      await this.redis.ping();
      return true;
    } catch {
      return false;
    }
  }

  async increment(key: string, ttlSeconds: number): Promise<number> {
    await this.connect();
    const count = await this.redis.incr(key);

    if (count === 1) {
      await this.redis.expire(key, ttlSeconds);
    }

    return count;
  }

  async setDenylist(key: string, ttlSeconds: number): Promise<void> {
    await this.connect();
    await this.redis.set(key, "1", "EX", ttlSeconds);
  }

  async exists(key: string): Promise<boolean> {
    await this.connect();
    return (await this.redis.exists(key)) === 1;
  }
}

type MemoryValue = {
  value: number | string;
  expiresAt: number;
};

export class MemoryRateStore implements RateStore {
  readonly mode = "memory" as const;
  private readonly values = new Map<string, MemoryValue>();

  async ping(): Promise<boolean> {
    return true;
  }

  async increment(key: string, ttlSeconds: number): Promise<number> {
    this.prune();
    const current = this.values.get(key);
    const nextValue = typeof current?.value === "number" ? current.value + 1 : 1;

    this.values.set(key, {
      value: nextValue,
      expiresAt: Date.now() + ttlSeconds * 1000
    });

    return nextValue;
  }

  async setDenylist(key: string, ttlSeconds: number): Promise<void> {
    this.prune();
    this.values.set(key, {
      value: "1",
      expiresAt: Date.now() + ttlSeconds * 1000
    });
  }

  async exists(key: string): Promise<boolean> {
    this.prune();
    return this.values.has(key);
  }

  private prune() {
    const now = Date.now();

    for (const [key, value] of this.values.entries()) {
      if (value.expiresAt <= now) {
        this.values.delete(key);
      }
    }
  }
}
