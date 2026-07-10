import Redis from "ioredis";
import { config } from "./config.js";

interface Store {
  get(key: string): Promise<string | null>;
  take(key: string): Promise<string | null>;
  set(key: string, value: string, ttlMs?: number): Promise<void>;
  compareAndSet(key: string, expected: string, value: string, ttlMs?: number): Promise<boolean>;
  del(key: string): Promise<void>;
  incr(key: string): Promise<number>;
  expire(key: string, ttlMs: number): Promise<void>;
  sadd(key: string, member: string): Promise<void>;
  srem(key: string, member: string): Promise<void>;
  smembers(key: string): Promise<string[]>;
}

class RedisStore implements Store {
  private redis: Redis;

  constructor(url: string) {
    this.redis = new Redis(url);
  }

  async get(key: string): Promise<string | null> {
    return this.redis.get(key);
  }

  async take(key: string): Promise<string | null> {
    return this.redis.getdel(key);
  }

  async set(key: string, value: string, ttlMs?: number): Promise<void> {
    if (ttlMs) {
      await this.redis.set(key, value, "PX", ttlMs);
    } else {
      await this.redis.set(key, value);
    }
  }

  async compareAndSet(key: string, expected: string, value: string, ttlMs?: number): Promise<boolean> {
    const result = await this.redis.eval(
      "if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3]); return 1 else return 0 end",
      1,
      key,
      expected,
      value,
      String(ttlMs ?? 600_000)
    );
    return result === 1;
  }

  async del(key: string): Promise<void> {
    await this.redis.del(key);
  }

  async incr(key: string): Promise<number> {
    return this.redis.incr(key);
  }

  async expire(key: string, ttlMs: number): Promise<void> {
    await this.redis.pexpire(key, ttlMs);
  }

  async sadd(key: string, member: string): Promise<void> {
    await this.redis.sadd(key, member);
  }

  async srem(key: string, member: string): Promise<void> {
    await this.redis.srem(key, member);
  }

  async smembers(key: string): Promise<string[]> {
    return this.redis.smembers(key);
  }
}

class MemoryStore implements Store {
  private data = new Map<string, { value: string; expiresAt: number | null }>();

  private isExpired(key: string): boolean {
    const entry = this.data.get(key);
    if (!entry || entry.expiresAt === null) return false;
    return Date.now() >= entry.expiresAt;
  }

  async get(key: string): Promise<string | null> {
    if (this.isExpired(key)) {
      this.data.delete(key);
      return null;
    }
    return this.data.get(key)?.value ?? null;
  }

  async take(key: string): Promise<string | null> {
    if (this.isExpired(key)) {
      this.data.delete(key);
      return null;
    }
    const value = this.data.get(key)?.value ?? null;
    this.data.delete(key);
    return value;
  }

  async set(key: string, value: string, ttlMs?: number): Promise<void> {
    this.data.set(key, {
      value,
      expiresAt: ttlMs ? Date.now() + ttlMs : null,
    });
  }

  async compareAndSet(key: string, expected: string, value: string, ttlMs?: number): Promise<boolean> {
    if (this.isExpired(key)) this.data.delete(key);
    if (this.data.get(key)?.value !== expected) return false;
    this.data.set(key, {
      value,
      expiresAt: ttlMs ? Date.now() + ttlMs : null,
    });
    return true;
  }

  async del(key: string): Promise<void> {
    this.data.delete(key);
  }

  async incr(key: string): Promise<number> {
    const existing = await this.get(key);
    const next = (existing ? parseInt(existing, 10) : 0) + 1;
    const entry = this.data.get(key);
    this.data.set(key, { value: String(next), expiresAt: entry?.expiresAt ?? null });
    return next;
  }

  async expire(key: string, ttlMs: number): Promise<void> {
    if (this.isExpired(key)) {
      this.data.delete(key);
      return;
    }
    const entry = this.data.get(key);
    if (entry) entry.expiresAt = Date.now() + ttlMs;
  }

  async sadd(key: string, member: string): Promise<void> {
    const existing = await this.get(key);
    const set = existing ? JSON.parse(existing) : [];
    if (!set.includes(member)) {
      set.push(member);
      await this.set(key, JSON.stringify(set));
    }
  }

  async srem(key: string, member: string): Promise<void> {
    const existing = await this.get(key);
    if (existing) {
      const set: string[] = JSON.parse(existing);
      await this.set(key, JSON.stringify(set.filter((m: string) => m !== member)));
    }
  }

  async smembers(key: string): Promise<string[]> {
    const existing = await this.get(key);
    return existing ? JSON.parse(existing) : [];
  }
}

let storeInstance: Store | null = null;

export function getStore(): Store {
  if (!storeInstance) {
    if (config.redisUrl) {
      storeInstance = new RedisStore(config.redisUrl);
    } else {
      storeInstance = new MemoryStore();
    }
  }
  return storeInstance;
}

export function getStoreType(): "redis" | "memory" {
  return config.redisUrl ? "redis" : "memory";
}
