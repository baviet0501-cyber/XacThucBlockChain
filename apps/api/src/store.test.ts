import { afterEach, describe, expect, it, vi } from "vitest";
import { getStore } from "./store.js";

afterEach(() => {
  vi.useRealTimers();
});

describe("Store.take", () => {
  it("returns a value once and deletes it atomically", async () => {
    const store = getStore();
    const key = `take:${crypto.randomUUID()}`;
    await store.set(key, "secret", 60_000);

    const results = await Promise.all([store.take(key), store.take(key)]);

    expect(results.filter((value) => value === "secret")).toHaveLength(1);
    expect(results.filter((value) => value === null)).toHaveLength(1);
    expect(await store.get(key)).toBeNull();
  });

  it("does not return expired values", async () => {
    const store = getStore();
    const key = `take-expired:${crypto.randomUUID()}`;
    await store.set(key, "secret", 1);
    await new Promise((resolve) => setTimeout(resolve, 5));

    expect(await store.take(key)).toBeNull();
  });
});

describe("Store.compareAndSet", () => {
  it("allows only one concurrent claimant for an expected marker", async () => {
    const store = getStore();
    const key = `cas:${crypto.randomUUID()}`;
    await store.set(key, "unclaimed", 60_000);

    const results = await Promise.all([
      store.compareAndSet(key, "unclaimed", "wallet-a", 60_000),
      store.compareAndSet(key, "unclaimed", "wallet-b", 60_000),
    ]);

    expect(results.filter(Boolean)).toHaveLength(1);
    expect(["wallet-a", "wallet-b"]).toContain(await store.get(key));
  });
});

describe("Store.expire", () => {
  it("starts a TTL window for an existing counter and permits a fresh window after expiry", async () => {
    vi.useFakeTimers();
    const store = getStore();
    const key = `rate:${crypto.randomUUID()}`;

    expect(await store.incr(key)).toBe(1);
    await store.expire(key, 1_000);
    expect(await store.incr(key)).toBe(2);

    await vi.advanceTimersByTimeAsync(1_000);

    expect(await store.incr(key)).toBe(1);
  });

  it("does nothing for a missing key, matching Redis PEXPIRE", async () => {
    vi.useFakeTimers();
    const store = getStore();
    const key = `missing:${crypto.randomUUID()}`;
    await store.expire(key, 1_000);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await store.get(key)).toBeNull();
  });
});
