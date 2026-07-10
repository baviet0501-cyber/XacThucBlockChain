import { describe, expect, it } from "vitest";
import { getStore } from "./store.js";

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
