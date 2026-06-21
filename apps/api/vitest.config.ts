import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    env: {
      DATABASE_URL: "postgresql://test:test@localhost:5432/test?schema=public",
      APP_ENCRYPTION_KEY: "test-key-32-bytes-long-for-testing!",
      JWT_SECRET: "test-jwt-secret-for-testing-purposes-only",
    },
  },
});
