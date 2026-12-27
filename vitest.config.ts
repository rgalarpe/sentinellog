import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: [
      "packages/**/src/**/*.test.ts",
      "services/**/src/**/*.test.ts",
      "apps/**/src/**/*.test.ts",
      "evals/**/*.test.ts",
    ],
    environment: "node",
    globals: false,
  },
});
