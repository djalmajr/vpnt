import type { E2EConfig } from "e2e";
import { web } from "@e2e-dev/web";
import { fileURLToPath } from "node:url";

// The demo server (`vpnt --demo-server`, src/preview.rs) never constructs a
// real VPN backend: it serves the UI over loopback with fictional profiles.
// The binary is `target/debug/vpnt` built with `cargo build --locked` at the
// repository root. The runner starts it on port 0 (or E2E_PORT when set),
// reads the bound address from its ready banner, and stops the PID it started
// when the run ends.
const vpntBinary = fileURLToPath(
  new URL("../../target/debug/vpnt", import.meta.url),
);
const requestedPort = process.env.E2E_PORT;

// The CLI's headless Chromium lives in a project-local cache, never the user
// cache. Every worker imports this config, so the value reaches every launch;
// an explicit PLAYWRIGHT_BROWSERS_PATH from the operator still wins.
process.env.PLAYWRIGHT_BROWSERS_PATH ??= fileURLToPath(
  new URL("../../.tmp/e2e-browsers", import.meta.url),
);

export default {
  tests: "tests/**/*.e2e.ts",
  // One demo server holds one shared App for the whole run: tests must not
  // share that server state in parallel.
  workers: 1,
  targets: [
    {
      engine: web({
        viewport: { width: 1280, height: 720 },
        deviceScaleFactor: 1,
        locale: "en-US",
        colorScheme: "light",
      }),
      app: {
        url: `http://127.0.0.1:${requestedPort ?? 0}`,
        command: {
          executable: vpntBinary,
          // "{port}" expands to the runner's port: the fixed E2E_PORT, or the
          // one it allocates for port 0, so URL and server always agree.
          args: ["--demo-server", "{port}"],
          startupTimeout: 30_000,
          log: ".e2e/logs/app.log",
        },
      },
    },
  ],
} satisfies E2EConfig;