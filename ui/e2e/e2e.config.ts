import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createOpenAICompatible } from "@ai-sdk/openai-compatible";
import { web } from "@e2e-dev/web";
import type { E2EConfig } from "e2e";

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

// Agent steps (tests/demo-agent.e2e.ts) run live only where an operator model
// exists. This Mac reads Mistral 5 Nano of the ai-01 provider from the OpenCode
// profile (`~/.config/opencode/opencode.json`, strict JSON); the API key
// stays a `{file:...}` handle and is read when a request is signed, never
// stored, logged or committed. CI has no profile and no model secret: the CI
// step sets E2E_REPLAY_ONLY=1 and this config defines the replay-only stub
// below there, so the committed replay cache answers the agent steps with
// zero model calls (cache.mdx "Commit the replay cache"; the CI step passes
// --strict-cache so a stale recording fails with REPLAY_STALE instead of
// calling a model).
const PROVIDER = process.env.E2E_MODEL_PROVIDER ?? "ai-01";
const MODEL_ID = process.env.E2E_MODEL_ID ?? "mistral-5-nano";

type ProviderProfile = {
  settings?: { baseURL?: string; apiKey?: string };
  models?: Record<string, unknown>;
  body?: { chat_template_kwargs?: { enable_thinking?: boolean } };
};

function apiKeyFrom(
  value: string | undefined,
): string | (() => string) | undefined {
  if (!value) return undefined;
  const file = /^\{file:(.+)\}$/.exec(value);
  if (!file) return value;
  const path = file[1].startsWith("~/")
    ? join(homedir(), file[1].slice(2))
    : file[1];
  return () => {
    try {
      return readFileSync(path, "utf8").trim();
    } catch {
      // Same rule as the profile read below: a fixed message naming only the
      // path, never the original error, so nothing from the key file leaks.
      throw new Error(`OpenCode API key file at ${path} could not be read`);
    }
  };
}

function demoAgentModel() {
  // With E2E_MODEL_BASE_URL set, the endpoint comes from the environment and
  // the profile is not read. Otherwise the profile decides; a machine without
  // it (CI) simply gets no model.
  const useProfile = process.env.E2E_MODEL_BASE_URL === undefined;
  let provider: ProviderProfile | undefined;
  if (useProfile) {
    const configHome =
      process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config");
    const profilePath = join(configHome, "opencode", "opencode.json");
    if (!existsSync(profilePath)) return undefined;
    let profile: { providers?: Record<string, ProviderProfile> };
    try {
      profile = JSON.parse(readFileSync(profilePath, "utf8")) as {
        providers?: Record<string, ProviderProfile>;
      };
    } catch {
      // The JSON parser's error quotes the offending slice of the file, and
      // the file can carry the API key, so no original error leaves here:
      // a fixed message naming only the path.
      throw new Error(
        `OpenCode profile at ${profilePath} is not valid JSON or could not be read`,
      );
    }
    provider = profile.providers?.[PROVIDER];
    if (!provider?.models?.[MODEL_ID]) return undefined;
  }
  const baseURL = process.env.E2E_MODEL_BASE_URL ?? provider?.settings?.baseURL;
  if (!baseURL) return undefined;
  // Send the reasoning fields only when the profile turns thinking on for
  // this model; a missing key leaves the request unchanged.
  const enableThinking =
    provider?.body?.chat_template_kwargs?.enable_thinking === true;
  const model = createOpenAICompatible({
    name: PROVIDER,
    baseURL,
    apiKey: apiKeyFrom(
      process.env.E2E_MODEL_API_KEY ?? provider?.settings?.apiKey,
    ),
    // Sends response_format json_schema with strict: true.
    supportsStructuredOutputs: true,
    // A screenshot inside a tool result becomes an image_url part instead of
    // JSON text with the base64 image. Without it each capture is tokenized
    // as text, enough to overflow the context window mid-run.
    supportsMultiPartToolContent: true,
    ...(enableThinking
      ? {
          transformRequestBody: (body: Record<string, unknown>) => ({
            ...body,
            chat_template_kwargs: {
              ...((body.chat_template_kwargs as
                | Record<string, unknown>
                | undefined) ?? {}),
              enable_thinking: true,
            },
            // The runner sends max_tokens 8192; the reasoning must leave room
            // for the answer.
            thinking_token_budget: 2048,
          }),
        }
      : {}),
  });
  return model.chatModel(MODEL_ID);
}

const model = demoAgentModel();

// CI replay-only mode (`E2E_REPLAY_ONLY=1`): the runner requires a configured
// model even when every agent step replays from the committed cache (e2e
// 0.26.1, reference/agent.mdx "The built-in agent needs a configured model"
// — a config-load check), and CI has no model secret. A stub on the discard
// port (loopback, no key, never reachable) satisfies the requirement:
// `--strict-cache` never calls it (cache.mdx "Fail on a stale recording": a
// stale recording fails with REPLAY_STALE instead of calling a model, and the
// run never writes the cache); a step that strict still runs live — never
// recorded, store read failure, `gap` or `truncated` (cache.mdx) — fails at
// once on connection refused, which fails the gate as intended.
const replayOnly = process.env.E2E_REPLAY_ONLY === "1";

export default {
  // Keys the replay cache and session entries. The default derives from the
  // root package.json name, but the explicit id keeps committed cache entries
  // matching across checkouts whose paths differ (cache.mdx "Share the cache
  // across checkouts").
  projectId: "vpnt-ui",
  tests: "tests/**/*.e2e.ts",
  // One demo server holds one shared App for the whole run: tests must not
  // share that server state in parallel.
  workers: 1,
  ...(replayOnly
    ? {
        agents: {
          default: {
            model: createOpenAICompatible({
              name: "replay-only",
              baseURL: "http://127.0.0.1:9/v1",
            }).chatModel("replay-only"),
          },
        },
      }
    : model
      ? { agents: { default: { model } } }
      : {}),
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
        // Stable replay-cache identity (reference/config.mdx "identity", e2e
        // 0.26.1: "The stable identity keying replay cache and session
        // entries"; with a free port the default derives from the declared
        // `:0`, not the port the run picks). Pinning the declared-`:0`
        // origin keeps a fixed E2E_PORT and port 0 on the same cache key, so
        // the committed recordings replay under both.
        identity: "http://127.0.0.1:0/",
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
