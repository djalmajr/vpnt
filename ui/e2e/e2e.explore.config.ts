// Exploration config for `vpnt --demo-server`, adapted from the ux-flows
// template (`~/.agents/skills/ux-flows/templates/e2e.explore.config.ts`):
// it reads the model from the OpenCode profile at runtime, and the planner
// envelope adapter the template keeps in `planner-envelope.mjs` is inlined
// below (Qwen4 answers the planner's extract envelope with found=false
// without it, which ends exploration as aborted — e2e-inc/e2e#3195; set
// E2E_PLANNER_ENVELOPE=off to disable the adapter without editing this file).
//
// Explore runs only where an operator model exists — never in CI, which has
// no model secret. One charter per run, from a machine with the profile:
//   cd ui && bun run test:e2e:explore "conexão: conectar e desconectar um perfil demo"
// The runner starts and stops its own demo server per run (fresh state).

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createOpenAICompatible } from "@ai-sdk/openai-compatible";
import { web } from "@e2e-dev/web";
import { defineConfig } from "e2e";

// The operator policy for this environment: the app is the demonstration
// server, never a real VPN. It reaches both `system` and `context` because
// the runner's built-in exploration rules claim precedence over a note given
// to the assistant.
const OPERATOR_POLICY =
  "Operator policy for this environment: the app under test is `vpnt --demo-server`, a demonstration server with fictional VPN profiles (Cluster, Escritório) and no real VPN backend. You may navigate every screen, connect and disconnect the demo profiles, create, edit and remove demo profiles, change the demonstration state, language and theme, and open dialogs. Never look for or touch real VPN configuration, system settings, credentials or network state outside the demo server, and never describe a demo output as evidence of a real tunnel.";

// Evidence rule: report only what is quoted from the current screen.
const EVIDENCE_RULE =
  "Evidence rule for report_finding: report a finding only when you can quote, between double quotes, the exact text that is visible in the current semantic tree or screenshot, together with the page URL. Numbers, prices, document numbers (CNPJ, CPF), credit amounts, dates and deadlines may appear in a finding only if they are written on the screen; never infer, complete or recall them. A finding that compares two pages must quote the text of both pages, and both pages must have been visited in this run. Take a screenshot immediately before each report_finding, in the same state (theme, viewport, scroll position) the finding describes; if you cannot capture that state, do not report the finding. If you are not sure the text is on the screen, do not report it. Exception: when the screen has no readable text (a blank page, a failed load, a purely visual defect), the finding cites the current URL and the screenshot taken immediately before the report_finding instead of a quote, and states that no readable text was visible.";
const RESIDUAL_FABRICATION_RULE =
  "Links, menu items, article titles and search results follow the same rule: name one in a finding only if you quote it from the current semantic tree; never describe a link, title or result you did not see on this screen. If a destination page returns 404 or does not load, report the 404 with its URL and do not name the page that should be there. The expected and actual fields follow the rule too: expected describes the behaviour, and never quotes a label, title or value that is not on the screen. Before reporting a visual defect (contrast, theme, overlap, layout), wait for the page to settle, take a second screenshot in the same state, and report only if both screenshots show it.";

// Provider key and model id as declared in the OpenCode profile's
// `providers`. MODEL_ID must equal the profile's model key: that key is the
// id sent to the API. The key stays a `{file:...}` handle and is read when a
// request is signed; it never reaches a variable that is logged, an artifact
// or a commit.
const PROVIDER = process.env.E2E_MODEL_PROVIDER ?? "ai-eveo";
const MODEL_ID = process.env.E2E_MODEL_ID ?? "qwen4-35b-a3b";
// Ceiling the serving really accepts; probe it with the max_tokens error
// first, then set E2E_MAX_INPUT_TOKENS.
const MAX_INPUT_TOKENS = Number(process.env.E2E_MAX_INPUT_TOKENS ?? 128_000);

type ProviderProfile = {
  settings?: { baseURL?: string; apiKey?: string };
  models?: Record<string, unknown>;
  body?: { chat_template_kwargs?: { enable_thinking?: boolean } };
};

// With E2E_MODEL_BASE_URL set, the endpoint, id and key come from the
// environment and the profile is not read. Otherwise this reads one
// strict-JSON `opencode.json`; `.jsonc` and comments are not supported.
// Exploration without a model does nothing, so a missing profile fails here
// instead of degrading.
const useProfile = process.env.E2E_MODEL_BASE_URL === undefined;
const configHome = process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config");
const profilePath = join(configHome, "opencode", "opencode.json");
if (useProfile && !existsSync(profilePath)) {
  throw new Error(
    `Explore needs a model: no OpenCode profile at ${profilePath}. Run from a machine with the provider configured, or set E2E_MODEL_BASE_URL.`,
  );
}
let profile: { providers?: Record<string, ProviderProfile> } = {};
if (useProfile) {
  try {
    profile = JSON.parse(readFileSync(profilePath, "utf8")) as {
      providers?: Record<string, ProviderProfile>;
    };
  } catch {
    // The JSON parser's error quotes the offending slice of the file, and
    // the file can carry the API key, so no original error leaves here: a
    // fixed message naming only the path.
    throw new Error(
      `OpenCode profile at ${profilePath} is not valid JSON or could not be read`,
    );
  }
}
const provider = useProfile ? profile.providers?.[PROVIDER] : undefined;
if (useProfile && !provider) {
  throw new Error(
    `Provider "${PROVIDER}" is missing from the OpenCode profile`,
  );
}

const baseURL = process.env.E2E_MODEL_BASE_URL ?? provider?.settings?.baseURL;
if (!baseURL)
  throw new Error("Set E2E_MODEL_BASE_URL or the profile's settings.baseURL");
if (useProfile && !provider?.models?.[MODEL_ID]) {
  throw new Error(
    `Provider "${PROVIDER}" does not declare model "${MODEL_ID}"`,
  );
}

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
      // Same rule as the profile read above: a fixed message naming only the
      // path, never the original error, so nothing from the key file leaks.
      throw new Error(`OpenCode API key file at ${path} could not be read`);
    }
  };
}

// Send these fields only when the profile turns reasoning on for this model.
// A missing key and `enable_thinking: false` both leave the request unchanged.
const enableThinking =
  provider?.body?.chat_template_kwargs?.enable_thinking === true;

const local = createOpenAICompatible({
  name: PROVIDER,
  baseURL,
  apiKey: apiKeyFrom(
    process.env.E2E_MODEL_API_KEY ?? provider?.settings?.apiKey,
  ),
  // Sends response_format json_schema with strict: true.
  supportsStructuredOutputs: true,
  // A screenshot inside a tool result becomes an image_url part instead of
  // JSON text with the base64 image. An extension of the OpenAI-compatible
  // protocol: keep it only when the endpoint accepts image parts there.
  // Without it each capture is tokenized as text, enough to overflow the
  // context window mid-run.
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

// ---- planner envelope adapter (inlined from the template's
// planner-envelope.mjs; see references/e2e-exploration.md of the skill) ----
//
// The explore planner runs as an agent.extract call: the runner asks for the
// envelope { found, value, missing } with the plan inside `value`, while the
// planning instruction ends with "Respond with ... {"decision": ...}", a
// top-level shape. Some models (seen with Qwen4-35B-A3B) reason the plan, and
// under strict structured output answer
// { "found": false, "value": null, "missing": null }. Two such answers in a
// row end the exploration as `aborted` (upstream: e2e-inc/e2e#3195).
//
// For the planner's calls only (the next-step plan and the closing
// assessment), this wrapper asks the model for the plan object itself (the
// non-null branch of `value`) and wraps the answer back into
// { found: true, value, missing: null } before the runner validates it. Every
// other call, including any other agent.extract in a shared config, passes
// through untouched.

// The runner writes the instruction as "<instruction>\n<text>" in the user
// message (@e2e-dev/core buildPrompt). Matching the block, and only user
// messages, keeps the phrase in `context` (system message) or on screen from
// turning another call into a planning call.
const PLANNER_INSTRUCTIONS = [
  "<instruction>\nPlan the next step of an exploratory test run",
  "<instruction>\nFinish an exploratory test run",
];
const PLAN_FIELDS = ["decision", "instruction", "summary", "title"];

function promptText(prompt: unknown) {
  const texts: string[] = [];
  for (const message of (prompt ?? []) as {
    role: string;
    content: unknown;
  }[]) {
    if (message.role !== "user") continue;
    if (typeof message.content === "string") texts.push(message.content);
    else
      for (const part of (message.content ?? []) as {
        type: string;
        text?: string;
      }[])
        if (part.type === "text") texts.push(part.text ?? "");
  }
  return texts.join("\n");
}

// The plan schema inside the extract envelope, or null when the schema is not
// an envelope whose `value` is "<object> or null".
function planSchemaOf(schema: Record<string, unknown> | undefined) {
  const props = schema?.properties as
    | Record<string, Record<string, unknown>>
    | undefined;
  if (
    schema?.type !== "object" ||
    !props?.found ||
    !props?.value ||
    !props?.missing
  )
    return null;
  const branches = (props.value.anyOf ?? []) as Record<string, unknown>[];
  const plan = branches.find((branch) => branch?.type !== "null");
  if (!plan || branches.length !== 2) return null;
  const fields = Object.keys(
    (plan.properties ?? {}) as Record<string, unknown>,
  ).sort();
  if (fields.join() !== PLAN_FIELDS.join()) return null;
  const { definitions, $defs } = schema;
  return {
    ...plan,
    ...(definitions ? { definitions } : {}),
    ...($defs ? { $defs } : {}),
  };
}

function isPlanningCall(options: {
  responseFormat?: { type: string; schema?: Record<string, unknown> };
  prompt?: unknown;
}) {
  const rf = options.responseFormat;
  if (rf?.type !== "json" || planSchemaOf(rf.schema) === null) return false;
  const text = promptText(options.prompt);
  return PLANNER_INSTRUCTIONS.some((marker) => text.includes(marker));
}

function wrapText(text: string) {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return text; // leave it to the runner's own validation and repair
  }
  if (value === null || typeof value !== "object" || Array.isArray(value))
    return text;
  if ("found" in value && "value" in value) return text; // already an envelope
  return JSON.stringify({ found: true, value, missing: null });
}

type PlanningOptions = {
  responseFormat?:
    | { type: string; schema?: Record<string, unknown> }
    | undefined;
  prompt?: unknown;
  [key: string]: unknown;
};
type GenerateContent = {
  content: { type: string; text?: string; [key: string]: unknown }[];
  [key: string]: unknown;
};

function withPlannerEnvelope<M>(model: M): M {
  if (process.env.E2E_PLANNER_ENVELOPE === "off") return model;
  const inner = model as unknown as {
    specificationVersion: string;
    provider: string;
    modelId: string;
    supportedUrls: unknown;
    doGenerate: (options: PlanningOptions) => Promise<GenerateContent>;
    doStream: (options: PlanningOptions) => unknown;
  };
  return {
    specificationVersion: inner.specificationVersion,
    provider: inner.provider,
    modelId: inner.modelId,
    get supportedUrls() {
      return inner.supportedUrls;
    },
    doGenerate: async (options: PlanningOptions) => {
      if (!isPlanningCall(options)) return inner.doGenerate(options);
      const rf = options.responseFormat;
      const result = await inner.doGenerate({
        ...options,
        responseFormat: rf && {
          ...rf,
          schema: planSchemaOf(rf.schema) ?? undefined,
        },
      });
      return {
        ...result,
        content: result.content.map((part) =>
          part.type === "text"
            ? { ...part, text: wrapText(part.text ?? "") }
            : part,
        ),
      };
    },
    // The runner's judgments use generateText; streaming passes through.
    doStream: (options: PlanningOptions) => inner.doStream(options),
  } as unknown as M;
}

// ---- end of the inlined adapter ----

const vpntBinary = fileURLToPath(
  new URL("../../target/debug/vpnt", import.meta.url),
);
process.env.PLAYWRIGHT_BROWSERS_PATH ??= fileURLToPath(
  new URL("../../.tmp/e2e-browsers", import.meta.url),
);

export default defineConfig({
  projectId: "vpnt-ui",
  targets: [
    {
      name: "web",
      engine: web({
        browser: "chromium",
        viewport: { width: 1280, height: 720 },
        deviceScaleFactor: 1,
      }),
      app: {
        url: `http://127.0.0.1:${process.env.E2E_PORT ?? 0}`,
        command: {
          executable: vpntBinary,
          args: ["--demo-server", "{port}"],
          startupTimeout: 30_000,
          log: ".e2e/logs/explore-app.log",
        },
      },
    },
  ],
  output: ".e2e",
  reporters: ["list", "json"],
  retries: 0,
  workers: 1,
  // Exploration never uses the replay cache (reference/cli.mdx, Report).
  cache: "off",
  agents: {
    default: {
      model: withPlannerEnvelope(local.chatModel(MODEL_ID)),
      maxInputTokens: MAX_INPUT_TOKENS,
      // Only the act loop reads `system`; `context` goes to every model call,
      // including the planner, which runs as an agent.extract.
      system:
        OPERATOR_POLICY +
        " Use the screenshot tool on the main screens and after layout changes, and report visual defects with report_finding. Use the semantic tree to choose action targets." +
        " " +
        EVIDENCE_RULE +
        " " +
        RESIDUAL_FABRICATION_RULE,
      context:
        OPERATOR_POLICY +
        ' When the request is "Plan the next step of an exploratory test run", the plan is the data to extract: answer found=true and return in value the object {"decision","title","instruction","summary"}. Never answer found=false for a planning request.' +
        " " +
        EVIDENCE_RULE +
        " " +
        RESIDUAL_FABRICATION_RULE,
    },
  },
});
