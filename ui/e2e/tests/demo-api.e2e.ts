import { describe, test } from "@e2e-dev/web";
import type { APIRequest } from "e2e";
import { expect } from "e2e";
import { z } from "zod";

// HTTP contracts of `vpnt --demo-server` over the socket, against the web
// target the runner starts (relative paths resolve to app.url with the run's
// port). The routes and codes come from src/preview.rs: the Host/Origin guard
// (403), the JSON-only command route (415), parse failures (400), embedded
// assets (200), unknown GET routes (404) and every other method (405). The
// reply shape comes from src/bridge.rs (`Reply`, `QuitResult`) and
// src/model.rs (`Snapshot`, `VpnView`, `Profile`); ui/src/model.ts is the
// consumer these schemas mirror. The demo never exits on `quit`: the handler
// only answers (src/preview.rs handle_command), so these tests cannot take
// the shared server down — the quit test proves it with a later snapshot.

const ConnectionState = z.enum([
  "off",
  "connecting",
  "awaiting_approval",
  "verifying",
  "connected",
  "unresponsive",
  "reconnecting",
  "disconnecting",
  "dropped",
  "credentials_rejected",
  "gateway_timeout",
  "missing_secret",
  "missing_program",
  "offline",
  "helper_missing",
  "cleanup_unconfirmed",
]);

const Profile = z.object({
  id: z.string(),
  name: z.string(),
  kind: z.enum(["ipsec", "ssl", "ovpn"]),
  ovpn: z
    .object({
      certificateId: z.string(),
      module: z.string(),
      tls: z.enum(["pkcs1_only", "any"]),
    })
    .optional(),
  gateway: z.string(),
  username: z.string(),
  networks: z.array(z.string()),
  dnsDomains: z.array(z.string()).optional(),
  // u16 on the wire (src/model.rs `port`, `probe_port`).
  port: z.number().int().nonnegative().max(65535),
  certificate: z.string(),
  probeHost: z.string(),
  probePort: z.number().int().nonnegative().max(65535),
  probeMethod: z.enum(["ping_tcp", "tcp"]),
});

// The closed error-code enum of the helper protocol (src/helper/protocol.rs
// `ErrorCode`): a reply carrying anything else is an invalid wire response.
const ErrorCode = z.enum([
  "invalid_request",
  "untrusted_configuration",
  "profile_not_found",
  "profile_busy",
  "invalid_secret",
  "approval_not_received",
  "token_module_missing",
  "token_module_refused",
  "missing_program",
  "permission_denied",
  "unavailable",
  "backend_failure",
  "policy_reapproval_required",
  "fortinet_local_address_denied",
  "tunnel_lease_present",
  "fortinet_route_conflict",
  "vpn_path_conflict",
  "fortinet_login_interrupted",
]);

const FailureView = z.object({
  code: ErrorCode,
  step: z.enum([
    "profile",
    "runtime",
    "egress",
    "spawn",
    "tunnel",
    "routes",
    "dns",
    "verify",
    "health",
  ]),
  conflict: z.object({ address: z.string(), interface: z.string() }).optional(),
});

const VpnView = z.object({
  cleaning: z.boolean(),
  cleanupVerifying: z.boolean(),
  profile: Profile,
  state: ConnectionState,
  failure: FailureView.optional(),
  noticeDismissed: z.boolean().optional(),
  hasPassword: z.boolean(),
  hasPsk: z.boolean(),
  log: z.array(
    z.object({
      // u64 on the wire (src/model.rs `LogEntry::timestamp`).
      timestamp: z.number().int().nonnegative(),
      state: ConnectionState,
      failure: FailureView.optional(),
    }),
  ),
});

const Snapshot = z.object({
  version: z.string(),
  demo: z.literal(true),
  helper: z.enum([
    "installed",
    "missing",
    "outdated",
    "previous_session_finishing",
  ]),
  componentOperation: z
    .enum(["installing", "updating", "enrolling", "removing", "settling"])
    .optional(),
  enrollment: z.enum(["required", "pending"]).optional(),
  preferences: z.object({
    // u16 seconds restricted to {10, 30, 60} (src/preferences.rs
    // `ProbeInterval`): the literal union is the closed set itself.
    interval: z.union([z.literal(10), z.literal(30), z.literal(60)]),
    notify: z.boolean(),
    reconnect: z.boolean(),
    startup: z.boolean(),
  }),
  vpns: z.array(VpnView),
  ovpnRouteDiagnosticsAvailable: z.boolean().optional(),
  ovpnRouteDiagnostic: z
    .object({
      profileId: z.string(),
      destination: z.string(),
      status: z.enum(["pending", "ready", "unavailable"]),
      interface: z.string().optional(),
      coverage: z
        .enum(["unknown", "not_observed", "covered", "not_covered"])
        .optional(),
      configuration: z
        .enum([
          "unknown",
          "not_attempted",
          "parser_rejected",
          "local_rejected",
          "helper_rejected",
          "applied",
          "withdrawn",
        ])
        .optional(),
    })
    .optional(),
});

const Reply = z.object({
  id: z.string(),
  snapshot: Snapshot.optional(),
  error: z.string().optional(),
  ovpn: z
    .object({
      name: z.string().nullable(),
      gateway: z.string(),
      // u16 on the wire (src/bridge.rs `OvpnInspection::port`).
      port: z.number().int().nonnegative().max(65535),
    })
    .optional(),
  certificates: z
    .array(
      z.object({
        id: z.string(),
        subject: z.string().optional(),
        issuer: z.string().optional(),
        notBefore: z.string().optional(),
        notAfter: z.string().optional(),
      }),
    )
    .optional(),
  detail: z.string().optional(),
  quit: z
    .discriminatedUnion("type", [
      z.object({
        type: z.literal("confirm"),
        targets: z.array(z.object({ id: z.string(), name: z.string() })),
      }),
      z.object({ type: z.literal("exit") }),
    ])
    .optional(),
});

// The run shares one demo server (workers: 1), so every test resets to the
// demo fixture's idle state first — the same reset the UI tests perform
// through the "Demonstration state" control (ui/src/App.tsx) — and also
// removes profiles a previous file may have created, keeping the fixture
// exactly `cluster` and `office` (src/app.rs App::demo).
async function resetDemoState(request: APIRequest) {
  const snapshot = await readSnapshot(request);
  for (const vpn of snapshot.vpns) {
    if (vpn.profile.id !== "cluster" && vpn.profile.id !== "office") {
      const removed = await request.post("/api/command", {
        json: {
          id: `reset-remove-${vpn.profile.id}`,
          command: { type: "remove_profile", id: vpn.profile.id },
        },
      });
      expect(removed).toBeOK();
    }
  }
  for (const id of ["cluster", "office"]) {
    const response = await request.post("/api/command", {
      json: {
        id: `reset-${id}`,
        command: { type: "set_demo_state", id, state: "off" },
      },
    });
    expect(response).toBeOK();
  }
}

async function readSnapshot(request: APIRequest) {
  const response = await request.post("/api/command", {
    json: { id: "api-read", command: { type: "get_snapshot" } },
  });
  expect(response).toBeOK();
  const reply = expect(await response.json()).toMatchSchema(Reply);
  expect(reply.snapshot).toBeDefined();
  if (!reply.snapshot) throw new Error("snapshot missing from reply");
  return reply.snapshot;
}

// A lenient read for expect.poll: the schema is checked by the dedicated
// tests, and a poll sample must not fail on an intermediate shape.
async function readState(request: APIRequest, id: string) {
  const response = await request.post("/api/command", {
    json: { id: "api-poll", command: { type: "get_snapshot" } },
  });
  if (response.status !== 200) return undefined;
  const reply = (await response.json()) as {
    snapshot?: { vpns?: { profile: { id: string }; state: string }[] };
  };
  return reply.snapshot?.vpns?.find((vpn) => vpn.profile.id === id)?.state;
}

describe("demo API", () => {
  test("answers get_snapshot with the demo fixture", async ({ request }) => {
    await resetDemoState(request);

    const response = await request.post("/api/command", {
      json: { id: "snapshot-initial", command: { type: "get_snapshot" } },
    });
    expect(response).toBeOK();
    expect(response.headers["content-type"]).toContain("application/json");

    const reply = expect(await response.json()).toMatchSchema(Reply);
    expect(reply.id).toBe("snapshot-initial");
    const snapshot = reply.snapshot;
    if (!snapshot) throw new Error("snapshot missing from reply");
    expect(snapshot.demo).toBe(true);
    expect(snapshot.helper).toBe("installed");
    expect(snapshot.vpns.map((vpn) => vpn.profile.id).sort()).toEqual([
      "cluster",
      "office",
    ]);
    const cluster = snapshot.vpns.find((vpn) => vpn.profile.id === "cluster");
    if (!cluster) throw new Error("cluster profile missing");
    expect(cluster.profile.name).toBe("Cluster");
    expect(cluster.profile.kind).toBe("ipsec");
    expect(cluster.hasPsk).toBe(true);
    const office = snapshot.vpns.find((vpn) => vpn.profile.id === "office");
    if (!office) throw new Error("office profile missing");
    expect(office.profile.name).toBe("Escritório");
    expect(office.profile.kind).toBe("ssl");
  });

  test("connects and disconnects a profile through the command API", async ({
    request,
  }) => {
    await resetDemoState(request);

    const connect = await request.post("/api/command", {
      json: {
        id: "connect-office",
        command: { type: "connect", id: "office" },
      },
    });
    expect(connect).toBeOK();
    const connecting = expect(await connect.json()).toMatchSchema(Reply);
    expect(connecting.snapshot).toBeDefined();

    // The demo simulation completes the tunnel on its own schedule (700 ms
    // tunnel, 1100 ms probe in src/app.rs start) and every command advances
    // the simulation clock, so polling the snapshot settles on connected.
    await expect
      .poll(() => readState(request, "office"), { timeout: 15_000 })
      .toBe("connected");

    const disconnect = await request.post("/api/command", {
      json: {
        id: "disconnect-office",
        command: { type: "disconnect", id: "office" },
      },
    });
    expect(disconnect).toBeOK();
    await expect
      .poll(() => readState(request, "office"), { timeout: 15_000 })
      .toBe("off");
  });

  test("set_demo_state moves the snapshot state", async ({ request }) => {
    await resetDemoState(request);

    const set = await request.post("/api/command", {
      json: {
        id: "state-connected",
        command: { type: "set_demo_state", id: "cluster", state: "connected" },
      },
    });
    expect(set).toBeOK();
    const reply = expect(await set.json()).toMatchSchema(Reply);
    expect(
      reply.snapshot?.vpns.find((vpn) => vpn.profile.id === "cluster")?.state,
    ).toBe("connected");

    // Hostile: a state outside the closed enum fails the whole request and
    // leaves the state the previous command wrote.
    const bad = await request.post("/api/command", {
      json: {
        id: "state-bad",
        command: { type: "set_demo_state", id: "cluster", state: "banana" },
      },
    });
    expect(bad.status).toBe(400);
    expect(await readState(request, "cluster")).toBe("connected");
  });

  test("refuses hostile requests with the documented codes", async ({
    request,
    app,
  }) => {
    await resetDemoState(request);

    // 415: the command route reads JSON only (src/preview.rs checks the mime
    // before the semicolon).
    const wrongType = await request.post("/api/command", {
      body: '{"id":"ct","command":{"type":"get_snapshot"}}',
      headers: { "content-type": "text/plain" },
    });
    expect(wrongType.status).toBe(415);

    // 400: a malformed body and an empty id never reach a command.
    const malformed = await request.post("/api/command", { json: { nope: 1 } });
    expect(malformed.status).toBe(400);
    const emptyId = await request.post("/api/command", {
      json: { id: "", command: { type: "get_snapshot" } },
    });
    expect(emptyId.status).toBe(400);
    // A confirmed id outside the profile id shape fails the whole request.
    const badConfirmed = await request.post("/api/command", {
      json: {
        id: "bad-confirmed",
        command: { type: "request_quit", confirmed_ids: ["not an id"] },
      },
    });
    expect(badConfirmed.status).toBe(400);

    // 403: the guard refuses a present, divergent Origin before routing; the
    // fixture itself sends none (src/preview.rs).
    const wrongOrigin = await request.post("/api/command", {
      headers: { origin: "http://evil.example" },
      json: { id: "origin", command: { type: "get_snapshot" } },
    });
    expect(wrongOrigin.status).toBe(403);

    // 403: the Host guard pins the bound address and port; "localhost" is a
    // different host string for the same server.
    const port = new URL(app.baseUrl ?? "").port;
    const wrongHost = await request.get(`http://localhost:${port}/`);
    expect(wrongHost.status).toBe(403);

    // 404: unknown GET route; 405: any method outside the command POST and
    // the asset GETs.
    const missing = await request.get("/nope");
    expect(missing.status).toBe(404);
    const wrongMethod = await request.fetch("/", { method: "DELETE" });
    expect(wrongMethod.status).toBe(405);

    // The demo answers an error code instead of a snapshot for the commands
    // it does not implement.
    const helper = await request.post("/api/command", {
      json: { id: "helper", command: { type: "install_helper" } },
    });
    expect(helper).toBeOK();
    const helperReply = expect(await helper.json()).toMatchSchema(Reply);
    expect(helperReply.error).toBe("not_implemented");
    expect(helperReply.snapshot).toBeUndefined();

    // OpenVPN inspection never reaches the demo dispatch: the bridge answers
    // it before dispatch (src/preview.rs handle_command -> ovpn::reply), so
    // on unix the contract is the inspection itself, and `unsupported` only
    // exists in non-unix builds (src/bridge/ovpn.rs).
    const badOvpn = await request.post("/api/command", {
      json: {
        id: "inspect-bad",
        command: { type: "inspect_ovpn", content: "c" },
      },
    });
    expect(badOvpn).toBeOK();
    const badOvpnReply = expect(await badOvpn.json()).toMatchSchema(Reply);
    expect(badOvpnReply.error).toBe("invalid_ovpn");
    expect(badOvpnReply.detail).toBeDefined();

    // The same fixture the Rust parser tests use as a valid minimal config
    // (src/connection/ovpn/profile_tests.rs MINIMAL): the reply carries the
    // first remote, the default port 1194 and no name header.
    const goodOvpn = await request.post("/api/command", {
      json: {
        id: "inspect-good",
        command: {
          type: "inspect_ovpn",
          content: "remote vpn.example.test\n<ca>\nFAKE-CA\n</ca>\n",
        },
      },
    });
    expect(goodOvpn).toBeOK();
    const goodOvpnReply = expect(await goodOvpn.json()).toMatchSchema(Reply);
    expect(goodOvpnReply.error).toBeUndefined();
    expect(goodOvpnReply.ovpn).toEqual({
      name: null,
      gateway: "vpn.example.test",
      port: 1194,
    });
  });

  // The review's schema probes, kept as contract: a reply fixture carrying a
  // code outside the closed ErrorCode enum (src/helper/protocol.rs:190) or a
  // negative port fails safeParse, so an invalid wire response can never pass
  // the schema layer. Each negative has its positive control; the injected
  // invalid values exist only on the parsed reply, never on the server.
  test("rejects a failure code outside the Rust enum", async ({ request }) => {
    const response = await request.post("/api/command", {
      json: { id: "schema-code", command: { type: "get_snapshot" } },
    });
    expect(response).toBeOK();
    const value = (await response.json()) as {
      snapshot?: { vpns: { failure?: unknown }[] };
    };
    const snapshot = value.snapshot;
    if (!snapshot) throw new Error("snapshot missing from reply");
    snapshot.vpns[0].failure = { code: "not_a_real_code", step: "profile" };
    expect(Reply.safeParse(value).success).toBe(false);
    snapshot.vpns[0].failure = { code: "backend_failure", step: "profile" };
    expect(Reply.safeParse(value).success).toBe(true);
  });

  test("accepts the token-module failure codes", async ({ request }) => {
    const response = await request.post("/api/command", {
      json: { id: "schema-token-module", command: { type: "get_snapshot" } },
    });
    expect(response).toBeOK();
    const value = (await response.json()) as {
      snapshot?: { vpns: { failure?: unknown }[] };
    };
    const snapshot = value.snapshot;
    if (!snapshot) throw new Error("snapshot missing from reply");
    for (const code of ["token_module_missing", "token_module_refused"]) {
      snapshot.vpns[0].failure = { code, step: "tunnel" };
      expect(Reply.safeParse(value).success).toBe(true);
    }
  });

  test("accepts the Fortinet login-interrupted failure code", async ({
    request,
  }) => {
    const response = await request.post("/api/command", {
      json: {
        id: "schema-fortinet-login-interrupted",
        command: { type: "get_snapshot" },
      },
    });
    expect(response).toBeOK();
    const value = (await response.json()) as {
      snapshot?: { vpns: { failure?: unknown }[] };
    };
    const snapshot = value.snapshot;
    if (!snapshot) throw new Error("snapshot missing from reply");
    snapshot.vpns[0].failure = {
      code: "fortinet_login_interrupted",
      step: "tunnel",
    };
    expect(Reply.safeParse(value).success).toBe(true);
  });

  test("accepts the vpn path-conflict failure code", async ({ request }) => {
    const response = await request.post("/api/command", {
      json: {
        id: "schema-vpn-path-conflict",
        command: { type: "get_snapshot" },
      },
    });
    expect(response).toBeOK();
    const value = (await response.json()) as {
      snapshot?: { vpns: { failure?: unknown }[] };
    };
    const snapshot = value.snapshot;
    if (!snapshot) throw new Error("snapshot missing from reply");
    snapshot.vpns[0].failure = { code: "vpn_path_conflict", step: "routes" };
    expect(Reply.safeParse(value).success).toBe(true);
  });

  test("rejects invalid numeric bounds in a reply fixture", async ({
    request,
  }) => {
    // A real connect cycle leaves log entries (src/app.rs `log` runs when
    // the scheduled simulation steps complete); the idle fixture has none,
    // and the timestamp bound needs one. Same flow as the connect test.
    const connect = await request.post("/api/command", {
      json: {
        id: "schema-log-connect",
        command: { type: "connect", id: "office" },
      },
    });
    expect(connect).toBeOK();
    await expect
      .poll(
        async () => {
          const probe = await request.post("/api/command", {
            json: { id: "schema-log-poll", command: { type: "get_snapshot" } },
          });
          const snap = (await probe.json()) as {
            snapshot?: {
              vpns?: { profile: { id: string }; log: unknown[] }[];
            };
          };
          return (
            snap.snapshot?.vpns?.find((vpn) => vpn.profile.id === "office")?.log
              .length ?? 0
          );
        },
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);
    const disconnect = await request.post("/api/command", {
      json: {
        id: "schema-log-disconnect",
        command: { type: "disconnect", id: "office" },
      },
    });
    expect(disconnect).toBeOK();

    const response = await request.post("/api/command", {
      json: { id: "schema-number", command: { type: "get_snapshot" } },
    });
    expect(response).toBeOK();
    const value = (await response.json()) as {
      snapshot?: {
        vpns: {
          profile: { id: string; port: number; probePort: number };
          log: { timestamp: number }[];
        }[];
      };
    };
    const snapshot = value.snapshot;
    if (!snapshot) throw new Error("snapshot missing from reply");
    const office = snapshot.vpns.find((vpn) => vpn.profile.id === "office");
    if (!office) throw new Error("office profile missing");
    const profile = office.profile;
    const timestamp = office.log[0];
    expect(timestamp).toBeDefined();

    profile.port = -1;
    expect(Reply.safeParse(value).success).toBe(false);
    profile.port = 1.5;
    expect(Reply.safeParse(value).success).toBe(false);
    profile.port = 65536;
    expect(Reply.safeParse(value).success).toBe(false);
    profile.port = 443;
    expect(Reply.safeParse(value).success).toBe(true);

    profile.probePort = -1;
    expect(Reply.safeParse(value).success).toBe(false);
    profile.probePort = 8443;
    expect(Reply.safeParse(value).success).toBe(true);

    timestamp.timestamp = -1;
    expect(Reply.safeParse(value).success).toBe(false);
    timestamp.timestamp = 0;
    expect(Reply.safeParse(value).success).toBe(true);

    // The OpenVPN inspection port (src/bridge.rs:148) carries the same u16
    // bound: a negative port in an inspection reply fails the schema too.
    const inspection = await request.post("/api/command", {
      json: {
        id: "schema-ovpn",
        command: {
          type: "inspect_ovpn",
          content: "remote vpn.example.test\n<ca>\nFAKE-CA\n</ca>\n",
        },
      },
    });
    expect(inspection).toBeOK();
    const inspected = (await inspection.json()) as {
      ovpn?: { name: string | null; gateway: string; port: number };
    };
    expect(inspected.ovpn).toBeDefined();
    const ovpn = inspected.ovpn;
    if (!ovpn) throw new Error("inspection reply missing the ovpn result");
    ovpn.port = -1;
    expect(Reply.safeParse(inspected).success).toBe(false);
    ovpn.port = 1194;
    expect(Reply.safeParse(inspected).success).toBe(true);
  });

  // Last on purpose: `request_quit` can answer `exit`, and no test may leave
  // the shared server down for the files that follow. The demo never exits
  // on quit (the handler only answers), and the test proves the server still
  // serves right after the exit reply.
  test("runs the quit cycle and keeps serving", async ({ request }) => {
    await resetDemoState(request);

    // No session: the typed quit answers exit right away.
    const quit = await request.post("/api/command", {
      json: { id: "quit-idle", command: { type: "request_quit" } },
    });
    expect(quit).toBeOK();
    const idle = expect(await quit.json()).toMatchSchema(Reply);
    expect(idle.quit).toEqual({ type: "exit" });

    // The runner stops the server only when the run ends: the demo keeps
    // serving after an exit reply.
    const alive = await request.post("/api/command", {
      json: { id: "quit-alive", command: { type: "get_snapshot" } },
    });
    expect(alive).toBeOK();

    // One active session: the quit asks for confirmation with the demo names
    // (src/app.rs begin_quit recomputes the selection from the sessions).
    const on = await request.post("/api/command", {
      json: {
        id: "state-on",
        command: { type: "set_demo_state", id: "office", state: "connected" },
      },
    });
    expect(on).toBeOK();
    const confirm = await request.post("/api/command", {
      json: { id: "quit-confirm", command: { type: "request_quit" } },
    });
    expect(confirm).toBeOK();
    const asking = expect(await confirm.json()).toMatchSchema(Reply);
    expect(asking.quit).toEqual({
      type: "confirm",
      targets: [{ id: "office", name: "Escritório" }],
    });

    // A stale confirmation asks again with the current selection: only the
    // exact ids exit.
    const stale = await request.post("/api/command", {
      json: {
        id: "quit-stale",
        command: { type: "request_quit", confirmed_ids: ["cluster"] },
      },
    });
    expect(stale).toBeOK();
    const reasking = expect(await stale.json()).toMatchSchema(Reply);
    expect(reasking.quit).toEqual({
      type: "confirm",
      targets: [{ id: "office", name: "Escritório" }],
    });

    // The dialog closed without exiting: ok, and the session stays.
    const closed = await request.post("/api/command", {
      json: { id: "quit-closed", command: { type: "quit_dialog_closed" } },
    });
    expect(closed).toBeOK();
    const kept = expect(await closed.json()).toMatchSchema(Reply);
    expect(kept.quit).toBeUndefined();
    expect(
      kept.snapshot?.vpns.find((vpn) => vpn.profile.id === "office")?.state,
    ).toBe("connected");

    // The exact confirmation exits: the session stops and the terminal
    // snapshot carries the target off.
    const confirmed = await request.post("/api/command", {
      json: {
        id: "quit-exit",
        command: { type: "request_quit", confirmed_ids: ["office"] },
      },
    });
    expect(confirmed).toBeOK();
    const exiting = expect(await confirmed.json()).toMatchSchema(Reply);
    expect(exiting.quit).toEqual({ type: "exit" });
    expect(
      exiting.snapshot?.vpns.find((vpn) => vpn.profile.id === "office")?.state,
    ).toBe("off");
  });
});
