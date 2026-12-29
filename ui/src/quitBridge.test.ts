import { afterEach, describe, expect, test } from "bun:test";
import { invoke, invokeQuit } from "./bridge";
import type { Reply, Snapshot } from "./model";

const withAbortSignal = () => {
  const original = AbortSignal.timeout;
  AbortSignal.timeout = () => new AbortController().signal;
  return () => {
    AbortSignal.timeout = original;
  };
};

type TestWindow = Partial<Pick<Window, "close" | "ipc" | "__vpntReply">>;
type WireReply = Omit<Reply, "quit"> & { quit?: unknown };
const scope = globalThis as unknown as {
  window: TestWindow;
  document: { documentElement: { lang: string } };
  fetch(
    url: string,
    init?: RequestInit,
  ): Promise<Pick<Response, "ok" | "json">>;
};
const globals = ["window", "document", "fetch"].map(
  (key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)] as const,
);

const snap = (overrides: Partial<Snapshot> = {}): Snapshot => ({
  version: "0.1.0",
  componentVersion: "1.0.0",
  demo: true,
  helper: "installed",
  preferences: { interval: 10, notify: true, reconnect: false, startup: false },
  vpns: [],
  ...overrides,
});

function ipcTransport(lang = "en-US") {
  const posted: string[] = [];
  let closed = false;
  const win: TestWindow = {
    close() {
      closed = true;
    },
    ipc: { postMessage: (body) => posted.push(body) },
  };
  scope.window = win;
  scope.document = { documentElement: { lang } };
  return {
    posted,
    closed: () => closed,
    reply(make: (id: string) => WireReply) {
      const { id } = JSON.parse(posted[posted.length - 1]);
      if (!win.__vpntReply)
        throw new Error("bridge receiver was not registered");
      win.__vpntReply(make(id) as Reply);
    },
  };
}

afterEach(() => {
  for (const [key, descriptor] of globals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else Reflect.deleteProperty(globalThis, key);
  }
});

test("sem ids: o pedido não carrega confirmed_ids e o confirm leva os alvos do ator", async () => {
  const t = ipcTransport();
  const promise = invokeQuit();
  const body = JSON.parse(t.posted[0]);
  expect(body.command).toEqual({ type: "request_quit" });
  expect(body.command.confirmed_ids).toBeUndefined();
  expect(body.locale).toBe("en-US");
  expect(typeof body.id).toBe("string");
  t.reply((id) => ({
    id,
    snapshot: snap(),
    quit: {
      type: "confirm",
      targets: [
        { id: "one", name: "Fixture" },
        { id: "tw-o", name: "Second" },
      ],
    },
  }));
  const result = await promise;
  expect(result.quit).toEqual({
    type: "confirm",
    targets: [
      { id: "one", name: "Fixture" },
      { id: "tw-o", name: "Second" },
    ],
  });
  expect(result.snapshot.demo).toBe(true);
  expect(t.closed()).toBe(false);
});

test("com ids: encaminha exatamente os ids do diálogo", async () => {
  const t = ipcTransport();
  const promise = invokeQuit(["one", "tw-o"]);
  const body = JSON.parse(t.posted[0]);
  expect(body.command).toEqual({
    type: "request_quit",
    confirmed_ids: ["one", "tw-o"],
  });
  t.reply((id) => ({
    id,
    snapshot: snap(),
    quit: { type: "confirm", targets: [{ id: "one", name: "Fixture" }] },
  }));
  const result = await promise;
  expect(result.quit.type).toBe("confirm");
});

test("lista confirmada vazia é encaminhada como []", async () => {
  const t = ipcTransport();
  const promise = invokeQuit([]);
  const body = JSON.parse(t.posted[0]);
  expect(body.command).toEqual({ type: "request_quit", confirmed_ids: [] });
  t.reply((id) => ({ id, snapshot: snap(), quit: { type: "exit" } }));
  const result = await promise;
  expect(result.quit).toEqual({ type: "exit" });
});

test("exit: resultado interno, sem tentar encerrar a janela via JS", async () => {
  const t = ipcTransport();
  const promise = invokeQuit();
  t.reply((id) => ({ id, snapshot: snap(), quit: { type: "exit" } }));
  const result = await promise;
  expect(result.quit).toEqual({ type: "exit" });
  expect(t.closed()).toBe(false);
});

test("erro de resposta propaga a causa do reply", async () => {
  const t = ipcTransport();
  const promise = invokeQuit();
  t.reply((id) => ({ id, error: "unavailable", detail: "helper refused" }));
  await expect(promise).rejects.toMatchObject({
    message: "unavailable",
    detail: "helper refused",
  });
});

test("reply de erro nunca carrega exit", async () => {
  const t = ipcTransport();
  const promise = invokeQuit();
  t.reply((id) => ({
    id,
    error: "unavailable",
    quit: { type: "exit" },
  }));
  await expect(promise).rejects.toThrow("unavailable");
});

test("só o reply com o mesmo id resolve o pedido", async () => {
  const t = ipcTransport();
  const promise = invokeQuit();
  // Reply with a foreign id first: dropped silently, no window side effects.
  t.reply(() => ({
    id: "ui-foreign",
    snapshot: snap(),
    quit: { type: "exit" },
  }));
  t.reply((id) => ({
    id,
    snapshot: snap(),
    quit: { type: "confirm", targets: [{ id: "one", name: "Fixture" }] },
  }));
  const result = await promise;
  expect(result.quit.type).toBe("confirm");
});

describe("invalid_reply", () => {
  for (const [label, make] of [
    ["tipo desconhecido", () => ({ type: "close" })],
    ["quit como string", () => "exit"],
    [
      "confirm com targets não-array",
      () => ({ type: "confirm", targets: "one" }),
    ],
    ["confirm sem alvos", () => ({ type: "confirm", targets: [] })],
    [
      "confirm com id inválido",
      () => ({
        type: "confirm",
        targets: [{ id: "one!", name: "Fixture" }],
      }),
    ],
    [
      "confirm com id repetido",
      () => ({
        type: "confirm",
        targets: [
          { id: "one", name: "Fixture" },
          { id: "one", name: "Other" },
        ],
      }),
    ],
    [
      "confirm com nome vazio",
      () => ({
        type: "confirm",
        targets: [{ id: "one", name: "  " }],
      }),
    ],
    [
      "confirm com nome não textual",
      () => ({
        type: "confirm",
        targets: [{ id: "one", name: 42 }],
      }),
    ],
    ["sem mark de quit", () => undefined],
  ] as Array<[string, () => unknown]>) {
    test(`${label}: rejeitado`, async () => {
      const t = ipcTransport();
      const promise = invokeQuit();
      t.reply((id) => {
        const quit = make();
        return {
          id,
          snapshot: snap(),
          ...(quit === undefined ? {} : { quit }),
        };
      });
      await expect(promise).rejects.toThrow("invalid_reply");
    });
  }

  for (const [label, make] of [
    ["exit sem snapshot", () => ({ type: "exit" })],
    [
      "confirm sem snapshot",
      () => ({ type: "confirm", targets: [{ id: "one", name: "Fixture" }] }),
    ],
  ] as Array<[string, () => unknown]>) {
    test(`${label}: rejeitado`, async () => {
      const t = ipcTransport();
      const promise = invokeQuit();
      t.reply((id) => ({
        id,
        quit: make(),
      }));
      await expect(promise).rejects.toThrow("invalid_reply");
    });
  }
});

test("preview HTTP: o mesmo envelope é enviado e o confirm é devolvido", async () => {
  const restore = withAbortSignal();
  try {
    const posted: { url: unknown; body: string }[] = [];
    scope.window = {};
    scope.document = { documentElement: { lang: "pt-BR" } };
    scope.fetch = async (url, init) => {
      const body = typeof init?.body === "string" ? init.body : "";
      posted.push({ url, body });
      return {
        ok: true,
        json: async () => ({
          id: JSON.parse(body).id,
          snapshot: snap(),
          quit: {
            type: "confirm",
            targets: [{ id: "one", name: "Fixture" }],
          },
        }),
      };
    };
    const result = await invokeQuit(["one"]);
    expect(posted[0].url).toBe("/api/command");
    expect(JSON.parse(posted[0].body).locale).toBe("pt-BR");
    expect(result.quit.type).toBe("confirm");
  } finally {
    restore();
  }
});

test("preview HTTP: resposta não-ok vira backend_unavailable", async () => {
  const restore = withAbortSignal();
  try {
    scope.window = {};
    scope.document = { documentElement: { lang: "en-US" } };
    scope.fetch = async () => ({ ok: false, json: async () => ({}) });
    await expect(invokeQuit()).rejects.toThrow("backend_unavailable");
  } finally {
    restore();
  }
});

test("invoke continua a devolver somente o snapshot para comandos existentes", async () => {
  const t = ipcTransport();
  const promise = invoke({ type: "get_snapshot" });
  t.reply((id) => ({ id, snapshot: snap(), quit: { type: "exit" } }));
  const result = await promise;
  expect(result.version).toBe("0.1.0");
  expect("quit" in result).toBe(false);
});

test("os orçamentos do IPC são 120 s para Quit e 10 s para snapshot", async () => {
  ipcTransport();
  const originalTimer = globalThis.setTimeout;
  const inactiveTimer = originalTimer(() => {}, 0);
  clearTimeout(inactiveTimer);
  const timers: { delay: number; fire: () => void }[] = [];
  globalThis.setTimeout = ((handler: TimerHandler, delay?: number) => {
    if (typeof handler !== "function")
      throw new Error("expected a timer callback");
    timers.push({ delay: delay ?? 0, fire: () => handler() });
    return inactiveTimer;
  }) as unknown as typeof setTimeout;
  let quit: ReturnType<typeof invokeQuit>;
  let snapshot: ReturnType<typeof invoke>;
  try {
    quit = invokeQuit();
    snapshot = invoke({ type: "get_snapshot" });
  } finally {
    globalThis.setTimeout = originalTimer;
  }
  const expired = Promise.allSettled([quit, snapshot]);
  for (const timer of timers) timer.fire();
  expect(await expired).toMatchObject([
    { status: "rejected", reason: { message: "backend_unavailable" } },
    { status: "rejected", reason: { message: "backend_unavailable" } },
  ]);
  expect(timers.map((timer) => timer.delay)).toEqual([120_000, 10_000]);
});

test("mantém o nome Unicode aceito pelo perfil", async () => {
  const t = ipcTransport();
  const request = invokeQuit();
  const targets = [{ id: "one", name: "\uFEFF" }];
  t.reply((id) => ({
    id,
    snapshot: snap(),
    quit: { type: "confirm", targets },
  }));
  await expect(request).resolves.toMatchObject({
    quit: { type: "confirm", targets },
  });
});
