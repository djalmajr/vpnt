import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { T } from "./components/common";
import { VpnCard } from "./components/VpnCard";
import { translate } from "./i18n";
import type { FailureView, VpnView } from "./model";

for (const locale of ["pt-BR", "en-US"] as const) {
  for (const state of [
    "gateway_timeout",
    "credentials_rejected",
    "dropped",
    "missing_program",
  ] as const) {
    test(`${locale} ${state}: cleanup keeps the failure visible and disables actions until complete`, () => {
      const t: T = (key, values) => translate(locale, key, values);
      const vpn: VpnView = {
        profile: {
          id: "fixture",
          name: "Fixture",
          kind: "ipsec",
          gateway: "vpn.example.test",
          username: "fixture",
          networks: [],
          port: 500,
          certificate: "",
          probeHost: "192.0.2.1",
          probePort: 8443,
          probeMethod: "tcp",
        },
        state,
        cleaning: true,
        cleanupVerifying: false,
        hasPassword: true,
        hasPsk: true,
        log: [],
      };
      const render = (cleaning: boolean) =>
        renderToStaticMarkup(
          createElement(VpnCard, {
            vpn: { ...vpn, cleaning },
            t,
            run: async () => true,
            navigate: () => {},
            secrets: () => {},
          }),
        );
      const pending = render(true);
      expect(pending).toContain(t(`state.${state}`));
      expect(pending).toContain(t("cleanupHint"));
      expect(pending).not.toContain(t("state.disconnecting"));
      expect(pending).not.toContain(`>${t("disconnect")}<`);
      expect(pending).toMatch(/aria-disabled="true"[^>]*class="switch[^"]*"/);
      expect(pending).not.toMatch(/disabled=""[^>]*class="switch[^"]*"/);
      // The Notice action stays in the tab order, inert and described by the
      // cleanup status instead of natively disabled.
      const id = pending.match(/<p id="([^"]+)" role="status">/)?.[1];
      expect(id).toBeTruthy();
      expect(pending).toContain(
        `${state === "missing_program" ? 'type="button"' : 'class="primary"'} aria-disabled="true" aria-describedby="${id}"`,
      );
      expect(pending).not.toMatch(/class="primary" disabled=""/);
      const ready = render(false);
      expect(ready).toContain(t(`state.${state}`));
      expect(ready).not.toContain(t("cleanupHint"));
      if (state !== "missing_program")
        expect(ready).not.toMatch(
          /aria-disabled="true"[^>]*class="switch[^"]*"/,
        );
      else
        expect(ready).toMatch(/aria-disabled="true"[^>]*class="switch[^"]*"/);
      expect(ready).not.toMatch(/class="primary" disabled=""/);
      if (state !== "missing_program")
        expect(ready).not.toContain("aria-disabled");
    });
  }
}

for (const locale of ["pt-BR", "en-US"] as const) {
  test(`${locale}: dropped reason and log step`, async () => {
    const { Log } = await import("./screens/Log");
    const t: T = (key, values) => translate(locale, key, values);
    const vpn: VpnView = {
      profile: {
        id: "fixture",
        name: "Fixture",
        kind: "ssl",
        gateway: "vpn.example.com",
        username: "fixture",
        networks: [],
        port: 443,
        certificate: "",
        probeHost: "corp.example.com",
        probePort: 443,
        probeMethod: "tcp",
      },
      state: "dropped",
      cleaning: false,
      cleanupVerifying: false,
      hasPassword: true,
      hasPsk: false,
      log: [],
    };
    const renderCard = (value: VpnView) =>
      renderToStaticMarkup(
        createElement(VpnCard, {
          vpn: value,
          t,
          run: async () => true,
          navigate: () => {},
          secrets: () => {},
        }),
      );
    expect(renderCard(vpn)).toContain(t("droppedHint"));
    const failure = { code: "backend_failure", step: "routes" as const };
    const withFailure = {
      ...vpn,
      failure,
      log: [{ timestamp: 1, state: "dropped" as const, failure }],
    };
    expect(renderCard(withFailure)).toContain(
      t("failedAtHint", { step: t("step.routes") }),
    );
    expect(
      renderCard({ ...vpn, failure: { ...failure, step: "health" } }),
    ).toContain(t("droppedHint"));
    const log = renderToStaticMarkup(
      createElement(Log, {
        snapshot: {
          version: "test",
          componentVersion: "1.0.0",
          demo: false,
          helper: "installed",
          preferences: {
            interval: 10,
            notify: false,
            reconnect: false,
            startup: false,
          },
          vpns: [withFailure],
        },
        id: "fixture",
        navigate: () => {},
        run: async () => true,
        t,
        locale,
      }),
    );
    expect(log).toContain(`${t("state.dropped")} · ${t("step.routes")}`);
  });
}

const fixtures = {
  profile: {
    id: "fixture",
    name: "Fixture",
    kind: "ipsec" as const,
    gateway: "vpn.example.test",
    username: "fixture",
    networks: [],
    port: 500,
    certificate: "",
    probeHost: "192.0.2.1",
    probePort: 8443,
    probeMethod: "tcp" as const,
  },
};

const linuxFailure = (code: string, step: "routes" | "tunnel" = "routes") => ({
  code,
  step,
});

for (const locale of ["pt-BR", "en-US"] as const) {
  const renderLinux = (vpn: VpnView) =>
    renderToStaticMarkup(
      createElement(VpnCard, {
        vpn,
        t: (key, values) => translate(locale, key, values),
        run: async () => true,
        navigate: () => {},
        secrets: () => {},
        dismiss: () => {},
      }),
    );
  const escaped = (value: string) =>
    value
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/'/g, "&#x27;");
  const droppedCard = (code: string, cleaning = false): VpnView => ({
    profile: { ...fixtures.profile },
    state: "dropped",
    cleaning,
    cleanupVerifying: false,
    hasPassword: true,
    hasPsk: true,
    log: [],
    failure: linuxFailure(code),
  });

  test(`${locale} dropped policy_reapproval_required on ipsec: shows the ipsec command without a range`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const html = renderLinux(droppedCard("policy_reapproval_required"));
    expect(html).toContain(escaped(t("reaprovalHint")));
    expect(html).toContain(
      escaped(
        locale === "pt-BR"
          ? "A política de rede desta VPN ainda não foi aprovada, ou o perfil mudou depois. Rode no terminal"
          : "This VPN's network policy is not approved yet, or the profile changed since. Run in a terminal",
      ),
    );
    expect(html).not.toContain(t("failedAtHint", { step: t("step.routes") }));
    expect(html).not.toContain(t("droppedHint"));
    expect(html).toMatch(/<code>[^<]*<\/code>/);
    // The ipsec command shows the placeholder only — never the profile's
    // data — and never mentions a Fortinet range.
    expect(html).toContain(escaped(t("reaprovalCommandIpsec")));
    expect(html).toContain(
      "&lt;id&gt; | sudo /usr/lib/vpnt/vpnt-tunneld policy apply",
    );
    expect(html).not.toContain("--fortinet-local-cidr");
    expect(html).not.toContain("&lt;range&gt;");
    expect(html).not.toContain("&lt;faixa&gt;");
    expect(html).not.toContain(t("reaprovalCommand"));
    expect(html).not.toContain("vpn.example.test");
    // Cleanup blocks the action exactly like any other dropped notice.
    const cleaning = renderLinux(
      droppedCard("policy_reapproval_required", true),
    );
    expect(cleaning).toContain(t("cleanupHint"));
  });

  test(`${locale} dropped policy_reapproval_required on ssl: shows the fortinet command`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const html = renderLinux({
      ...droppedCard("policy_reapproval_required"),
      profile: { ...fixtures.profile, kind: "ssl", port: 443 },
    });
    expect(html).toContain(escaped(t("reaprovalHint")));
    expect(html).toContain(
      escaped(
        locale === "pt-BR"
          ? "A política de rede desta VPN ainda não foi aprovada, ou o perfil mudou depois. Rode no terminal"
          : "This VPN's network policy is not approved yet, or the profile changed since. Run in a terminal",
      ),
    );
    expect(html).toContain(escaped(t("reaprovalCommand")));
    expect(html).toContain("&lt;id&gt;");
    expect(html).toContain(
      locale === "pt-BR" ? "&lt;faixa&gt;" : "&lt;range&gt;",
    );
    expect(html).not.toContain(t("reaprovalCommandIpsec"));
    expect(html).not.toContain("vpn.example.test");
  });

  test(`${locale} dropped fortinet_local_address_denied: specific reason only`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const html = renderLinux(droppedCard("fortinet_local_address_denied"));
    expect(html).toContain(t("addressDeniedHint"));
    expect(html).not.toContain(t("failedAtHint", { step: t("step.routes") }));
    expect(html).not.toContain(t("droppedHint"));
    expect(html).not.toContain(t("reaprovalHint"));
  });

  test(`${locale} dropped tunnel_lease_present: the generic hint replaces the reason`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const html = renderLinux(droppedCard("tunnel_lease_present"));
    expect(html).toContain(t("leaseHint"));
    expect(html).not.toContain(t("failedAtHint", { step: t("step.routes") }));
    expect(html).not.toContain(t("droppedHint"));
  });

  test(`${locale} dropped tunnel_lease_present: the notice names no VPN`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    // The backend does not identify which lease caused the failure, so the
    // rendered notice names no VPN: not a competing profile, and not even
    // this card's own name, which stays only in the card identity.
    const notice = (html: string) => html.split('class="notice ')[1] ?? "";
    const html = renderLinux(droppedCard("tunnel_lease_present"));
    expect(html).toContain(t("leaseHint"));
    expect(notice(html)).not.toContain(fixtures.profile.name);
    // Even a profile name that looks like markup never reaches the notice,
    // raw or escaped.
    const hostile = "<img src=x onerror=alert(1)>";
    const hostileHtml = renderLinux({
      ...droppedCard("tunnel_lease_present"),
      profile: { ...fixtures.profile, name: hostile },
    });
    expect(hostileHtml).toContain(t("leaseHint"));
    expect(notice(hostileHtml)).not.toContain(hostile);
    expect(notice(hostileHtml)).not.toContain(escaped(hostile));
  });

  test(`${locale} dropped fortinet_route_conflict: specific reason only`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const html = renderLinux(droppedCard("fortinet_route_conflict"));
    expect(html).toContain(t("routeConflictHint"));
    expect(html).not.toContain(t("failedAtHint", { step: t("step.routes") }));
    expect(html).not.toContain(t("droppedHint"));
  });

  test(`${locale} dropped vpn_path_conflict: the other VPN reason only`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const html = renderLinux(droppedCard("vpn_path_conflict"));
    expect(html).toContain(t("vpnPathConflictHint"));
    expect(html).not.toContain(t("failedAtHint", { step: t("step.routes") }));
    expect(html).not.toContain(t("droppedHint"));
    expect(html).not.toContain(t("routeConflictHint"));
  });

  test(`${locale}: previous states keep the previous notice for unknown or unrelated codes`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const backendFailure = renderLinux(droppedCard("backend_failure"));
    expect(backendFailure).toContain(
      t("failedAtHint", { step: t("step.routes") }),
    );
    expect(backendFailure).not.toContain(t("leaseHint"));
    const unrelated = renderLinux(droppedCard("some_other_code"));
    expect(unrelated).toContain(t("failedAtHint", { step: t("step.routes") }));
    const noFailure = renderLinux({
      profile: { ...fixtures.profile },
      state: "dropped",
      cleaning: false,
      cleanupVerifying: false,
      hasPassword: true,
      hasPsk: true,
      log: [],
    });
    expect(noFailure).toContain(t("droppedHint"));
  });

  test(`${locale}: the four Linux notices keep the dismiss control, the primary action and a secondary`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const codes = [
      "policy_reapproval_required",
      "fortinet_local_address_denied",
      "tunnel_lease_present",
      "fortinet_route_conflict",
    ] as const;
    for (const code of codes) {
      const html = renderLinux(droppedCard(code));
      expect(html).toMatch(
        /class="icon-button notice-dismiss" aria-label="[^"]+"/,
      );
      expect(html).toMatch(/<button[^>]*class="primary"/);
      // Actions stay the two existing ones: no control suggests the app applies the policy.
      const actions = html.split('class="actions"').slice(1)[0] ?? "";
      expect(actions.match(/<button/g) ?? []).toHaveLength(2);
      expect(actions).toContain(t("reconnect"));
      expect(actions).toContain(t("viewLog"));
    }
  });

  test(`${locale}: cleaning still blocks the action for a Linux notice`, () => {
    const t: T = (key, values) => translate(locale, key, values);
    const html = renderLinux(droppedCard("tunnel_lease_present", true));
    expect(html).toContain(t("cleanupHint"));
    expect(html).toMatch(
      /class="primary"[^>]*aria-disabled="true" aria-describedby="cleanup-fixture"/,
    );
    expect(html).not.toMatch(/class="primary" disabled=""/);
  });
}

for (const locale of ["pt-BR", "en-US"] as const) {
  const t: T = (key, values) => translate(locale, key, values);
  const conflict = { address: "10.0.0.5", interface: "en0" };
  const renderDropped = (failure?: FailureView): string =>
    renderToStaticMarkup(
      createElement(VpnCard, {
        vpn: {
          profile: { ...fixtures.profile },
          state: "dropped",
          cleaning: false,
          cleanupVerifying: false,
          hasPassword: true,
          hasPsk: true,
          log: [],
          failure,
        },
        t,
        run: async () => true,
        navigate: () => {},
        secrets: () => {},
      }),
    );

  test(`${locale} dropped tunnel failure with conflict: names the address and the interface`, () => {
    const html = renderDropped({
      code: "backend_failure",
      step: "tunnel",
      conflict,
    });
    expect(html).toContain(
      t("addressInUseHint", {
        address: conflict.address,
        interface: conflict.interface,
      }),
    );
    expect(html).not.toContain(t("failedAtHint", { step: t("step.tunnel") }));
    expect(html).not.toContain(t("droppedHint"));
    // The values render as text only: hostile markup never reaches the
    // notice raw, only escaped.
    const hostile = renderDropped({
      code: "backend_failure",
      step: "tunnel",
      conflict: { address: "<img src=x onerror=alert(1)>", interface: "en0" },
    });
    expect(hostile).not.toContain("<img src=x");
    expect(hostile).toContain("&lt;img src=x onerror=alert(1)&gt;");
  });

  test(`${locale} dropped tunnel failure without conflict: keeps the generic hint`, () => {
    const html = renderDropped({ code: "backend_failure", step: "tunnel" });
    expect(html).toContain(t("failedAtHint", { step: t("step.tunnel") }));
    expect(html).not.toContain(
      t("addressInUseHint", {
        address: conflict.address,
        interface: conflict.interface,
      }),
    );
    expect(html).not.toContain(t("droppedHint"));
  });

  test(`${locale} dropped health failure with conflict: keeps the dropped hint`, () => {
    const html = renderDropped({
      code: "backend_failure",
      step: "health",
      conflict,
    });
    expect(html).toContain(t("droppedHint"));
    expect(html).not.toContain(
      t("addressInUseHint", {
        address: conflict.address,
        interface: conflict.interface,
      }),
    );
    expect(html).not.toContain(t("failedAtHint", { step: t("step.health") }));
  });

  test(`${locale} Linux conflict code wins over the address hint`, () => {
    const html = renderDropped({
      code: "fortinet_route_conflict",
      step: "tunnel",
      conflict,
    });
    expect(html).toContain(t("routeConflictHint"));
    expect(html).not.toContain(
      t("addressInUseHint", {
        address: conflict.address,
        interface: conflict.interface,
      }),
    );
  });

  test(`${locale} Log names the vpn_path_conflict reason`, async () => {
    const { Log } = await import("./screens/Log");
    const failure = { code: "vpn_path_conflict", step: "routes" as const };
    const vpn: VpnView = {
      profile: { ...fixtures.profile },
      state: "dropped",
      cleaning: false,
      cleanupVerifying: false,
      hasPassword: true,
      hasPsk: true,
      log: [{ timestamp: 7, state: "dropped" as const, failure }],
      failure,
    };
    const html = renderToStaticMarkup(
      createElement(Log, {
        snapshot: {
          version: "test",
          componentVersion: "1.0.0",
          demo: false,
          helper: "installed",
          preferences: {
            interval: 10,
            notify: false,
            reconnect: false,
            startup: false,
          },
          vpns: [vpn],
        },
        id: "fixture",
        navigate: () => {},
        run: async () => true,
        t,
        locale,
      }),
    );
    expect(html).toContain(t("vpnPathConflictHint"));
    expect(html).toContain(`${t("state.dropped")} · ${t("step.routes")}`);
  });

  for (const [code, key] of [
    ["token_module_missing", "tokenModuleMissing"],
    ["token_module_refused", "tokenModuleRefused"],
  ] as const) {
    test(`${locale} dropped ${code}: names the module reason and keeps the actions`, () => {
      const html = renderDropped({ code, step: "tunnel" });
      expect(html).toContain(t(key));
      expect(html).not.toContain(t("failedAtHint", { step: t("step.tunnel") }));
      expect(html).not.toContain(t("droppedHint"));
      const actions = html.split('class="actions"').slice(1)[0] ?? "";
      expect(actions.match(/<button/g) ?? []).toHaveLength(2);
      expect(actions).toContain(t("reconnect"));
      expect(actions).toContain(t("viewLog"));
      // The other module reason never shows for this code.
      expect(html).not.toContain(
        t(
          key === "tokenModuleMissing"
            ? "tokenModuleRefused"
            : "tokenModuleMissing",
        ),
      );
    });
  }

  test(`${locale} dropped fortinet_login_interrupted: names the interrupted login and keeps the actions`, () => {
    const html = renderDropped({
      code: "fortinet_login_interrupted",
      step: "tunnel",
    });
    expect(html).toContain(t("fortinetLoginInterrupted"));
    expect(html).not.toContain(t("failedAtHint", { step: t("step.tunnel") }));
    expect(html).not.toContain(t("droppedHint"));
    const actions = html.split('class="actions"').slice(1)[0] ?? "";
    expect(actions.match(/<button/g) ?? []).toHaveLength(2);
    expect(actions).toContain(t("reconnect"));
    expect(actions).toContain(t("viewLog"));
  });

  test(`${locale}: the Log line names the interrupted Fortinet login`, async () => {
    const { Log } = await import("./screens/Log");
    const vpn: VpnView = {
      profile: { ...fixtures.profile, kind: "ssl" as const, port: 443 },
      state: "dropped",
      cleaning: false,
      cleanupVerifying: false,
      hasPassword: true,
      hasPsk: true,
      log: [
        {
          timestamp: 1,
          state: "dropped",
          failure: { code: "fortinet_login_interrupted", step: "tunnel" },
        },
      ],
    };
    const html = renderToStaticMarkup(
      createElement(Log, {
        snapshot: {
          version: "test",
          componentVersion: "1.0.0",
          demo: false,
          helper: "installed",
          preferences: {
            interval: 10,
            notify: false,
            reconnect: false,
            startup: false,
          },
          vpns: [vpn],
        },
        id: "fixture",
        navigate: () => {},
        run: async () => true,
        t,
        locale,
      }),
    );
    expect(html).toContain(
      `${t("state.dropped")} · ${t("step.tunnel")} · ${t("fortinetLoginInterrupted")}`,
    );
    expect(html).not.toContain(t("failedAtHint", { step: t("step.tunnel") }));
  });

  test(`${locale}: the Log line names which token-module reason dropped it`, async () => {
    const { Log } = await import("./screens/Log");
    const vpn: VpnView = {
      profile: { ...fixtures.profile },
      state: "dropped",
      cleaning: false,
      cleanupVerifying: false,
      hasPassword: true,
      hasPsk: true,
      log: [
        {
          timestamp: 1,
          state: "dropped",
          failure: { code: "token_module_refused", step: "tunnel" },
        },
      ],
    };
    const html = renderToStaticMarkup(
      createElement(Log, {
        snapshot: {
          version: "test",
          componentVersion: "1.0.0",
          demo: false,
          helper: "installed",
          preferences: {
            interval: 10,
            notify: false,
            reconnect: false,
            startup: false,
          },
          vpns: [vpn],
        },
        id: "fixture",
        navigate: () => {},
        run: async () => true,
        t,
        locale,
      }),
    );
    expect(html).toContain(
      `${t("state.dropped")} · ${t("step.tunnel")} · ${t("tokenModuleRefused")}`,
    );
    expect(html).not.toContain(t("tokenModuleMissing"));
  });
}
