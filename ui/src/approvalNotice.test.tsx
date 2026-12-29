import { describe, expect, test } from "bun:test";
import { isValidElement, type ReactElement, type ReactNode } from "react";
import { VpnCardBody } from "./components/VpnCard";
import { translate } from "./i18n";
import type { Command, VpnView } from "./model";
import type { Run } from "./navigation";

/* The approval terminal (`approval_not_received` on a credentials_rejected
   attempt — the pair the producer in native/ovpn.rs emits) renders the
   native catalog's terminal title and body with the profile name, and
   offers the same "try again" action as the other terminal failures.
   Texts are asserted as literals in both languages so mapping the code
   back to the generic dropped or credential reason fails here. The tray
   catalog parity for the approval-wait state lives in tray.test.ts. */

const profile: VpnView["profile"] = {
  id: "approval-fixture",
  name: "FixtureVPN",
  kind: "ovpn",
  gateway: "vpn.example.test",
  username: "fixture",
  networks: ["192.0.2.0/24"],
  port: 1194,
  certificate: "",
  probeHost: "192.0.2.1",
  probePort: 8443,
  probeMethod: "ping_tcp",
};

const approvalTerminal: VpnView = {
  profile,
  state: "credentials_rejected",
  cleaning: false,
  cleanupVerifying: false,
  hasPassword: true,
  hasPsk: true,
  log: [],
  failure: { code: "approval_not_received", step: "tunnel" },
};

type Props = Record<string, unknown> & { children?: ReactNode };
const props = (element: ReactElement): Props => element.props as Props;

function walk(node: ReactNode, visit: (element: ReactElement) => void) {
  if (Array.isArray(node)) {
    for (const child of node) walk(child, visit);
    return;
  }
  if (typeof node !== "object" || node === null || !isValidElement(node))
    return;
  visit(node);
  walk(props(node).children, visit);
}

function textOf(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (typeof node === "object" && node !== null && isValidElement(node))
    return textOf(props(node).children);
  return "";
}

function buttons(tree: ReactNode): ReactElement[] {
  const found: ReactElement[] = [];
  walk(tree, (element) => {
    if (element.type === "button") found.push(element);
  });
  return found;
}

function card(
  vpn: VpnView,
  locale: "pt-BR" | "en-US",
): { tree: ReactNode; commands: Command[] } {
  const commands: Command[] = [];
  const run: Run = async (command) => {
    commands.push(command);
    return true;
  };
  const tree = VpnCardBody({
    vpn,
    t: (key, values) => translate(locale, key, values),
    run,
    navigate: () => {},
    secrets: () => {},
  });
  return { tree, commands };
}

function actionsButton(tree: ReactNode, label: string): ReactElement {
  const found = buttons(tree).filter((button) => textOf(button) === label);
  expect(found).toHaveLength(1);
  return found[0];
}

describe("aprovação não recebida no card", () => {
  test("pt-BR: título e corpo do catálogo nativo com o nome do perfil e Tentar de novo", () => {
    const { tree, commands } = card(approvalTerminal, "pt-BR");
    const text = textOf(tree);
    expect(text).toContain("Aprovação não recebida");
    expect(text).toContain(
      "Nenhuma aprovação foi recebida para FixtureVPN. Inicie outra tentativa no VPN Tray.",
    );
    expect(text).not.toContain("A conexão caiu");
    const primary = actionsButton(tree, "Tentar de novo");
    const handler = props(primary).onClick as () => void;
    handler();
    expect(commands).toEqual([{ type: "reconnect", id: "approval-fixture" }]);
  });

  test("en-US: native terminal title and body with the profile name and Try again", () => {
    const { tree, commands } = card(approvalTerminal, "en-US");
    const text = textOf(tree);
    expect(text).toContain("Approval not received");
    expect(text).toContain(
      "No approval was received for FixtureVPN. Start another attempt in VPN Tray.",
    );
    expect(text).not.toContain("Connection dropped");
    const primary = actionsButton(tree, "Try again");
    const handler = props(primary).onClick as () => void;
    handler();
    expect(commands).toEqual([{ type: "reconnect", id: "approval-fixture" }]);
  });

  test("outra falha dropped segue o texto genérico e Reconectar", () => {
    const { tree } = card(
      {
        ...approvalTerminal,
        state: "dropped",
        failure: { code: "backend_failure", step: "tunnel" },
      },
      "en-US",
    );
    const text = textOf(tree);
    expect(text).toContain("Could not connect: failed at tunnel. See the Log.");
    expect(text).not.toContain("Approval not received");
    actionsButton(tree, "Reconnect");
  });

  test("senha salva negada pelo sistema tem texto próprio nos dois idiomas", () => {
    const denied: VpnView = {
      ...approvalTerminal,
      state: "dropped",
      failure: { code: "permission_denied", step: "profile" },
    };
    const english = textOf(card(denied, "en-US").tree);
    expect(english).toContain(
      "The system denied access to the saved password. Try again and allow access.",
    );
    expect(english).not.toContain("failed at");
    expect(textOf(card(denied, "pt-BR").tree)).toContain(
      "O sistema negou o acesso à senha salva. Tente de novo e permita o acesso.",
    );
    // The component refuses with the same code at a step of its own.
    const refused: VpnView = {
      ...denied,
      failure: { code: "permission_denied", step: "runtime" },
    };
    expect(textOf(card(refused, "en-US").tree)).toContain(
      "Could not connect: failed at VPN component. See the Log.",
    );
  });

  test("permission_denied no túnel segue o texto genérico, não o da senha salva", () => {
    const denied: VpnView = {
      ...approvalTerminal,
      state: "dropped",
      failure: { code: "permission_denied", step: "tunnel" },
    };
    const english = textOf(card(denied, "en-US").tree);
    expect(english).toContain(
      "Could not connect: failed at tunnel. See the Log.",
    );
    expect(english).not.toContain(
      "The system denied access to the saved password. Try again and allow access.",
    );
    const portuguese = textOf(card(denied, "pt-BR").tree);
    expect(portuguese).toContain(
      "Não foi possível ligar: falhou em túnel. Veja o Log.",
    );
    expect(portuguese).not.toContain(
      "O sistema negou o acesso à senha salva. Tente de novo e permita o acesso.",
    );
  });

  test("credentials_rejected com invalid_secret mantém o texto de credencial recusada", () => {
    const { tree } = card(
      {
        ...approvalTerminal,
        failure: { code: "invalid_secret", step: "tunnel" },
      },
      "en-US",
    );
    const text = textOf(tree);
    expect(text).toContain("Certificate authentication was rejected.");
    expect(text).not.toContain("Approval not received");
    expect(text).not.toContain("No approval was received");
    actionsButton(tree, "Try again");
  });
});
