export const states = [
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
] as const;
export type ConnectionState = (typeof states)[number];
export type VpnKind = "ipsec" | "ssl" | "ovpn";
export type OvpnSettings = {
  certificateId: string;
  module: string;
  tls: "pkcs1_only" | "any";
};
export type OvpnInspection = {
  name: string | null;
  gateway: string;
  port: number;
};
export type TokenCertificate = {
  id: string;
  subject?: string;
  issuer?: string;
  notBefore?: string;
  notAfter?: string;
};
export type Profile = {
  id: string;
  name: string;
  kind: VpnKind;
  ovpn?: OvpnSettings;
  gateway: string;
  username: string;
  networks: string[];
  dnsDomains?: string[];
  port: number;
  certificate: string;
  probeHost: string;
  probePort: number;
  probeMethod: "ping_tcp" | "tcp";
};
export type FailureStep =
  | "profile"
  | "runtime"
  | "egress"
  | "spawn"
  | "tunnel"
  | "routes"
  | "dns"
  | "verify"
  | "health";
export type FailureView = {
  code: string;
  step: FailureStep;
  /** Set when the backend reports the assigned address is already in use on
   * another interface; absent on every other failure. */
  conflict?: { address: string; interface: string };
};
export type TunnelTest = "running" | "passed" | "no_response";
export type VpnView = {
  cleaning: boolean;
  cleanupVerifying: boolean;
  profile: Profile;
  /** Number of the profile's current connection attempt. The app always
   * sends it; no screen reads it. */
  attempt?: number;
  state: ConnectionState;
  failure?: FailureView;
  noticeDismissed?: boolean;
  /** Unix seconds of the next automatic attempt of a dropped VPN; absent
   * when nothing is waiting. */
  retryAt?: number;
  /** The tunnel test the person asked for: running, or its result for a
   * short time. */
  test?: TunnelTest;
  hasPassword: boolean;
  hasPsk: boolean;
  log: {
    timestamp: number;
    state: ConnectionState;
    failure?: FailureView;
    /** The result of a test the person asked for, not a change of state. */
    test?: Exclude<TunnelTest, "running">;
  }[];
};
export type NativePreferences = {
  interval: 10 | 30 | 60;
  notify: boolean;
  reconnect: boolean;
  startup: boolean;
};
/** Evidence of one explicit `inspect_ovpn_route` request, published by the
 * broker inside the snapshot. The UI shows it only while it still answers the
 * request being made (selected profile and destination); `ready` carries the
 * three independent readings, each optional and possibly `unknown`. */
export type OvpnRouteDiagnostic = {
  profileId: string;
  destination: string;
  status: "pending" | "ready" | "unavailable";
  interface?: string | null;
  coverage?: "unknown" | "not_observed" | "covered" | "not_covered";
  configuration?:
    | "unknown"
    | "not_attempted"
    | "parser_rejected"
    | "local_rejected"
    | "helper_rejected"
    | "applied"
    | "withdrawn";
};
/** What the app knows about a new version. The host decides everything here,
 * `notice` included: the UI only shows it. */
export type UpdateMode = "notify" | "auto" | "off";
export type UpdateView = {
  mode: UpdateMode;
  status: "idle" | "checking" | "current" | "available" | "failed";
  /** Only a version newer than this app; kept during a new check and after a
   * failure. */
  latest?: string;
  /** Unix seconds of the last check that got an answer. */
  checkedAt?: number;
  notice: boolean;
  /** This app can bring and install `latest` by itself; otherwise the way is
   * the page of the release. */
  installable?: boolean;
  /** This installation can offer the `auto` mode: an installer is present
   * and it does not ask for a password. Absent when false. */
  automatic?: boolean;
  /** The installation under way or the one that failed. */
  install?: InstallView;
};
export type InstallFailure =
  | "download"
  | "damaged"
  | "untrusted"
  | "system"
  | "location"
  | "space"
  | "install"
  | "vpn"
  | "restart"
  | "canceled"
  | "denied"
  | "dependency"
  | "busy";
export type InstallView = {
  version: string;
  phase:
    | "downloading"
    | "checking"
    | "ready"
    | "disconnecting"
    | "installing"
    | "failed";
  received: number;
  size: number;
  /** macOS will ask for the password after the app opens again, and no VPN
   * connects before that. */
  component: boolean;
  /** The system asks for the administrator password to install. Absent
   * when it does not. */
  password?: boolean;
  /** With `ready`: the VPNs that the installation turns off, now. `returns`
   * says which of them the app turns on again. */
  targets?: { id: string; name: string; returns: boolean }[];
  /** With `failed`, and only then. */
  reason?: InstallFailure;
};
export type Snapshot = {
  /** The version of the app. */
  version: string;
  /** The version of the component this app carries; the installed one while
   *  `helper` is `installed`. Always sent. */
  componentVersion: string;
  demo: boolean;
  helper: "installed" | "missing" | "outdated" | "previous_session_finishing";
  componentOperation?:
    | "installing"
    | "updating"
    | "enrolling"
    | "removing"
    | "settling";
  enrollment?: "required" | "pending";
  // Required: the backend that ships inside this app always produces it. The
  // UI only falls back to documented defaults before the first snapshot (or a
  // poll) has arrived; it never caches or replays a native choice.
  preferences: NativePreferences;
  vpns: VpnView[];
  // Linux-only OpenVPN route diagnostics, decided by the broker: the UI never
  // infers support from the interface name, the profile or the browser.
  // Absent means unavailable.
  ovpnRouteDiagnosticsAvailable?: boolean;
  ovpnRouteDiagnostic?: OvpnRouteDiagnostic;
  // Absent when the app runs without the update service.
  update?: UpdateView;
};
export type QuitTarget = {
  id: string;
  name: string;
};
export type QuitResult =
  | { type: "confirm"; targets: QuitTarget[] }
  | { type: "exit" };

export type Command =
  | {
      type:
        | "get_snapshot"
        | "disconnect_all"
        | "install_helper"
        | "enroll_helper"
        | "remove_helper"
        | "hide"
        | "open_project"
        | "check_update"
        | "open_release"
        | "cancel_update"
        | "quit";
    }
  // The typed quit contract, mirroring the backend: without `confirmed_ids` the
  // app asks for the current selection; the presence carries the dialog's exact
  // ids. The legacy `quit` stays until the footer is wired.
  | { type: "request_quit"; confirmed_ids?: string[] }
  // The quit confirmation (or its error) closed without exiting: the host
  // answers ok before the broker; on Linux it unmarks the dialog so the
  // tray menu returns to normal.
  | { type: "quit_dialog_closed" }
  | { type: "toggle" | "reconnect" | "probe" | "remove_profile"; id: string }
  // Explicit direction for the manual card action. `toggle` stays typed only as
  // the legacy contract: a toggle derives the command from the latest snapshot,
  // which may already disagree with what the user is looking at.
  | { type: "connect" | "disconnect"; id: string }
  | { type: "save_profile"; profile: Profile; ovpn_config?: string }
  | { type: "inspect_ovpn"; content: string }
  // Explicit, on-demand route check for one OpenVPN profile: the broker
  // validates the IPv4 unicast destination and answers through the snapshot.
  | { type: "inspect_ovpn_route"; id: string; destination: string }
  | { type: "list_certificates"; module: string }
  | { type: "save_secrets"; id: string; password: string; psk: string }
  | { type: "set_preferences"; preferences: NativePreferences }
  // Accepted only for the snapshot's present `latest`.
  | { type: "snooze_update"; version: string }
  | { type: "install_update"; version: string }
  // `confirmed_ids` is exactly the list of `targets`; otherwise the answer is
  // `update_changed` and the snapshot has the new list.
  | { type: "confirm_update"; version: string; confirmed_ids: string[] }
  | { type: "set_update_mode"; mode: UpdateMode }
  | { type: "set_draft"; open: boolean }
  | { type: "set_demo_state"; id: string; state: ConnectionState }
  | { type: "resize"; height: number }
  | {
      type: "dismiss";
      id: string;
      state: ConnectionState;
      log_len: number;
      last_timestamp: number | null;
    };
export type Reply = {
  id: string;
  snapshot?: Snapshot;
  error?: string;
  detail?: string;
  ovpn?: OvpnInspection;
  certificates?: TokenCertificate[];
  quit?: QuitResult;
};
export const active = (state: ConnectionState) =>
  [
    "connecting",
    "awaiting_approval",
    "verifying",
    "connected",
    "unresponsive",
    "reconnecting",
  ].includes(state);
