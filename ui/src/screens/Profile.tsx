import { useId, useLayoutEffect, useRef, useState } from "react";
import {
  BridgeError,
  inspectOvpn,
  listCertificates,
  readOvpnFile,
  validCertificateId,
} from "../bridge";
import {
  Dialog,
  Group,
  Header,
  Notice,
  Row,
  Select,
  type T,
} from "../components/common";
import { useDraft } from "../draft";
import type {
  Command,
  TokenCertificate,
  VpnKind,
  Profile as VpnProfile,
  VpnView,
} from "../model";
import {
  type Navigate,
  type ProfileOrigin,
  profileOriginRoute,
  type RegisterNavigationGuard,
  type Run,
} from "../navigation";
import { isLinuxPlatform } from "../platform";
import { blankOvpn, blankProfile, defaultPorts } from "../profileDefaults";
import { hasShellExpression } from "../shellExpression";

export function Profile({
  vpn,
  kind,
  origin,
  navigate,
  registerNavigationGuard,
  saved,
  run,
  t,
  secrets,
  remove,
  demo = false,
}: {
  vpn?: VpnView;
  kind?: VpnKind;
  origin?: ProfileOrigin;
  navigate: Navigate;
  registerNavigationGuard: RegisterNavigationGuard;
  saved: () => void;
  run: Run;
  t: T;
  secrets: () => void;
  remove: () => void;
  /** Snapshot demo flag: the demo has no admin path, so the form never
   * shows the administrator hint. Optional so callers without a snapshot
   * keep the real-app behavior. */
  demo?: boolean;
}) {
  const linux = isLinuxPlatform();
  const [initial] = useState(
    () => vpn?.profile ?? blankProfile(kind ?? "ipsec"),
  );
  const [value, setValue] = useState(initial);
  // Each kind keeps its own routes draft, so switching type never turns one
  // kind's list into the other's: the SSL/IPsec draft starts from the profile
  // unless it is an OVPN one, and the OVPN additional-routes draft only from
  // an existing OVPN profile.
  const networksInitial =
    initial.kind === "ovpn" ? "" : initial.networks.join(", ");
  const ovpnNetworksInitial =
    initial.kind === "ovpn" ? initial.networks.join(", ") : "";
  const [networks, setNetworks] = useState(networksInitial);
  const [ovpnNetworks, setOvpnNetworks] = useState(ovpnNetworksInitial);
  // Each kind keeps its own port too: a kind not opened yet starts from its
  // default, and leaving a kind stores its port — typed, saved or read from the
  // imported file — so going back restores it.
  const [ports, setPorts] = useState<Record<VpnKind, number>>(defaultPorts);
  // The OpenVPN gateway comes only from the .ovpn, so the one typed for the
  // other kinds, which IPsec and Fortinet share, never replaces it.
  const [gateways, setGateways] = useState(() => ({
    typed: "",
    ovpn: "",
    [gatewaySource(initial.kind)]: initial.gateway,
  }));
  const [dnsDomains, setDnsDomains] = useState(
    (initial.dnsDomains ?? []).join(", "),
  );
  const [discard, setDiscard] = useState<() => void>();
  const [saving, setSaving] = useState(false);
  // A field speaks only after the person edited it: a pristine new form is not
  // scolded for the values it has not received yet.
  const [touched, setTouched] = useState<Record<string, boolean>>({});
  const touch = (field: string) =>
    setTouched((current) =>
      current[field] ? current : { ...current, [field]: true },
    );
  const fileInput = useRef<HTMLInputElement>(null);
  // Retain only the browser's file handle. Read the text at each bridge request.
  const [importedFile, setImportedFile] = useState<File>();
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<{
    key: Parameters<T>[0];
    directive?: string;
  }>();
  const [certificates, setCertificates] = useState<TokenCertificate[]>();
  const [certificateError, setCertificateError] = useState<Parameters<T>[0]>();
  const [listing, setListing] = useState(false);
  const isOvpn = value.kind === "ovpn";
  const ovpn = value.ovpn ?? blankOvpn();
  const moduleValid = validModule(ovpn.module);
  // Open Advanced once when the module still needs to be entered; after that
  // the person controls it, so completing a valid path does not hide the field.
  const [advancedOpen, setAdvancedOpen] = useState(!moduleValid);
  const requiresImport = !vpn || initial.kind !== "ovpn";
  const domains =
    value.kind === "ssl" || isOvpn
      ? dnsDomains
          .split(",")
          .map((domain) => domain.trim().toLowerCase())
          .filter(Boolean)
      : [];
  const importFile = async (file: File) => {
    setImporting(true);
    setImportError(undefined);
    try {
      const info = await inspectOvpn(file);
      setValue((profile) => ({
        ...profile,
        name: profile.name.trim() ? profile.name : (info.name ?? ""),
        gateway: info.gateway,
        port: info.port,
      }));
      setImportedFile(file);
    } catch (error) {
      setImportError(importMessage(error));
    } finally {
      setImporting(false);
    }
  };
  const loadCertificates = async () => {
    if (!moduleValid) return;
    setListing(true);
    setCertificateError(undefined);
    setCertificates(undefined);
    try {
      const list = await listCertificates(ovpn.module);
      setCertificates(list);
      if (!list.some(({ id }) => id === ovpn.certificateId)) {
        setValue((profile) => ({
          ...profile,
          ovpn: { ...ovpn, certificateId: "" },
        }));
      }
    } catch (error) {
      setCertificateError(
        error instanceof Error && error.message === "invalid_module"
          ? "ovpnInvalidModule"
          : error instanceof Error && error.message === "untrusted_module"
            ? "ovpnUntrustedModule"
            : "ovpnTokenUnavailable",
      );
    } finally {
      setListing(false);
    }
  };
  const dirty =
    (isOvpn && !!importedFile) ||
    JSON.stringify(value) !== JSON.stringify(initial) ||
    networks !== networksInitial ||
    ovpnNetworks !== ovpnNetworksInitial ||
    // A port left in another kind is unsaved work, like the routes drafts.
    (Object.keys(ports) as VpnKind[]).some(
      (kind) => kind !== initial.kind && ports[kind] !== defaultPorts[kind],
    ) ||
    // So is a gateway kept for the other source.
    gateways[initial.kind === "ovpn" ? "typed" : "ovpn"] !== "" ||
    dnsDomains !== (initial.dnsDomains ?? []).join(", ");
  // A form with unsaved edits holds the app from updating by itself.
  useDraft(dirty);
  const set = <K extends keyof VpnProfile>(key: K, next: VpnProfile[K]) => {
    touch(String(key));
    setValue((profile) => ({ ...profile, [key]: next }));
  };
  useLayoutEffect(() => {
    registerNavigationGuard({
      blocked: saving,
      request: (proceed) => {
        if (saving) return;
        if (dirty) setDiscard(() => proceed);
        else proceed();
      },
    });
    return () => registerNavigationGuard(undefined);
  }, [dirty, saving, registerNavigationGuard]);
  const back = () => navigate(profileOriginRoute(origin));
  const errorId = useId();
  const fieldErrorId = (field: string) => `${errorId}-${field}`;
  // OVPN has no username: a value typed under another kind is hidden and not
  // sent, so it must not keep the form from saving.
  const usernameError = !isOvpn && hasShellExpression(value.username);
  const networksList = splitNetworks(networks);
  const ovpnRoutesList = splitNetworks(ovpnNetworks);
  /**
   * The rules `Profile::validate` (src/model.rs:81-153) applies to each field,
   * mirrored here so the form refuses what the host would refuse. It is never
   * stricter: a value the host accepts stays saveable, and the host's banner
   * remains the last line of defense for the rules that depend on data the
   * form does not hold (the profile id, the secrets, the OpenVPN settings).
   * A rule applies only while its field renders for the current kind and
   * platform, so a draft kept by a hidden field never disables Save without a
   * message on screen.
   */
  const errors: Record<string, Parameters<T>[0] | undefined> = {
    // src/model.rs:85-90 — a blank or whitespace-only name is refused. The
    // name input renders for every kind, so the rule always applies.
    name: value.name.trim() ? undefined : "invalidName",
    // src/model.rs:91-93 — the remote port is 1-65535; 0 is refused, for every
    // kind. The non-OVPN kinds edit it; OVPN shows the imported port as a
    // read-only row, which carries the message.
    port:
      Number.isInteger(value.port) && value.port >= 1 && value.port <= 65535
        ? undefined
        : "invalidPort",
    // src/model.rs:91-93 with 186-201 — the host refuses a gateway it cannot
    // parse, the same `valid_host` rule of the probe destination below. The
    // gateway input renders only for the non-OVPN kinds; on OVPN the gateway
    // is a read-only row of the import, which carries the message.
    gateway: validHost(value.gateway) ? undefined : "invalidGateway",
    // src/model.rs:133-139 with 186-200 — the host refuses a probe destination
    // it cannot parse, for every kind. Save already checked the same predicate
    // for OVPN with no word about it; the rule now covers every kind, so the
    // message speaks whenever the field value blocks.
    probeHost: validHost(value.probeHost) ? undefined : "invalidProbe",
    // src/model.rs:109-118 — at most 64 entries, each a canonical CIDR. Only
    // the non-OVPN kinds render the networks input, so a draft left behind by
    // a kind switch never blocks the OVPN form.
    networks: isOvpn
      ? undefined
      : networksList.length > 64
        ? "networksTooMany"
        : networksList.some((network) => !validNetwork(network))
          ? "invalidNetwork"
          : undefined,
    // src/model.rs:109-118 with 233-241 — on Linux the OpenVPN extra routes are
    // the profile's networks, held to the same CIDR rule plus the UP route
    // range. Off Linux the field does not exist and the profile keeps the list
    // it was saved with, so the form must not refuse it.
    ovpnNetworks:
      !linux || !isOvpn
        ? undefined
        : ovpnRoutesList.length > 64
          ? "networksTooMany"
          : ovpnRoutesList.some((route) => !validNetwork(route))
            ? "invalidNetwork"
            : ovpnRoutesList.map(ovpnRouteError).find(Boolean),
    // src/model.rs:140-151 — an SSL certificate is empty or 64 hex digits.
    certificate:
      value.kind === "ssl" &&
      value.certificate &&
      !/^[0-9a-f]{64}$/i.test(value.certificate)
        ? "invalidCertificate"
        : undefined,
    // The OpenVPN certificate choice: canSave already refused an empty or
    // malformed id with no word about it — the picker has no field of its own
    // — so the choice itself speaks, under the same announce rule as the fields.
    certificateId:
      !isOvpn || validCertificateId(ovpn.certificateId)
        ? undefined
        : "ovpnChooseCertificate",
    // src/model.rs:119-132 — at most 8 internal domains, without repeats, each
    // a valid DNS domain; a Fortinet SSL domain also carries a dot.
    domains:
      domains.length > 8 || new Set(domains).size !== domains.length
        ? "domainsLimit"
        : domains.some(
              (domain) =>
                !validDnsName(domain) ||
                (value.kind === "ssl" && !domain.includes(".")),
            )
          ? "invalidDomain"
          : undefined,
    // src/model.rs:133-139 — the tunnel-test port is 1-65535 and never 22;
    // the host carries it as a u16 (src/model.rs:71-74), so a fraction or NaN
    // never reaches it and the rule keeps canSave's integer check honest.
    probePort:
      Number.isInteger(value.probePort) &&
      value.probePort >= 1 &&
      value.probePort <= 65535 &&
      value.probePort !== 22
        ? undefined
        : "invalidProbePort",
    // The username rule is the shell check of shellExpression.ts, announced at
    // once: it warns about a value that would reach a shell, not about a form
    // left incomplete.
    username: usernameError ? "usernameShellError" : undefined,
    // The module rule is the one `validModule` already applied to the button and
    // to Save; only the announcement changes, and it now waits for an edit like
    // the other fields. Other kinds have no module field at all.
    ovpnModule: !isOvpn || moduleValid ? undefined : "ovpnInvalidModule",
  };
  // An edit form announces from the start what the stored profile already
  // fails, and a form an import just fed announces the same way: a disabled
  // Save with no message is the defect this form exists to remove. A new form
  // waits for each field to be edited, so a pristine one stays quiet.
  const message = (field: string) =>
    vpn || importedFile || touched[field] || field === "username"
      ? errors[field]
      : undefined;
  const portError = message("port");
  const networksError = message("networks");
  const ovpnNetworksError = message("ovpnNetworks");
  const moduleError = message("ovpnModule");
  const certificateIdError = message("certificateId");
  const domainsError = message("domains");
  const probePortError = message("probePort");
  // The gateway and the port come from the .ovpn: without it there is nothing
  // to show in their rows, and nothing the person could fix there.
  const fileMissing = isOvpn && requiresImport && !importedFile;
  const canSave =
    !Object.values(errors).some(Boolean) &&
    (!isOvpn ||
      (!fileMissing &&
        moduleValid &&
        validCertificateId(ovpn.certificateId) &&
        validHost(value.probeHost) &&
        Number.isInteger(value.probePort))) &&
    !importing &&
    !listing &&
    !saving;
  // New forms only: the required fields that are still empty, in screen
  // order, under the labels the screen already shows; the test address says
  // whose address it is. A field filled with
  // an invalid value has its own error and is not listed; optional fields
  // (username, networks, domains, the SSL certificate) are never listed.
  // The OpenVPN gateway and port come from the .ovpn, so the missing file
  // stands for both, and the certificate stands for the token choice.
  const missing: Parameters<T>[0][] = [];
  if (!vpn) {
    if (!value.name.trim()) missing.push("name");
    if (isOvpn) {
      if (fileMissing) missing.push("ovpnConfiguration");
      if (!ovpn.certificateId) missing.push("ovpnCertificates");
      if (!ovpn.module) missing.push("ovpnModule");
    } else {
      if (!value.gateway) missing.push("gateway");
      if (!value.port) missing.push("port");
    }
    if (!value.probeHost) missing.push("missingProbeHost");
    if (!value.probePort) missing.push("tcpPort");
  }
  const input = (
    key: "name" | "gateway" | "username" | "certificate" | "probeHost",
    label: Parameters<T>[0],
    placeholder?: string,
  ) => {
    const error = message(key);
    return (
      <label className="field">
        <span>{t(label)}</span>
        <input
          value={value[key]}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? fieldErrorId(key) : undefined}
          disabled={saving}
          placeholder={placeholder}
          maxLength={key === "name" ? 120 : 253}
          onChange={(event) => set(key, event.target.value)}
          spellCheck={false}
          autoComplete="off"
        />
        {error && <FieldError id={fieldErrorId(key)} text={t(error)} />}
      </label>
    );
  };
  return (
    <>
      <Header
        title={vpn?.profile.name ?? t("newVpn")}
        back={back}
        backDisabled={saving}
        t={t}
      />
      <form
        className="profile-form"
        aria-busy={saving}
        onSubmit={(event) => {
          event.preventDefault();
          if (!canSave) return;
          setSaving(true);
          // OpenVPN routes: on Linux the dedicated field edits them; off
          // Linux there is no field, so an existing OVPN profile keeps its
          // authoritative list and a profile just converted to OVPN does not
          // inherit the previous kind's networks.
          const ovpnRoutes = linux
            ? splitNetworks(ovpnNetworks)
            : initial.kind === "ovpn"
              ? initial.networks
              : [];
          const profile: VpnProfile = {
            ...value,
            networks: isOvpn ? ovpnRoutes : splitNetworks(networks),
          };
          if (isOvpn) {
            profile.ovpn = ovpn;
            profile.username = "";
            profile.certificate = "";
          } else {
            delete profile.ovpn;
          }
          if (domains.length) profile.dnsDomains = domains;
          else delete profile.dnsDomains;
          void (async () => {
            const command: Extract<Command, { type: "save_profile" }> = {
              type: "save_profile",
              profile,
            };
            if (isOvpn && importedFile) {
              try {
                command.ovpn_config = await readOvpnFile(importedFile);
              } catch (error) {
                setImportError(importMessage(error));
                return;
              }
            }
            if (await run(command)) saved();
          })().finally(() => setSaving(false));
        }}
      >
        <Group>
          {input("name", "name")}
          {/* biome-ignore lint/a11y/noLabelWithoutControl: Select renders a native <select> inside the label */}
          <label className="field">
            <span>{t("type")}</span>
            <Select
              value={value.kind}
              disabled={saving || importing || listing}
              onChange={(event) => {
                const kind = event.target.value as VpnKind;
                setPorts((current) => ({
                  ...current,
                  [value.kind]: value.port,
                }));
                const kept = {
                  ...gateways,
                  [gatewaySource(value.kind)]: value.gateway,
                };
                setGateways(kept);
                // Switching to OpenVPN without a stored `ovpn` keeps it
                // absent: the rendering derives a blank one, and adding
                // one here would make a mere visit look like an edit.
                setValue((profile) => ({
                  ...profile,
                  kind,
                  port: ports[kind],
                  gateway: kept[gatewaySource(kind)],
                }));
              }}
            >
              <option value="ipsec">{t("ipsec")}</option>
              <option value="ssl">{t("ssl")}</option>
              <option value="ovpn">{t("ovpn")}</option>
            </Select>
          </label>
          {isOvpn ? (
            <>
              <input
                ref={fileInput}
                type="file"
                hidden
                accept=".ovpn"
                aria-label={t("ovpnConfiguration")}
                onChange={(event) => {
                  const file = event.currentTarget.files?.[0];
                  event.currentTarget.value = "";
                  if (file) void importFile(file);
                }}
              />
              <Row
                label={t("ovpnConfiguration")}
                hint={importedFile ? t("ovpnImported") : undefined}
              >
                <button
                  type="button"
                  disabled={saving || importing}
                  onClick={() => fileInput.current?.click()}
                >
                  {t(importing ? "loading" : "ovpnImport")}
                </button>
                {/* A saved profile switched to OpenVPN: the file is what is
                    missing. A new form says it in its own list below. */}
                {vpn && fileMissing && (
                  <FieldError
                    id={fieldErrorId("ovpnConfiguration")}
                    text={t("ovpnFileRequired")}
                  />
                )}
              </Row>
              {importError && (
                <Notice tone="error">
                  <p role="alert">
                    {t(importError.key, {
                      directive: importError.directive ?? "",
                    })}
                  </p>
                </Notice>
              )}
              {/* Read-only rows of the import. They also show when the host
                  would refuse the stored value, so a disabled Save always
                  names the reason. */}
              {!fileMissing && (!!value.gateway || !!message("gateway")) && (
                <Row label={t("gateway")} hint={value.gateway}>
                  {message("gateway") && (
                    <FieldError
                      id={fieldErrorId("gateway")}
                      text={t(message("gateway") as Parameters<T>[0])}
                    />
                  )}
                </Row>
              )}
              {!fileMissing && (!!value.gateway || !!portError) && (
                <Row label={t("port")} hint={String(value.port)}>
                  {portError && (
                    <FieldError id={fieldErrorId("port")} text={t(portError)} />
                  )}
                </Row>
              )}
              {/* Only Linux edits the OpenVPN additional routes; other hosts
                  keep whatever the profile already carries. */}
              {linux && (
                <>
                  <label className="field">
                    <span>{t("ovpnAdditionalRoutes")}</span>
                    <input
                      value={ovpnNetworks}
                      disabled={saving}
                      placeholder="192.0.2.10/32"
                      aria-invalid={ovpnNetworksError ? true : undefined}
                      aria-describedby={
                        ovpnNetworksError
                          ? fieldErrorId("ovpnNetworks")
                          : undefined
                      }
                      onChange={(event) => {
                        touch("ovpnNetworks");
                        setOvpnNetworks(event.target.value);
                      }}
                    />
                    {ovpnNetworksError && (
                      <FieldError
                        id={fieldErrorId("ovpnNetworks")}
                        text={t(ovpnNetworksError)}
                      />
                    )}
                  </label>
                  <p className="hint">{t("ovpnAdditionalRoutesHint")}</p>
                </>
              )}
            </>
          ) : (
            <>
              {input("gateway", "gateway", "vpn.example.com")}
              <label className="field">
                <span>{t("port")}</span>
                <input
                  type="number"
                  disabled={saving}
                  min={1}
                  max={65535}
                  value={value.port || ""}
                  aria-invalid={portError ? true : undefined}
                  aria-describedby={
                    portError ? fieldErrorId("port") : undefined
                  }
                  onChange={(event) => set("port", Number(event.target.value))}
                />
                {portError && (
                  <FieldError id={fieldErrorId("port")} text={t(portError)} />
                )}
              </label>
              {input("username", "username")}
              {value.kind === "ssl" && (
                <>
                  {input("certificate", "certificate")}
                  <p className="hint">{t("certificateHint")}</p>
                </>
              )}
              <label className="field">
                <span>{t("networks")}</span>
                <input
                  value={networks}
                  disabled={saving}
                  placeholder="10.20.0.0/24"
                  aria-invalid={networksError ? true : undefined}
                  aria-describedby={
                    networksError ? fieldErrorId("networks") : undefined
                  }
                  onChange={(event) => {
                    touch("networks");
                    setNetworks(event.target.value);
                  }}
                />
                {networksError && (
                  <FieldError
                    id={fieldErrorId("networks")}
                    text={t(networksError)}
                  />
                )}
              </label>
              <p className="hint">
                {t(value.kind === "ssl" ? "networksHintSsl" : "networksHint")}
              </p>
            </>
          )}
          {(value.kind === "ssl" || isOvpn) && (
            <>
              <label className="field">
                <span>{t("dnsDomains")}</span>
                <input
                  value={dnsDomains}
                  disabled={saving}
                  placeholder={isOvpn ? "corp.example" : "corp.example.com"}
                  aria-invalid={domainsError ? true : undefined}
                  aria-describedby={
                    domainsError ? fieldErrorId("domains") : undefined
                  }
                  onChange={(event) => {
                    touch("domains");
                    setDnsDomains(event.target.value);
                  }}
                  spellCheck={false}
                  autoComplete="off"
                />
                {domainsError && (
                  <FieldError
                    id={fieldErrorId("domains")}
                    text={t(domainsError)}
                  />
                )}
              </label>
              <p className="hint">{t("dnsDomainsHint")}</p>
            </>
          )}
        </Group>
        {isOvpn && (
          <>
            <div className="spread">
              <h2 className="section-title">{t("ovpnCertificates")}</h2>
              <button
                type="button"
                disabled={saving || listing || !moduleValid}
                onClick={() => void loadCertificates()}
              >
                {t(
                  listing
                    ? "loading"
                    : certificateError || certificates?.length === 0
                      ? "tryAgain"
                      : "ovpnListCertificates",
                )}
              </button>
            </div>
            {certificateError && (
              <Notice tone="error">
                <p role="alert">{t(certificateError)}</p>
              </Notice>
            )}
            {certificateIdError && (
              <FieldError
                id={fieldErrorId("certificateId")}
                text={t(certificateIdError)}
              />
            )}
            {certificates?.length === 0 && (
              <p className="hint" role="status">
                {t("ovpnNoCertificates")}
              </p>
            )}
            {!!certificates?.length && (
              <Group>
                {certificates.map((certificate) => (
                  <Row
                    key={certificate.id}
                    label={certificate.subject || certificate.id}
                    hint={t("ovpnCertDetails", {
                      issuer: certificate.issuer || t("ovpnCertMissing"),
                      start:
                        certificate.notBefore?.slice(0, 10) ||
                        t("ovpnCertMissing"),
                      end:
                        certificate.notAfter?.slice(0, 10) ||
                        t("ovpnCertMissing"),
                    })}
                  >
                    <input
                      type="radio"
                      name="ovpn-certificate"
                      aria-label={
                        certificate.subject
                          ? `${certificate.subject} (${certificate.id})`
                          : certificate.id
                      }
                      aria-invalid={certificateIdError ? true : undefined}
                      aria-describedby={
                        certificateIdError
                          ? fieldErrorId("certificateId")
                          : undefined
                      }
                      disabled={saving}
                      checked={certificate.id === ovpn.certificateId}
                      onChange={() =>
                        set("ovpn", { ...ovpn, certificateId: certificate.id })
                      }
                    />
                  </Row>
                ))}
              </Group>
            )}
            <details
              open={advancedOpen}
              onToggle={(event) => setAdvancedOpen(event.currentTarget.open)}
            >
              <summary>{t("ovpnAdvanced")}</summary>
              <Group>
                <label className="field">
                  <span>{t("ovpnModule")}</span>
                  <input
                    value={ovpn.module}
                    disabled={saving || listing}
                    aria-invalid={moduleError ? true : undefined}
                    aria-describedby={
                      moduleError ? fieldErrorId("ovpnModule") : undefined
                    }
                    placeholder="/usr/lib/libpkcs11-module.so"
                    onChange={(event) => {
                      touch("ovpnModule");
                      set("ovpn", {
                        ...ovpn,
                        module: event.target.value,
                        certificateId: "",
                      });
                      setCertificates(undefined);
                      setCertificateError(undefined);
                    }}
                    spellCheck={false}
                    autoComplete="off"
                  />
                  {moduleError && (
                    <FieldError
                      id={fieldErrorId("ovpnModule")}
                      text={t(moduleError)}
                    />
                  )}
                </label>
                {/* biome-ignore lint/a11y/noLabelWithoutControl: Select contains its native labeled control. */}
                <label className="field">
                  <span>{t("ovpnTls")}</span>
                  <Select
                    value={ovpn.tls}
                    disabled={saving || listing}
                    onChange={(event) =>
                      set("ovpn", {
                        ...ovpn,
                        tls:
                          event.target.value === "any" ? "any" : "pkcs1_only",
                      })
                    }
                  >
                    <option value="pkcs1_only">{t("ovpnTlsPkcs1")}</option>
                    <option value="any">{t("ovpnTlsAny")}</option>
                  </Select>
                </label>
                <p className="hint">{t("ovpnTlsHint")}</p>
              </Group>
            </details>
          </>
        )}
        <h2 className="section-title">{t("tunnelTest")}</h2>
        <Group>
          {input("probeHost", "probeHost", "10.20.0.15")}
          <p className="hint">{t("probeHostHint")}</p>
          {/* biome-ignore lint/a11y/noLabelWithoutControl: Select renders a native <select> inside the label */}
          <label className="field">
            <span>{t("method")}</span>
            <Select
              value={value.probeMethod}
              disabled={saving}
              onChange={(event) =>
                set(
                  "probeMethod",
                  event.target.value as VpnProfile["probeMethod"],
                )
              }
            >
              <option value="ping_tcp">{t("pingTcp")}</option>
              <option value="tcp">{t("tcp")}</option>
            </Select>
          </label>
          <label className="field">
            <span>{t("tcpPort")}</span>
            <input
              type="number"
              disabled={saving}
              min={1}
              max={65535}
              value={value.probePort || ""}
              aria-invalid={probePortError ? true : undefined}
              aria-describedby={
                probePortError ? fieldErrorId("probePort") : undefined
              }
              onChange={(event) => set("probePort", Number(event.target.value))}
            />
            {probePortError && (
              <FieldError
                id={fieldErrorId("probePort")}
                text={t(probePortError)}
              />
            )}
          </label>
          <p className="hint">{t("probePortHint")}</p>
        </Group>
        {/* The creation form collects no secret: the card asks for it after the
            profile exists (design/components.md, the secrets dialog of the
            card). Only the kinds that carry one say so. */}
        {!vpn && !isOvpn && (
          <p className="hint">{t("newProfileSecretsHint")}</p>
        )}
        {!!vpn && !isOvpn && vpn.profile.kind !== "ovpn" && (
          <>
            <div className="spread">
              <h2 className="section-title">{t("secrets")}</h2>
              <button type="button" onClick={secrets} disabled={saving}>
                {t(
                  vpn.hasPassword || (value.kind === "ipsec" && vpn.hasPsk)
                    ? "change"
                    : "provide",
                )}
              </button>
            </div>
            <Group>
              {value.kind === "ipsec" && (
                <Row
                  label={t("psk")}
                  hint={t(vpn.hasPsk ? "stored" : "notStored")}
                />
              )}
              <Row
                label={t("password")}
                hint={t(vpn.hasPassword ? "stored" : "notStored")}
              />
            </Group>
          </>
        )}
        {/* Only macOS asks for an administrator password; Linux writes the
            profile as the logged-in user. Linux is silent while idle and
            shows the plain pending text only while saving. The demo has no
            admin path and saves without a password: it behaves like Linux
            here, never showing the administrator texts but keeping the
            plain pending text while saving. */}
        {(!(linux || demo) || saving) && (
          <p className="hint" role="status">
            {t(
              linux || demo
                ? "savePending"
                : saving
                  ? "adminPending"
                  : "saveRequiresAdmin",
            )}
          </p>
        )}
        {!!missing.length && !canSave && (
          <p className="hint" role="status">
            {t("stillToFillIn", {
              names: missing.map((key) => t(key)).join(", "),
            })}
          </p>
        )}
        <div className="spread">
          {vpn ? (
            <button
              type="button"
              className="danger"
              onClick={remove}
              disabled={saving}
            >
              {t("removeVpn")}
            </button>
          ) : (
            <span />
          )}
          <button type="submit" className="primary" disabled={!canSave}>
            {t("save")}
          </button>
        </div>
      </form>
      {discard && (
        <Dialog
          title={t("discardTitle")}
          close={() => setDiscard(undefined)}
          t={t}
        >
          <p>{t("discardHint")}</p>
          <div className="actions end">
            <button type="button" onClick={() => setDiscard(undefined)}>
              {t("keepEditing")}
            </button>
            <button type="button" className="danger" onClick={discard}>
              {t("discard")}
            </button>
          </div>
        </Dialog>
      )}
    </>
  );
}

function importMessage(error: unknown): {
  key: Parameters<T>[0];
  directive?: string;
} {
  if (!(error instanceof BridgeError) || error.message !== "invalid_ovpn") {
    return { key: "ovpnImportError" };
  }
  switch (error.detail) {
    case "too_large":
      return { key: "ovpnTooLarge" };
    case "not_utf8":
      return { key: "ovpnNotUtf8" };
    case "malformed":
      return { key: "ovpnMalformed" };
    case "no_remote":
      return { key: "ovpnNoRemote" };
    case "missing_ca":
      return { key: "ovpnMissingCa" };
    case "forbidden":
      // Fixed detail for a line that is not a directive name; no name to show.
      return { key: "ovpnInvalidLine" };
    default:
      return error.detail &&
        (/^[a-z0-9_-]+$/i.test(error.detail) || error.detail === "setenv opt")
        ? { key: "ovpnForbidden", directive: error.detail }
        : { key: "ovpnImportError" };
  }
}

function splitNetworks(text: string): string[] {
  return text
    .split(",")
    .map((network) => network.trim())
    .filter(Boolean);
}

/** The inline message of one invalid field: announced, and linked to its
 *  control by `aria-describedby`. */
function FieldError({ id, text }: { id: string; text: string }) {
  return (
    <small id={id} className="field-error" role="alert">
      {text}
    </small>
  );
}

/** `valid_network` (src/model.rs:203-215): at most 49 characters, an
 *  `address/prefix` pair, and a prefix that is the canonical decimal text of a
 *  number fitting the address family — 32 for IPv4, 128 for IPv6. */
function validNetwork(network: string): boolean {
  if (network.length > 49) return false;
  const slash = network.indexOf("/");
  if (slash < 0) return false;
  const address = network.slice(0, slash);
  const prefix = network.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefix) || String(Number(prefix)) !== prefix)
    return false;
  const number = Number(prefix);
  if (validIpv4(address)) return number <= 32;
  return validIpv6(address) && number <= 128;
}

/** The IPv4 text `IpAddr::from_str` accepts (src/model.rs:207): four decimal
 *  octets, none with a leading zero, each 0-255. */
function validIpv4(address: string): boolean {
  const octets = address.split(".");
  return (
    octets.length === 4 &&
    octets.every(
      (octet) => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255,
    )
  );
}

/** The IPv6 text `IpAddr::from_str` accepts (src/model.rs:208): at most eight
 *  groups, a single `::`, and an IPv4 tail — which counts as two groups — only
 *  at the very end. */
function validIpv6(address: string): boolean {
  const halves = address.split("::");
  if (halves.length > 2) return false;
  const groups = [
    ...(halves[0] ? halves[0].split(":") : []),
    ...(halves[1] ? halves[1].split(":") : []),
  ];
  let count = 0;
  for (const [index, group] of groups.entries()) {
    if (index === groups.length - 1 && group.includes(".")) {
      if (!validIpv4(group) || address.endsWith(":")) return false;
      count += 2;
      continue;
    }
    if (!/^[0-9a-f]{1,4}$/i.test(group)) return false;
    count += 1;
  }
  // `::` stands for at least one group, so a compressed address carries fewer
  // than eight of them in text.
  return halves.length === 2 ? count <= 7 : count === 8;
}

function validModule(module: string): boolean {
  return (
    module.startsWith("/") &&
    (module.endsWith(".so") || module.endsWith(".dylib")) &&
    new TextEncoder().encode(module).length <= 4096 &&
    !/\p{Cc}/u.test(module) &&
    !module.split("/").includes("..")
  );
}

/** The ranges `valid_route_network` (src/model.rs:222-231) refuses whatever the
 *  prefix says: 0/8, loopback and multicast. */
function reservedRoute(address: string): boolean {
  const first = Number(address.split(".")[0]);
  return first === 0 || first === 127 || (first >= 224 && first <= 239);
}

/** The host-bits half of `valid_route_network` (src/model.rs:222-231): the
 *  address has to be the network itself, so no bit below the prefix is set. */
function canonicalRoute(address: string, prefix: number): boolean {
  const octets = address.split(".").map(Number);
  const bits =
    ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>>
    0;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (bits & (0xffffffff ^ mask)) === 0;
}

/** `valid_ovpn_network` (src/model.rs:233-241): an IPv4 route in the UP range
 *  /8-/32, with a canonical address and prefix text, outside the reserved
 *  ranges. It returns the key the form shows, so one function decides both. */
function ovpnRouteError(network: string): Parameters<T>[0] | undefined {
  const slash = network.indexOf("/");
  const address = slash < 0 ? "" : network.slice(0, slash);
  const prefix = slash < 0 ? "" : network.slice(slash + 1);
  if (
    !validIpv4(address) ||
    !/^\d{1,3}$/.test(prefix) ||
    String(Number(prefix)) !== prefix
  )
    return "invalidOvpnRoute";
  const number = Number(prefix);
  if (number < 8 || number > 32 || !canonicalRoute(address, number))
    return "invalidOvpnRoute";
  return reservedRoute(address) ? "ovpnRouteReserved" : undefined;
}

/** `valid_dns_domain` (src/model.rs:165-176): at most 253 characters, each
 *  label 1-63 characters, no leading or trailing hyphen, lowercase letters,
 *  digits and hyphens only. The host lowercases the domains before validating
 *  them (src/model.rs:156-163), and so does the form. */
function validDnsName(host: string): boolean {
  return (
    host.length <= 253 &&
    host
      .split(".")
      .every(
        (label) =>
          label.length <= 63 &&
          /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label),
      )
  );
}

function gatewaySource(kind: VpnKind): "typed" | "ovpn" {
  return kind === "ovpn" ? "ovpn" : "typed";
}

function validHost(host: string): boolean {
  if (validDnsName(host)) return true;
  // The form's own IPv6 reader, not the browser's URL parser: the two
  // disagree on trailing colons and IPv4 tails, and the form must give
  // the same answer as the core's `IpAddr` parse for these cases.
  return host.includes(":") && validIpv6(host);
}
