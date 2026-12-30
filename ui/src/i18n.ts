import menuCatalogs from "./locales/menus.json";
import nativeCatalogs from "./locales/native.json";

export type Locale = "pt-BR" | "en-US";
export type LocalePreference = Locale | "system";

const en = {
  cleanupHint: "Cleaning up the previous attempt…",
  cleanupUnconfirmedHint:
    "The previous session left resources VPN Tray could not confirm as removed. Other profiles stay available.",
  checkAgain: "Check again",
  ...nativeCatalogs["en-US"],
  appName: "VPN Tray",
  vpns: "VPNs",
  componentRemoveTitle: "Remove the VPN component?",
  componentUpdateBlocked: "Disconnect active VPNs to update.",
  componentInstallBlocked: "Disconnect active VPNs to install.",
  componentRemoveHint:
    "Current tunnels will disconnect and this account will lose tunnel access. Profiles and saved credentials are kept. Other registered accounts keep access.",
  componentRemoveLeftovers:
    "A VPN may have left routes or DNS on this Mac. After you remove the component, restart the Mac to restore the network.",
  componentInstallPending:
    "Complete or cancel in macOS Installer, then close its window. Waiting for the installed component to confirm it is ready.",
  componentUpdateStarting:
    "Updating the component. Follow the window that macOS opens.",
  componentUpdatePending:
    "Authorize or cancel in the macOS password dialog. Waiting for the component update to finish.",
  componentRemovePending:
    "Authorize or cancel in the macOS password dialog. Waiting for removal to finish.",
  enrollBanner:
    "The component is installed. Authorize this account to start tunnels.",
  enroll: "Authorize this account",
  enrollPending:
    "Authorize in the macOS password dialog. Waiting for the account to be registered.",
  enrollFailed: "This account was not authorized. Try again.",
  componentSettling:
    "Waiting for the previous operation to finish. Another installation or removal cannot start yet.",
  componentBusy: "A component change is still pending.",
  helperPreviousSession:
    "The previous session is still finishing. VPN Tray will continue when it ends.",
  previousSessionFinishing:
    "The previous session is still finishing. Try again in a moment.",
  componentExpired:
    "The operation timed out. It may still be finishing. No new request will be sent automatically.",
  componentUnconfirmed:
    "The component change could not be confirmed. Check its status before trying again.",
  componentIncompatible:
    "This app cannot use its component package or the installed component. Reopen a complete, compatible VPN Tray app.",
  adminPending:
    "Waiting for authorization and confirmation. To cancel, use the macOS authorization dialog.",
  adminBusy: "Another administrative change is still pending.",
  profileBusy: "Disconnect this VPN before changing its profile.",
  adminExpired: "Authorization timed out. No new request will be sent.",
  adminUnconfirmed:
    "The change could not be confirmed. Check the profile before trying again.",
  adminIncompatible:
    "Update the administrator component before changing profiles.",
  secretCleanupFailed:
    "The profile was removed, but its saved credentials could not be deleted.",
  preferences: "Preferences",
  back: "Back",
  options: "Options",
  close: "Close",
  dismissNotice: "Dismiss notice",
  loading: "Loading…",
  remove: "Remove",
  general: "General",
  language: "Language",
  system: "System",
  theme: "Theme",
  light: "Light",
  dark: "Dark",
  startAtLogin: "Open at login",
  testEveryHelp:
    "How often VPN Tray checks that each connected tunnel still carries traffic.",
  notifyStaleHelp:
    "Shows a notification when a connected tunnel stops carrying traffic.",
  autoReconnectHelp:
    "Reconnects after 3 failed checks in a row or when the VPN goes down. A VPN that asks for approval on your phone only notifies you.",
  componentHelp:
    "A small privileged component starts and stops tunnels only for the registered VPN profiles. Installing or removing it asks for an administrator password.",
  tunnelTest: "Tunnel test",
  testEvery: "Test every",
  seconds: "{count} s",
  minutes: "{count} min",
  hours: "{count} h",
  days: "{count} d",
  updates: "Updates",
  updateAvailableTitle: "VPN Tray {version} is available",
  viewRelease: "View release",
  later: "Later",
  updateMode: "When a new version is out",
  updateModeNotify: "Notify me",
  updateModeAuto: "Update by itself",
  updateModeAutoHint: "When the VPNs are off",
  updateModeHelp:
    "“Update by itself” changes the version when every VPN is off, this window is closed and no form was left half filled. If the new version needs the Mac password, the app only notifies you.",
  updateModeOff: "Don't check",
  appVersion: "Version {version}",
  updateIdle: "Not checked yet",
  updateChecking: "Checking…",
  updateCurrent: "Up to date, checked {time} ago",
  updateAvailable: "{version} is available",
  updateFailed: "Couldn't check",
  checkNow: "Check now",
  updateWhatsNew: "See what changed",
  updateRunningTitle: "Updating to {version}",
  updateReadyTitle: "Update to {version}?",
  updateDownloading: "Downloading…",
  updateDownloadingSize: "Downloading: {received} of {size} MB",
  updateVerifying: "Verifying…",
  updateReturnOne:
    "{names} will disconnect now and reconnect by itself when the app reopens.",
  updateReturnMany:
    "{names} will disconnect now and reconnect by themselves when the app reopens.",
  updateStayOne:
    "{names} will disconnect and stay off, because it needs a new approval on the phone.",
  updateStayMany:
    "{names} will disconnect and stay off, because they need a new approval on the phone.",
  updateStayAlsoOne:
    "{names} will also disconnect and stay off, because it needs a new approval on the phone.",
  updateStayAlsoMany:
    "{names} will also disconnect and stay off, because they need a new approval on the phone.",
  updateStayOtherOne: "{names} will disconnect and stay off.",
  updateStayOtherMany: "{names} will disconnect and stay off.",
  updateComponent:
    "This version also updates the administrator component. macOS will ask for your password.",
  updateComponentFirst: "The VPNs connect only after that.",
  updatePassword:
    "The system will ask for the administrator password. After that, the app closes and reopens.",
  updateReopens: "The app will close and reopen.",
  updateListChanged: "The list of VPNs changed. Check it before updating.",
  updateConfirm: "Disconnect and update",
  updateDisconnecting: "Disconnecting the VPNs…",
  updateInstalling: "Installing. The app will reopen…",
  updateInstallingPassword:
    "Authorize it in the system window. The app will then reopen…",
  updateInstallFailed: "The update failed",
  updateManual: "Download manually",
  updateKeepsWorking: "Version {version} keeps working.",
  updateVpnsReturn:
    "Any VPN that was disconnected reconnects by itself, except one that needs approval on the phone or a password.",
  "updateFailure.download": "The download did not finish.",
  "updateFailure.damaged":
    "The downloaded file is not the announced one and was discarded.",
  "updateFailure.untrusted":
    "The downloaded file did not pass the security check and was discarded.",
  "updateFailure.system": "The new version needs a newer macOS.",
  "updateFailure.location":
    "The app cannot be replaced in the folder where it is.",
  "updateFailure.space":
    "There is not enough free space. Free up some space before trying again.",
  "updateFailure.install": "The app could not be replaced.",
  "updateFailure.vpn":
    "It was not possible to confirm that the VPNs are off, so nothing was replaced.",
  "updateFailure.restart":
    "The new version did not open, and the previous one is back.",
  "updateFailure.canceled":
    "The password was not given, so nothing was replaced.",
  "updateFailure.denied": "The system did not authorize the replacement.",
  "updateFailure.dependency":
    "The system is missing a package that the new version needs. Update the system before trying again.",
  "updateFailure.busy":
    "The system is installing another package. Wait for it to finish before trying again.",
  "updateFailure.other": "The update could not be completed.",
  notifyStale: "Notify when unresponsive",
  autoReconnect: "Reconnect automatically",
  afterThree: "After 3 failed checks or a drop",
  administrator: "Administrator access",
  helperInstalled: "Component installed",
  helperMissing: "Component not installed",
  helperHint: "Required to start tunnels",
  install: "Install",
  installedHint: "Connect without entering your password",
  about: "About",
  aboutText:
    "Connect and monitor VPNs from the menu bar. Open source, MIT license.",
  projectPage: "Project page",
  version: "VPN Tray {version}",
  addVpn: "Add VPN",
  newVpn: "New VPN",
  chooseType: "Choose a type",
  ipsec: "IPsec IKEv2",
  ssl: "Fortinet SSL VPN",
  ipsecHint: "strongSwan: username, password and key",
  sslHint: "openfortivpn: username and password",
  ovpn: "OpenVPN",
  ovpnHint: "Certificate on a PKCS#11 token",
  ovpnConfiguration: "Configuration",
  ovpnImport: "Import .ovpn",
  ovpnImported: "Configuration imported.",
  ovpnTooLarge: "The .ovpn must fit in a 64 KiB request.",
  ovpnNotUtf8: "Save the .ovpn as UTF-8 and try again.",
  ovpnMalformed: "The .ovpn is malformed.",
  ovpnNoRemote: "The .ovpn has no remote server.",
  ovpnMissingCa: "The .ovpn must include an inline CA.",
  ovpnForbidden: "The .ovpn uses a forbidden directive: {directive}.",
  ovpnInvalidLine: "The .ovpn has a line that is not a valid directive.",
  ovpnImportError: "Could not inspect the .ovpn.",
  ovpnCertificates: "Certificates",
  ovpnListCertificates: "List certificates",
  ovpnCertDetails: "Issuer: {issuer} · Validity: {start} to {end}",
  ovpnCertMissing: "Not provided",
  ovpnNoCertificates: "No certificates with a private key found.",
  ovpnChooseCertificate: "Choose a certificate from the token.",
  ovpnTokenUnavailable: "Could not list certificates from the token.",
  ovpnInvalidModule:
    "Enter an absolute path to a PKCS#11 .so or .dylib module.",
  ovpnUntrustedModule: "The PKCS#11 module or its folders are not trusted.",
  ovpnAdvanced: "Advanced",
  ovpnModule: "PKCS#11 module",
  ovpnTls: "TLS signatures",
  ovpnTlsPkcs1: "PKCS#1 only",
  ovpnTlsAny: "Any supported signature",
  ovpnTlsHint: "TLS 1.3 with RSA-PSS does not work with some cloud tokens.",
  ovpnApprovalHint:
    "If your certificate app asks for approval, confirm it there.",
  ovpnRejected: "Certificate authentication was rejected.",
  ovpnRouteDiagnostics: "OpenVPN route diagnostics",
  ovpnRouteDestination: "IPv4 destination",
  ovpnRouteInspect: "Check route",
  ovpnRouteInterface: "VPN interface",
  ovpnRouteCoverage: "Received route",
  ovpnRouteConfiguration: "Configuration",
  ovpnRouteUnknown: "Unknown",
  ovpnRouteUnavailable: "Diagnostics unavailable",
  ovpnRouteCoverageNotObserved: "Received routes have not been observed",
  ovpnRouteCoverageCovered: "A received route covers this destination",
  ovpnRouteCoverageNotCovered: "No received route covers this destination",
  ovpnRouteConfigurationNotAttempted: "Configuration has not been attempted",
  ovpnRouteConfigurationParserRejected:
    "vpnt rejected the OpenVPN network data",
  ovpnRouteConfigurationLocalRejected: "Configuration rejected by vpnt",
  ovpnRouteConfigurationHelperRejected:
    "Configuration rejected by the network service",
  ovpnRouteConfigurationApplied: "Configuration applied",
  ovpnRouteConfigurationWithdrawn: "Configuration withdrawn",
  ovpnAdditionalRoutes: "Additional IPv4 routes",
  ovpnAdditionalRoutesHint:
    "Separate CIDRs with commas. These routes are added to the routes sent by the server.",
  "state.awaiting_approval": "Waiting for approval",
  programsHint: "The VPN component includes the required clients.",
  name: "Name",
  type: "Type",
  gateway: "Gateway",
  username: "Username",
  profileDetails: "Details for {name}",
  usernameShellError:
    "This looks like a shell expression; enter the literal username.",
  secretShellWarning:
    "This looks like a shell expression. Secrets are used literally; check that this is the intended value.",
  dnsDomains: "Internal domains",
  dnsDomainsHint:
    "Optional. While connected, these domains use the VPN's DNS; everything else is unchanged. E.g. corp.example.com",
  networks: "Networks",
  networksHint: "Only these networks use the tunnel. Empty: full tunnel.",
  networksHintSsl:
    "Only these networks use the tunnel. Empty: the routes the gateway publishes.",
  probeHost: "Address",
  probeHostHint: "A destination machine, not the router.",
  method: "Method",
  pingTcp: "Ping, then TCP",
  tcp: "TCP only",
  tcpPort: "TCP port",
  probePortHint: "Never port 22: the server may block your address.",
  port: "Port",
  certificate: "Certificate",
  certificateHint: "Accepted server certificate fingerprint.",
  invalidPort: "Enter a port from 1 to 65535.",
  invalidProbePort: "Enter a TCP port from 1 to 65535, except 22.",
  networksTooMany: "At most 64 networks.",
  invalidOvpnRoute: "Enter an IPv4 route from /8 to /32, without host bits.",
  ovpnRouteReserved:
    "This range is reserved: 0.0.0.0/8, 127.0.0.0/8 and multicast cannot be routes.",
  invalidCertificate:
    "Enter the 64-character certificate fingerprint, or leave it empty.",
  invalidDomain: "Enter a domain like corp.example.com.",
  domainsLimit: "At most 8 domains, without repeats.",
  newProfileSecretsHint:
    "The password and the key are provided on the VPN card after saving.",
  stillToFillIn: "Still to fill in: {names}.",
  missingProbeHost: "Test address",
  routes: "Routes",
  fullTunnel: "Full tunnel",
  gatewayRoutes: "Gateway routes",
  secrets: "Secrets",
  psk: "Gateway key (PSK)",
  password: "User password",
  stored: "Stored in the keychain",
  notStored: "Not provided",
  change: "Change",
  provide: "Provide",
  save: "Save",
  savePending: "Saving…",
  saveRequiresAdmin: "Saving requires an administrator password.",
  removePending: "Removing…",
  removeVpn: "Remove VPN",
  cancel: "Cancel",
  reconnect: "Reconnect",
  disconnect: "Disconnect",
  tryAgain: "Try again",
  changePassword: "Change password",
  providePassword: "Provide password",
  viewLog: "View log",
  disconnectAll: "Disconnect all",
  testNow: "Test now",
  quit: menuCatalogs["en-US"].quit,
  quitConfirmOne: "1 VPN will be disconnected.",
  quitConfirmMany: "{count} VPNs will be disconnected.",
  disconnectAndQuit: "Disconnect and quit",
  quitWaiting: "Waiting for disconnection",
  quitError: "Could not confirm the disconnection. VPN Tray remains open.",
  quitErrorClose: "Close notice",
  emptyTitle: "No VPNs configured",
  emptyHint: "Add an IPsec IKEv2, Fortinet SSL VPN or OpenVPN to connect here.",
  helperBanner:
    "Install the component that starts tunnels. It requires your administrator password once.",
  welcomeTitle: "One step to go",
  welcomeHint:
    "Starting a tunnel requires administrator access. VPN Tray installs a small component so you do not need to enter your password every time.",
  component: "Component",
  installing: "Installing…",
  installConfirm:
    "Confirm with your administrator password in the system dialog.",
  installFailed: "Could not install",
  installedTitle: "Component installed",
  installedNext: "Now add your first VPN.",
  log: "Log",
  noLog: "No log yet",
  noLogHint: "No connections have been made with this VPN.",
  loadingLog: "Reading log…",
  lastLines: "Last 60 lines",
  copy: "Copy",
  copied: "Copied",
  refresh: "Refresh",
  removeTitle: "Remove {name}?",
  removeHint:
    "The profile and its keychain secrets will be deleted. The tunnel is disconnected first.",
  discardTitle: "Discard changes?",
  discardHint: "Your changes have not been saved.",
  keepEditing: "Keep editing",
  discard: "Discard",
  secretsTitle: "Secrets for {name}",
  secretsHint: "Stored in the system keychain, never in a profile file.",
  store: "Store",
  storeConnect: "Store and connect",
  demo: "Demonstration",
  demoHint: "Fictional profiles. No VPN connection is made.",
  demoState: "Demonstration state",
  backendUnavailable:
    "Could not reach VPN Tray. Reopen the panel to try again.",
  invalidSecret:
    "This value is too long or has a character that is not accepted. Check that it was copied whole.",
  secretDenied:
    "The system denied access to the saved password. Try again and allow access.",
  preferencesNotConfirmed:
    "The change was not confirmed. It may still be applied.",
  preferencesUnavailable: "Could not save the preferences.",
  startupRequiresApproval:
    "Allow VPN Tray to open at login in System Settings.",
  startupUnavailable: "Opening at login is not available in this version.",
  invalidName: "Enter a name.",
  invalidGateway: "Enter a valid gateway.",
  ovpnFileRequired: "Import the .ovpn file of this VPN.",
  invalidNetwork: "Invalid network. Example: 10.20.0.0/24",
  invalidProbe: "Enter a destination and a port from 1 to 65535, except 22.",
  // The host's catch-all for the profile fields it will not name: the id, the
  // username, the internal domains and the certificate (src/model.rs).
  invalidProfile: "Check the profile fields and try again.",
  error: "Could not complete the action.",
  notImplemented: "This feature is not available in this development version.",
  staleHint:
    "The tunnel appears connected, but traffic is not getting through.",
  droppedHint: "The connection dropped.",
  retryNotice: "Next try at {time}.",
  retryLine: "Next try at {time}",
  tryNow: "Try now",
  stopTrying: "Stop trying",
  testPassed: "Connected · test passed",
  testNoResponse: "Connected · test failed",
  logTestPassed: "Tunnel test: passed",
  logTestNoResponse: "Tunnel test: no response",
  failedAtHint: "Could not connect: failed at {step}. See the Log.",
  tokenModuleMissing:
    "The token module was not found. Check that the token software is installed and the path in the profile.",
  tokenModuleRefused:
    "The system did not load the token module. Update or reinstall the token software.",
  fortinetLoginInterrupted: "The connection dropped during the VPN login.",
  addressInUseHint:
    "Could not connect: {address} is already on {interface}. See the Log.",
  reaprovalHint:
    "This VPN's network policy is not approved yet, or the profile changed since. Run in a terminal",
  reaprovalCommand:
    "vpnt tunnel-policy <id> --fortinet-local-cidr <range> | sudo /usr/lib/vpnt/vpnt-tunneld policy apply",
  reaprovalCommandIpsec:
    "vpnt tunnel-policy <id> | sudo /usr/lib/vpnt/vpnt-tunneld policy apply",
  addressDeniedHint:
    "The gateway assigned an address outside the approved range. Verify the new local range and approve the policy again.",
  leaseHint:
    "Another VPN is using or updating reserved network resources. Check the active connections and try again.",
  routeConflictHint:
    "A VPN route or DNS server conflicts with a local network. Check the routes for the VPN, LAN, Wi-Fi or containers.",
  vpnPathConflictHint:
    "This VPN would cut off another one that is on. Turn the other one off and try again.",
  "step.profile": "profile",
  "step.runtime": "VPN component",
  "step.egress": "outgoing network",
  "step.spawn": "client start",
  "step.tunnel": "tunnel",
  "step.routes": "routes",
  "step.dns": "DNS",
  "step.verify": "traffic check",
  "step.health": "connection",
  credentialsHint: "The server rejected your username or password.",
  timeoutHint: "The gateway did not respond within 60 seconds.",
  secretHint: "The password for this VPN is not in the keychain.",
  programHint:
    "The VPN client is unavailable or this profile type is not supported on this platform.",
  checked: "Tunnel checked",
  noNetwork: "No network connection",
  waitingHelper: "Waiting for the component",
  update: "Update",
  helperOutdated: "The installed component needs an update.",
  "state.off": "Disconnected",
  "state.connecting": "Connecting…",
  "state.verifying": "Connected · testing the tunnel…",
  "state.connected": "Connected",
  "state.unresponsive": "No response through the tunnel",
  "state.reconnecting": "Reconnecting…",
  "state.disconnecting": "Disconnecting…",
  "state.dropped": "Connection dropped",
  "state.credentials_rejected": "Could not connect",
  "state.gateway_timeout": "Gateway did not respond",
  "state.missing_secret": "Password required",
  "state.missing_program": "VPN client unavailable or unsupported",
  "state.offline": "No network connection",
  "state.helper_missing": "Waiting for the component",
  "state.cleanup_unconfirmed": "Cleanup unconfirmed",
};

export type MessageKey = keyof typeof en;
const pt: Record<MessageKey, string> = {
  cleanupHint: "Limpando a tentativa anterior…",
  cleanupUnconfirmedHint:
    "A sessão anterior deixou recursos que o VPN Tray não conseguiu confirmar como removidos. Os outros perfis continuam disponíveis.",
  checkAgain: "Conferir de novo",
  ...nativeCatalogs["pt-BR"],
  appName: "VPN Tray",
  vpns: "VPNs",
  componentRemoveTitle: "Remover o componente de VPN?",
  componentUpdateBlocked: "Desligue as VPNs ativas para atualizar.",
  componentInstallBlocked: "Desligue as VPNs ativas para instalar.",
  componentRemoveHint:
    "Os túneis atuais serão desligados e esta conta perderá o acesso aos túneis. Perfis e credenciais salvas serão mantidos. Outras contas cadastradas continuam com acesso.",
  componentRemoveLeftovers:
    "Uma VPN pode ter deixado rotas ou DNS neste Mac. Depois de remover o componente, reinicie o Mac para a rede voltar ao normal.",
  componentInstallPending:
    "Conclua ou cancele no Instalador do macOS e feche a janela dele. Aguardando o componente instalado confirmar que está pronto.",
  componentUpdateStarting:
    "Atualizando o componente. Siga a janela que o macOS abrir.",
  componentUpdatePending:
    "Autorize ou cancele na janela de senha do macOS. Aguardando a atualização do componente terminar.",
  componentRemovePending:
    "Autorize ou cancele no diálogo de senha do macOS. Aguardando o término da remoção.",
  enrollBanner:
    "O componente está instalado. Autorize esta conta para ligar túneis.",
  enroll: "Autorizar esta conta",
  enrollPending:
    "Autorize na janela de senha do macOS. Aguardando o cadastro da conta.",
  enrollFailed: "Esta conta não foi autorizada. Tente de novo.",
  componentSettling:
    "Aguardando o encerramento da operação anterior. Ainda não é possível iniciar outra instalação ou remoção.",
  componentBusy: "Uma alteração do componente ainda está pendente.",
  helperPreviousSession:
    "A sessão anterior ainda está terminando. O VPN Tray continua quando ela acabar.",
  previousSessionFinishing:
    "A sessão anterior ainda está terminando. Tente de novo em instantes.",
  componentExpired:
    "O prazo da operação venceu. Ela ainda pode estar terminando. Nenhum novo pedido será enviado automaticamente.",
  componentUnconfirmed:
    "Não foi possível confirmar a alteração do componente. Confira o estado dele antes de tentar novamente.",
  componentIncompatible:
    "Este app não pode usar seu pacote ou o componente instalado. Abra novamente um app VPN Tray completo e compatível.",
  adminPending:
    "Aguardando autorização e confirmação. Para cancelar, use o diálogo de autorização do macOS.",
  adminBusy: "Outra alteração administrativa ainda está pendente.",
  profileBusy: "Desligue esta VPN antes de alterar seu perfil.",
  adminExpired: "A autorização expirou. Nenhum novo pedido será enviado.",
  adminUnconfirmed:
    "Não foi possível confirmar a alteração. Confira o perfil antes de tentar novamente.",
  adminIncompatible:
    "Atualize o componente de administrador antes de alterar os perfis.",
  secretCleanupFailed:
    "O perfil foi removido, mas não foi possível apagar suas credenciais salvas.",
  preferences: "Preferências",
  back: "Voltar",
  options: "Opções",
  close: "Fechar",
  dismissNotice: "Fechar aviso",
  loading: "Carregando…",
  remove: "Remover",
  general: "Geral",
  language: "Idioma",
  system: "Sistema",
  theme: "Tema",
  light: "Claro",
  dark: "Escuro",
  startAtLogin: "Abrir ao iniciar a sessão",
  testEveryHelp:
    "Intervalo em que o VPN Tray verifica se cada túnel conectado ainda passa tráfego.",
  notifyStaleHelp:
    "Mostra uma notificação quando um túnel conectado para de passar tráfego.",
  autoReconnectHelp:
    "Reconecta depois de 3 testes seguidos com falha ou quando a VPN cai. A VPN que pede aprovação no celular só avisa.",
  componentHelp:
    "Um pequeno componente privilegiado inicia e encerra túneis somente dos perfis de VPN cadastrados. Instalar ou remover pede a senha de administrador.",
  tunnelTest: "Teste do túnel",
  testEvery: "Testar a cada",
  seconds: "{count} s",
  minutes: "{count} min",
  hours: "{count} h",
  days: "{count} d",
  updates: "Atualizações",
  updateAvailableTitle: "VPN Tray {version} disponível",
  viewRelease: "Ver a versão",
  later: "Depois",
  updateMode: "Ao sair versão nova",
  updateModeNotify: "Avisar",
  updateModeAuto: "Atualizar sozinho",
  updateModeAutoHint: "Com as VPNs desligadas",
  updateModeHelp:
    "“Atualizar sozinho” troca a versão quando todas as VPNs estão desligadas, esta janela está fechada e nenhum formulário ficou pela metade. Se a versão nova precisar da senha do Mac, o app só avisa.",
  updateModeOff: "Não verificar",
  appVersion: "Versão {version}",
  updateIdle: "Ainda não conferida",
  updateChecking: "Verificando…",
  updateCurrent: "Em dia, conferida há {time}",
  updateAvailable: "{version} disponível",
  updateFailed: "Não foi possível verificar",
  checkNow: "Verificar agora",
  updateWhatsNew: "Ver o que mudou",
  updateRunningTitle: "Atualizando para a {version}",
  updateReadyTitle: "Atualizar para a {version}?",
  updateDownloading: "Baixando…",
  updateDownloadingSize: "Baixando: {received} de {size} MB",
  updateVerifying: "Conferindo…",
  updateReturnOne:
    "{names} vai desligar agora e liga sozinha quando o app reabrir.",
  updateReturnMany:
    "{names} vão desligar agora e ligam sozinhas quando o app reabrir.",
  updateStayOne:
    "{names} desliga e fica desligada, porque precisa de nova aprovação no celular.",
  updateStayMany:
    "{names} desligam e ficam desligadas, porque precisam de nova aprovação no celular.",
  updateStayAlsoOne:
    "{names} também desliga e fica desligada, porque precisa de nova aprovação no celular.",
  updateStayAlsoMany:
    "{names} também desligam e ficam desligadas, porque precisam de nova aprovação no celular.",
  updateStayOtherOne: "{names} desliga e fica desligada.",
  updateStayOtherMany: "{names} desligam e ficam desligadas.",
  updateComponent:
    "Esta versão também atualiza o componente de administrador. O macOS vai pedir a sua senha.",
  updateComponentFirst: "As VPNs só ligam depois disso.",
  updatePassword:
    "O sistema vai pedir a senha de administrador. Depois disso, o app fecha e reabre.",
  updateReopens: "O app vai fechar e reabrir.",
  updateListChanged: "A lista de VPNs mudou. Confira antes de atualizar.",
  updateConfirm: "Desligar e atualizar",
  updateDisconnecting: "Desligando as VPNs…",
  updateInstalling: "Instalando. O app vai reabrir…",
  updateInstallingPassword:
    "Autorize na janela do sistema. Depois, o app vai reabrir…",
  updateInstallFailed: "A atualização falhou",
  updateManual: "Baixar à mão",
  updateKeepsWorking: "A versão {version} continua funcionando.",
  updateVpnsReturn:
    "Se alguma VPN desligou, ela volta sozinha, menos a que precisa de aprovação no celular ou de uma senha.",
  "updateFailure.download": "O download não terminou.",
  "updateFailure.damaged":
    "O arquivo baixado não é o anunciado e foi descartado.",
  "updateFailure.untrusted":
    "O arquivo baixado não passou na conferência de segurança e foi descartado.",
  "updateFailure.system": "A versão nova precisa de um macOS mais recente.",
  "updateFailure.location": "O app não pode ser trocado na pasta em que está.",
  "updateFailure.space":
    "Não há espaço livre suficiente. Libere espaço antes de tentar de novo.",
  "updateFailure.install": "Não foi possível trocar o app.",
  "updateFailure.vpn":
    "Não foi possível confirmar que as VPNs desligaram, e nada foi trocado.",
  "updateFailure.restart": "A versão nova não abriu, e a anterior voltou.",
  "updateFailure.canceled": "A senha não foi informada, e nada foi trocado.",
  "updateFailure.denied": "O sistema não autorizou a troca.",
  "updateFailure.dependency":
    "Falta no sistema um pacote que a versão nova exige. Atualize o sistema antes de tentar de novo.",
  "updateFailure.busy":
    "O sistema está instalando outro pacote. Espere terminar antes de tentar de novo.",
  "updateFailure.other": "Não foi possível concluir a atualização.",
  notifyStale: "Avisar se ficar sem resposta",
  autoReconnect: "Reconectar sozinho",
  afterThree: "Depois de 3 testes sem resposta ou de uma queda",
  administrator: "Acesso de administrador",
  helperInstalled: "Componente instalado",
  helperMissing: "Componente não instalado",
  helperHint: "Sem ele não dá para ligar túneis",
  install: "Instalar",
  installedHint: "Liga e desliga sem pedir senha",
  about: "Sobre",
  aboutText:
    "Liga, desliga e acompanha VPNs pela barra de menus. Código aberto, licença MIT.",
  projectPage: "Página do projeto",
  version: "VPN Tray {version}",
  addVpn: "Adicionar VPN",
  newVpn: "Nova VPN",
  chooseType: "Escolha o tipo",
  ipsec: "IPsec IKEv2",
  ssl: "SSL VPN Fortinet",
  ipsecHint: "strongSwan: usuário, senha e chave",
  sslHint: "openfortivpn: usuário e senha",
  ovpn: "OpenVPN",
  ovpnHint: "Certificado em token PKCS#11",
  ovpnConfiguration: "Configuração",
  ovpnImport: "Importar .ovpn",
  ovpnImported: "Configuração importada.",
  ovpnTooLarge: "O .ovpn precisa caber em um pedido de 64 KiB.",
  ovpnNotUtf8: "Salve o .ovpn em UTF-8 e tente de novo.",
  ovpnMalformed: "O .ovpn está malformado.",
  ovpnNoRemote: "O .ovpn não indica um servidor remoto.",
  ovpnMissingCa: "O .ovpn precisa incluir um bloco de CA.",
  ovpnForbidden: "O .ovpn usa uma diretiva proibida: {directive}.",
  ovpnInvalidLine: "O .ovpn tem uma linha que não é uma diretiva válida.",
  ovpnImportError: "Não foi possível inspecionar o .ovpn.",
  ovpnCertificates: "Certificados",
  ovpnListCertificates: "Listar certificados",
  ovpnCertDetails: "Emissor: {issuer} · Validade: {start} a {end}",
  ovpnCertMissing: "Não informado",
  ovpnNoCertificates: "Nenhum certificado com chave privada foi encontrado.",
  ovpnChooseCertificate: "Escolha um certificado do token.",
  ovpnTokenUnavailable: "Não foi possível listar os certificados do token.",
  ovpnInvalidModule:
    "Informe o caminho absoluto de um módulo PKCS#11 .so ou .dylib.",
  ovpnUntrustedModule: "O módulo PKCS#11 ou suas pastas não são confiáveis.",
  ovpnAdvanced: "Avançado",
  ovpnModule: "Módulo PKCS#11",
  ovpnTls: "Assinaturas TLS",
  ovpnTlsPkcs1: "Só PKCS#1",
  ovpnTlsAny: "Qualquer assinatura compatível",
  ovpnTlsHint: "TLS 1.3 com RSA-PSS não funciona com alguns tokens em nuvem.",
  ovpnApprovalHint:
    "Se o app do seu certificado pedir aprovação, confirme por lá.",
  ovpnRejected: "A autenticação por certificado foi recusada.",
  ovpnRouteDiagnostics: "Diagnóstico de rota OpenVPN",
  ovpnRouteDestination: "Destino IPv4",
  ovpnRouteInspect: "Verificar rota",
  ovpnRouteInterface: "Interface da VPN",
  ovpnRouteCoverage: "Rota recebida",
  ovpnRouteConfiguration: "Configuração",
  ovpnRouteUnknown: "Desconhecida",
  ovpnRouteUnavailable: "Diagnóstico indisponível",
  ovpnRouteCoverageNotObserved: "Rotas recebidas ainda não observadas",
  ovpnRouteCoverageCovered: "Uma rota recebida cobre o destino",
  ovpnRouteCoverageNotCovered: "Nenhuma rota recebida cobre o destino",
  ovpnRouteConfigurationNotAttempted: "Configuração ainda não tentada",
  ovpnRouteConfigurationParserRejected:
    "Dados de rede do OpenVPN recusados pelo vpnt",
  ovpnRouteConfigurationLocalRejected: "Configuração recusada pelo vpnt",
  ovpnRouteConfigurationHelperRejected:
    "Configuração recusada pelo serviço de rede",
  ovpnRouteConfigurationApplied: "Configuração aplicada",
  ovpnRouteConfigurationWithdrawn: "Configuração retirada",
  ovpnAdditionalRoutes: "Rotas IPv4 adicionais",
  ovpnAdditionalRoutesHint:
    "Separe os CIDRs por vírgulas. As rotas se somam às enviadas pelo servidor.",
  "state.awaiting_approval": "Aguardando aprovação",
  programsHint: "O componente de VPN inclui os clientes necessários.",
  name: "Nome",
  type: "Tipo",
  gateway: "Gateway",
  username: "Usuário",
  profileDetails: "Detalhes de {name}",
  usernameShellError:
    "Isto parece uma expressão de shell; informe o nome de usuário literal.",
  secretShellWarning:
    "Isto parece uma expressão de shell. Os segredos são usados literalmente; confira se este é o valor desejado.",
  dnsDomains: "Domínios internos",
  dnsDomainsHint:
    "Opcional. Com a VPN ligada, estes domínios usam o DNS da VPN; o resto não muda. Ex.: corp.example.com",
  networks: "Redes",
  networksHint: "Só estas redes passam pelo túnel. Vazio: túnel completo.",
  networksHintSsl:
    "Só estas redes passam pelo túnel. Vazio: as rotas que o gateway publica.",
  probeHost: "Endereço",
  probeHostHint: "Uma máquina do destino, não o roteador.",
  method: "Método",
  pingTcp: "Ping, depois TCP",
  tcp: "Só TCP",
  tcpPort: "Porta TCP",
  probePortHint: "Nunca a 22: o servidor pode banir o endereço.",
  port: "Porta",
  certificate: "Certificado",
  certificateHint: "Impressão digital aceita do servidor.",
  invalidPort: "Informe uma porta de 1 a 65535.",
  invalidProbePort: "Informe uma porta TCP de 1 a 65535, exceto 22.",
  networksTooMany: "No máximo 64 redes.",
  invalidOvpnRoute: "Informe uma rota IPv4 de /8 a /32, sem bits de host.",
  ovpnRouteReserved:
    "Esta faixa é reservada: 0.0.0.0/8, 127.0.0.0/8 e multicast não podem ser rotas.",
  invalidCertificate:
    "Informe a impressão digital de 64 caracteres do certificado, ou deixe vazio.",
  invalidDomain: "Informe um domínio como corp.example.com.",
  domainsLimit: "No máximo 8 domínios, sem repetição.",
  newProfileSecretsHint:
    "A senha e a chave são informadas no cartão da VPN depois de salvar.",
  stillToFillIn: "Falta preencher: {names}.",
  missingProbeHost: "Endereço do teste",
  routes: "Rotas",
  fullTunnel: "Túnel completo",
  gatewayRoutes: "Rotas do gateway",
  secrets: "Segredos",
  psk: "Chave do gateway (PSK)",
  password: "Senha do usuário",
  stored: "Guardada no chaveiro",
  notStored: "Não informada",
  change: "Trocar",
  provide: "Informar",
  save: "Salvar",
  savePending: "Salvando…",
  saveRequiresAdmin: "Salvar pede a senha de administrador.",
  removePending: "Removendo…",
  removeVpn: "Remover VPN",
  cancel: "Cancelar",
  reconnect: "Reconectar",
  disconnect: "Desligar",
  tryAgain: "Tentar de novo",
  changePassword: "Trocar senha",
  providePassword: "Informar senha",
  viewLog: "Ver log",
  disconnectAll: "Desligar tudo",
  testNow: "Testar agora",
  quit: menuCatalogs["pt-BR"].quit,
  quitConfirmOne: "1 VPN será desconectada.",
  quitConfirmMany: "{count} VPNs serão desconectadas.",
  disconnectAndQuit: "Desconectar e sair",
  quitWaiting: "Aguardando a desconexão",
  quitError:
    "Não foi possível confirmar a desconexão. O VPN Tray continua aberto.",
  quitErrorClose: "Fechar aviso",
  emptyTitle: "Nenhuma VPN cadastrada",
  emptyHint:
    "Cadastre uma VPN IPsec IKEv2, SSL VPN Fortinet ou OpenVPN para ligar por aqui.",
  helperBanner:
    "Falta instalar o componente que liga os túneis. É uma vez só, com a senha de administrador.",
  welcomeTitle: "Falta um passo",
  welcomeHint:
    "Ligar um túnel exige acesso de administrador. O VPN Tray instala um componente pequeno para não pedir a senha toda vez.",
  component: "Componente",
  installing: "Instalando…",
  installConfirm: "Confirme com a senha de administrador na janela do sistema.",
  installFailed: "Não foi possível instalar",
  installedTitle: "Componente instalado",
  installedNext: "Agora cadastre a primeira VPN.",
  log: "Log",
  noLog: "Ainda não há log",
  noLogHint: "Nenhuma conexão foi feita com esta VPN.",
  loadingLog: "Lendo o log…",
  lastLines: "Últimas 60 linhas",
  copy: "Copiar",
  copied: "Copiado",
  refresh: "Atualizar",
  removeTitle: "Remover a VPN {name}?",
  removeHint:
    "O perfil e os segredos dela no chaveiro são apagados. O túnel é desligado antes.",
  discardTitle: "Descartar as mudanças?",
  discardHint: "As alterações ainda não foram salvas.",
  keepEditing: "Continuar editando",
  discard: "Descartar",
  secretsTitle: "Segredos de {name}",
  secretsHint: "Ficam no chaveiro do sistema, nunca em um arquivo de perfil.",
  store: "Guardar",
  storeConnect: "Guardar e conectar",
  demo: "Demonstração",
  demoHint: "Perfis fictícios. Nenhuma conexão de VPN é feita.",
  demoState: "Estado da demonstração",
  backendUnavailable:
    "Não foi possível falar com o VPN Tray. Abra o painel de novo para tentar.",
  invalidSecret:
    "Esse valor é longo demais ou tem um caractere que não é aceito. Confira se foi copiado inteiro.",
  secretDenied:
    "O sistema negou o acesso à senha salva. Tente de novo e permita o acesso.",
  preferencesNotConfirmed:
    "A alteração não foi confirmada. Ela ainda pode ser aplicada.",
  preferencesUnavailable: "Não foi possível salvar as preferências.",
  startupRequiresApproval:
    "Permita a abertura no login nos Ajustes do Sistema.",
  startupUnavailable:
    "Abrir ao iniciar a sessão ainda não está disponível nesta versão.",
  invalidName: "Informe um nome.",
  invalidGateway: "Informe um gateway válido.",
  ovpnFileRequired: "Importe o arquivo .ovpn desta VPN.",
  invalidNetwork: "Rede inválida. Exemplo: 10.20.0.0/24",
  invalidProbe: "Informe um destino e uma porta de 1 a 65535, exceto 22.",
  // O residual do host para os campos de perfil que ele não nomeia: o id, o
  // usuário, os domínios internos e o certificado (src/model.rs).
  invalidProfile: "Confira os campos do perfil e tente de novo.",
  error: "Não foi possível concluir a ação.",
  notImplemented:
    "Esta função ainda não está disponível nesta versão de desenvolvimento.",
  staleHint: "O túnel parece ligado, mas nada passa por ele.",
  droppedHint: "A conexão caiu.",
  retryNotice: "Nova tentativa às {time}.",
  retryLine: "Nova tentativa às {time}",
  tryNow: "Tentar agora",
  stopTrying: "Parar de tentar",
  testPassed: "Conectado · o teste passou",
  testNoResponse: "Conectado · o teste não passou",
  logTestPassed: "Teste do túnel: passou",
  logTestNoResponse: "Teste do túnel: sem resposta",
  failedAtHint: "Não foi possível ligar: falhou em {step}. Veja o Log.",
  tokenModuleMissing:
    "Não encontrei o módulo do token. Confira se o programa do token está instalado e o caminho no perfil.",
  tokenModuleRefused:
    "O sistema não carregou o módulo do token. Atualize ou reinstale o programa do token.",
  fortinetLoginInterrupted: "A conexão caiu durante o login na VPN.",
  addressInUseHint:
    "Não foi possível ligar: {address} já está em {interface}. Veja o Log.",
  reaprovalHint:
    "A política de rede desta VPN ainda não foi aprovada, ou o perfil mudou depois. Rode no terminal",
  reaprovalCommand:
    "vpnt tunnel-policy <id> --fortinet-local-cidr <faixa> | sudo /usr/lib/vpnt/vpnt-tunneld policy apply",
  reaprovalCommandIpsec:
    "vpnt tunnel-policy <id> | sudo /usr/lib/vpnt/vpnt-tunneld policy apply",
  addressDeniedHint:
    "O gateway atribuiu um endereço fora da faixa aprovada. Confira a nova faixa local e aprove a política novamente.",
  leaseHint:
    "Outra VPN está usando ou atualizando recursos de rede reservados. Confira as conexões ativas e tente novamente.",
  routeConflictHint:
    "Uma rota ou um servidor DNS da VPN conflita com uma rede local. Confira as rotas da VPN, da LAN, do Wi-Fi ou de contêineres.",
  vpnPathConflictHint:
    "Esta VPN cortaria o caminho de outra que está ligada. Desligue a outra e tente de novo.",
  "step.profile": "perfil",
  "step.runtime": "componente da VPN",
  "step.egress": "rede de saída",
  "step.spawn": "início do cliente",
  "step.tunnel": "túnel",
  "step.routes": "rotas",
  "step.dns": "DNS",
  "step.verify": "teste de tráfego",
  "step.health": "conexão",
  credentialsHint: "O servidor recusou o usuário ou a senha.",
  timeoutHint: "O gateway não respondeu em 60 segundos.",
  secretHint: "A senha desta VPN não está no chaveiro.",
  programHint:
    "O cliente de VPN está indisponível ou este tipo de perfil não é compatível com esta plataforma.",
  checked: "Túnel testado",
  noNetwork: "Sem rede no computador",
  waitingHelper: "Aguardando o componente",
  update: "Atualizar",
  helperOutdated: "O componente instalado precisa ser atualizado.",
  "state.off": "Desligado",
  "state.connecting": "Conectando…",
  "state.verifying": "Conectado · testando o túnel…",
  "state.connected": "Conectado",
  "state.unresponsive": "Sem resposta pelo túnel",
  "state.reconnecting": "Reconectando…",
  "state.disconnecting": "Desligando…",
  "state.dropped": "A conexão caiu",
  "state.credentials_rejected": "Não conectou",
  "state.gateway_timeout": "O gateway não respondeu",
  "state.missing_secret": "Falta a senha",
  "state.missing_program": "Cliente de VPN indisponível ou não compatível",
  "state.offline": "Sem rede no computador",
  "state.helper_missing": "Aguardando o componente",
  "state.cleanup_unconfirmed": "Limpeza não confirmada",
};

export const catalogs: Record<Locale, Record<MessageKey, string>> = {
  "pt-BR": pt,
  "en-US": en,
};

export function resolveLocale(
  preference: LocalePreference,
  languages: readonly string[],
): Locale {
  if (preference !== "system") return preference;
  for (const language of languages) {
    if (/^pt(?:-|$)/i.test(language)) return "pt-BR";
    if (/^en(?:-|$)/i.test(language)) return "en-US";
  }
  return "en-US";
}

export function translate(
  locale: Locale,
  key: MessageKey,
  values: Record<string, string | number> = {},
): string {
  return catalogs[locale][key].replace(/\{(\w+)\}/g, (match, name: string) =>
    String(values[name] ?? match),
  );
}
