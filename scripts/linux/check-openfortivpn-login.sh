#!/usr/bin/env bash
# Proves, on a compiled openfortivpn, that a failed login says what kind of
# failure it was (VPT-198 stage 2):
#
#   a refused login (200 without a session cookie, an HTTP 4xx, or any other
#   return) prints one fixed "VPN login refused: ..." line and then the
#   "Could not authenticate" line the app reads as a rejected credential;
#   a broken connection (TLS error, bad HTTP response, HTTP 5xx) prints one
#   fixed "VPN login interrupted: ..." line and no "Could not authenticate"
#   line, so the attempt ends as a plain failure instead.
#
# usage: scripts/linux/check-openfortivpn-login.sh <path-to-openfortivpn>
#
# Everything is local and synthetic, like check-openfortivpn-pinentry.sh: a
# throwaway CA and server certificate, a Python TLS server on 127.0.0.1, and
# a fake pinentry. The server body carries the synthetic password and a body
# marker, and neither may appear in the client's output. pppd is never
# needed: the client stops at the login. No network, no sudo. The client
# refuses a non-root effective uid, so on Linux an unprivileged user
# namespace gives it uid 0, and on macOS a test-only library built here
# in the throwaway directory interposes geteuid through the
# __DATA,__interpose section and is passed only to the client process,
# with DYLD_INSERT_LIBRARIES. It is not shipped, and the client under
# test is never modified. A hardened client ignores the library and
# fails with the client's own root message, as it should.
#
# Exit status: 0 when every case behaves as required, 1 when one does not
# (a binary without the login-failure patch fails every case), 2 when the
# setup cannot run.

set -uo pipefail

if [ "$#" -ne 1 ] || [ ! -x "$1" ]; then
  echo "usage: $0 <path-to-openfortivpn>" >&2
  exit 2
fi
BIN=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1") || exit 2
for tool in openssl mktemp grep cut tr python3; do
  command -v "$tool" > /dev/null 2>&1 || { echo "missing tool: $tool" >&2; exit 2; }
done
AS_ROOT=""
SHIM=""
if [ "$(id -u)" -eq 0 ]; then
  AS_ROOT=""
elif [ "$(uname -s)" = Darwin ]; then
  command -v cc > /dev/null 2>&1 || { echo "missing tool: cc" >&2; exit 2; }
  # The interposing library is built below, inside the throwaway directory.
else
  command -v unshare > /dev/null 2>&1 || { echo "missing tool: unshare" >&2; exit 2; }
  unshare -Ur true 2> /dev/null || { echo "unprivileged user namespaces are unavailable" >&2; exit 2; }
  AS_ROOT="unshare -Ur"
fi

ROOT=$(cd -- "$(dirname -- "$0")/../.." && pwd -P) || { echo "cannot resolve fixture root" >&2; exit 2; }
BASE=${TMPDIR:-}
if [ -z "$BASE" ]; then
  BASE="$ROOT/.tmp"
fi
mkdir -p -- "$BASE" || exit 2
T=$(mktemp -d "$BASE/vpnt-ofv-login.XXXXXX") || exit 2
cleanup() { rm -rf -- "$T"; }
trap cleanup EXIT
cd "$T" || exit 2

if [ -z "$AS_ROOT" ] && [ "$(uname -s)" = Darwin ] && [ "$(id -u)" -ne 0 ]; then
  # openfortivpn main.c refuses geteuid() != 0. Answer 0 for the client
  # process only, through a library this test compiles and loads with
  # DYLD_INSERT_LIBRARIES. A plain symbol does not interpose because of
  # the two-level namespace; the __DATA,__interpose section does. It is
  # not shipped, and the client under test is never modified.
  cat > fake-root.c << 'C'
#include <unistd.h>
static uid_t root_uid(void) { return 0; }
__attribute__((used, section("__DATA,__interpose"))) static const struct { const void *replacement, *original; } pairs[] = {{(const void *)root_uid, (const void *)geteuid}};
C
  /usr/bin/cc -dynamiclib -o fake-root.dylib fake-root.c || { echo "setup failed: fake-root shim" >&2; exit 2; }
  SHIM="$T/fake-root.dylib"
fi

PASSWORD="synthetic-pw-$(openssl rand -hex 8)"
BODY_MARKER="login-body-secret-$(openssl rand -hex 8)"
: > empty.conf
fail_setup() { echo "setup failed: $1" >&2; exit 2; }

openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 \
  -subj "/CN=vpnt login test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" > /dev/null 2>&1 || fail_setup "ca"
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr \
  -subj "/CN=localhost" > /dev/null 2>&1 || fail_setup "server key"
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > srv.ext
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
  -out srv.pem -extfile srv.ext > /dev/null 2>&1 || fail_setup "server cert"
SRV_DIGEST=$(openssl x509 -in srv.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
[ "${#SRV_DIGEST}" -eq 64 ] || fail_setup "digest"

# The fake pinentry: answers the Assuan exchange of the client with the
# synthetic password, nothing else.
cat > pinentry.py << 'PY'
#!/usr/bin/env python3
import sys
password = sys.argv[1]
sys.stdout.write("OK Pleased to meet you\n"); sys.stdout.flush()
for line in sys.stdin:
    word = line.strip().split(" ")[0]
    if word == "GETPIN":
        sys.stdout.write("D " + password + "\nOK\n")
    elif word in ("BYE", ""):
        break
    else:
        sys.stdout.write("OK\n")
    sys.stdout.flush()
PY
chmod +x pinentry.py
printf '#!/bin/sh\nexec python3 %s/pinentry.py %s\n' "$T" "$PASSWORD" > pinentry
chmod +x pinentry

# drive <mode> : runs the client against a TLS server that answers the login
# per <mode> (nocookie | status:NNN | tls-close | badres) and prints
# `rc=<exit> login=<yes|no> logout=<yes|no> error=<text>`.
drive() {
  python3 - "$BIN" "$T" "$AS_ROOT" "$SRV_DIGEST" "$PASSWORD" "$BODY_MARKER" "$1" "$SHIM" << 'PY'
import os, re, socket, ssl, subprocess, sys, time
binary, tmp, as_root, pin, password, marker, mode, shim = sys.argv[1:9]
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(tmp + "/srv.pem", tmp + "/srv.key")
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(4)
listener.settimeout(15)
argv = as_root.split() + [binary, "localhost:%d" % listener.getsockname()[1],
    "-c", tmp + "/empty.conf", "-u", "tester", "--pinentry=" + tmp + "/pinentry",
    "--ca-file", tmp + "/ca.pem", "--trusted-cert", pin, "--no-routes", "--no-dns"]
child_env = {"HOME": tmp, "PATH": os.environ["PATH"]}
if shim:
    # The fake TLS server is this driver, so it never gets the library.
    # The fake pinentry is spawned by the client and inherits the
    # variable, but the library only changes the geteuid answer, which
    # the pinentry never calls.
    child_env["DYLD_INSERT_LIBRARIES"] = shim
# A runtime built by scripts/macos/build-runtime.py references its installed
# prefix for its private libraries; in staging that prefix does not exist,
# so point dyld at the sibling lib/ the same way verify_runtime does. A
# plain build has no sibling lib/ and is unaffected.
libdir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(binary))), "lib")
if os.path.isdir(libdir):
    child_env["DYLD_LIBRARY_PATH"] = libdir
    if os.path.isdir(os.path.join(libdir, "ossl-modules")):
        child_env["OPENSSL_MODULES"] = os.path.join(libdir, "ossl-modules")
    child_env["OPENSSL_CONF"] = "/dev/null"
child = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
    stdout=open(tmp + "/client.log", "w"), stderr=subprocess.STDOUT,
    env=child_env)
out = {"rc": 124, "login": "no", "logout": "no", "error": ""}
try:
    while child.poll() is None:
        try:
            raw, _ = listener.accept()
        except OSError:
            break
        try:
            tls = context.wrap_socket(raw, server_side=True)
        except OSError:
            continue
        tls.settimeout(5)
        data = b""
        try:
            while b"\r\n\r\n" not in data and len(data) < 8192:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            length = re.search(rb"content-length: *(\d+)", head, re.I)
            while length and len(body) < int(length.group(1)):
                chunk = tls.recv(4096)
                if not chunk:
                    break
                body += chunk
        except OSError:
            pass
        if b"/remote/logout" in data:
            out["logout"] = "yes"
            try:
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            try:
                tls.close()
            except OSError:
                pass
            continue
        if b"/remote/logincheck" in data:
            out["login"] = "yes"
        if mode == "tls-close":
            # No response at all: the TLS read fails, on the retry too.
            try:
                tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
            except OSError:
                pass
            try:
                tls.close()
            except OSError:
                pass
        elif mode == "badres":
            try:
                tls.sendall(b"NOT-HTTP/1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            try:
                tls.close()
            except OSError:
                pass
        else:
            if mode == "nocookie":
                code, phrase = 200, "OK"
            else:
                code = int(mode.split(":", 1)[1])
                phrase = {400: "Bad Request", 403: "Forbidden", 499: "Client Closed",
                          500: "Internal Server Error", 503: "Service Unavailable",
                          599: "Server Closed"}.get(code, "Status")
            body_out = ("login body " + password + " " + marker).encode()
            try:
                tls.sendall(("HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
                             % (code, phrase, len(body_out))).encode() + body_out)
            except OSError:
                pass
            try:
                tls.close()
            except OSError:
                pass
    try:
        out["rc"] = child.wait(timeout=15)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
        out["rc"] = 124
except Exception as error:  # reported as a failing verdict, never swallowed
    out["error"] = type(error).__name__ + ":" + str(error).replace(" ", "_")
    if child.poll() is None:
        child.kill()
        child.wait()
    out["rc"] = 124
finally:
    listener.close()
print(" ".join("%s=%s" % item for item in out.items()))
PY
}

FAILURES=0
verdict() { # $1 = label, $2 = PASS|FAIL, $3 = reason
  printf '%-5s %s: %s\n' "$2" "$1" "$3"
  [ "$2" = PASS ] || FAILURES=$((FAILURES + 1))
}
field() { printf '%s' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }

# run_case <label> <mode> <expected reason line> <expect Could-not: yes|no>
run_case() {
  local label=$1 mode=$2 reason=$3 expect_auth=$4 result rc login logout err
  result=$(drive "$mode" 2> driver.err) || {
    verdict "$label" FAIL "driver failed: $(tr '\n' ' ' < driver.err)"
    return
  }
  rc=$(field "$result" rc); login=$(field "$result" login)
  logout=$(field "$result" logout); err=$(field "$result" error)
  local reason_count auth_count reason_line auth_line
  # Exact whole lines: a reason with a status or any other suffix is not the
  # fixed line, and must fail the case.
  reason_count=$(grep -c -x -F -- "$reason" client.log || true)
  auth_count=$(grep -c -x -F 'ERROR:  Could not authenticate to gateway. Please check the password, client certificate, etc.' client.log || true)
  reason_line=$(grep -n -x -F -- "$reason" client.log | head -n 1 | cut -d: -f1)
  auth_line=$(grep -n -x -F 'ERROR:  Could not authenticate to gateway. Please check the password, client certificate, etc.' client.log | head -n 1 | cut -d: -f1)
  if [ -n "$err" ] || [ "$login" != yes ] || [ "$rc" = 0 ] || [ "$rc" = 124 ]; then
    verdict "$label" FAIL "driver=$result"
    return
  fi
  if grep -q -F -- "$PASSWORD" client.log || grep -q -F -- "$BODY_MARKER" client.log; then
    verdict "$label" FAIL "the password or the server body reached the client output"
    return
  fi
  if [ "$reason_count" -ne 1 ]; then
    verdict "$label" FAIL "reason line seen $reason_count time(s), want 1: $(grep -F 'VPN login' client.log | tr '\n' '|')"
    return
  fi
  if [ "$expect_auth" = yes ]; then
    if [ "$auth_count" -ne 1 ] || [ -z "$reason_line" ] || [ -z "$auth_line" ] || [ "$reason_line" -ge "$auth_line" ]; then
      verdict "$label" FAIL "Could-not line seen $auth_count time(s), reason at $reason_line, auth at $auth_line"
      return
    fi
  elif [ "$auth_count" -ne 0 ]; then
    verdict "$label" FAIL "interruption printed the refusal line $auth_count time(s)"
    return
  fi
  verdict "$label" PASS "reason once, Could-not=$expect_auth, exit $rc, login=$login logout=$logout"
}

echo "binary: $BIN"
run_case "200 without cookie  -> refused, no session cookie" nocookie \
  'ERROR:  VPN login refused: no session cookie.' yes
run_case "400 -> refused, HTTP client error" status:400 \
  'ERROR:  VPN login refused: HTTP client error.' yes
run_case "403 -> refused, HTTP client error" status:403 \
  'ERROR:  VPN login refused: HTTP client error.' yes
run_case "499 -> refused, HTTP client error" status:499 \
  'ERROR:  VPN login refused: HTTP client error.' yes
run_case "500 -> interrupted, HTTP server error" status:500 \
  'ERROR:  VPN login interrupted: HTTP server error.' no
run_case "503 -> interrupted, HTTP server error" status:503 \
  'ERROR:  VPN login interrupted: HTTP server error.' no
run_case "599 -> interrupted, HTTP server error" status:599 \
  'ERROR:  VPN login interrupted: HTTP server error.' no
run_case "connection closed -> interrupted, TLS error" tls-close \
  'ERROR:  VPN login interrupted: TLS error.' no
run_case "no valid status line -> interrupted, bad HTTP response" badres \
  'ERROR:  VPN login interrupted: bad HTTP response.' no

if [ "$FAILURES" -eq 0 ]; then
  echo "RESULT: all cases behave as required"
  exit 0
fi
echo "RESULT: $FAILURES check(s) failed"
exit 1
