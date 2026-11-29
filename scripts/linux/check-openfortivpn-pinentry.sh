#!/usr/bin/env bash
# Proves, on a compiled openfortivpn, two properties of the pinentry password
# (VPT-29 S2 review, findings F2 and F3):
#
#   F3  the password is asked from the pinentry only after the gateway's
#       --trusted-cert pin was accepted: a wrong pin never starts the pinentry;
#   F2  once the password was read, the pinentry's one-shot descriptor 3 is
#       closed in the client, so no process it starts afterwards (the pppd) can
#       inherit it; and the pinentry itself did get it;
#   S3d the writer's login deadline (a timerfd on descriptor 4) covers the whole
#       login, the request repeated after a TLS reconnection included: when the
#       gateway drops the connection near the end of the window, the client sends
#       zero login bytes once the deadline has passed (cases 5 and 6).
#   VPT-37 the login's bounded write: with the fixture's LD_PRELOAD against the
#       OpenSSL of the client, cases 7 and 8 block the write at the very first
#       send before the peer receives the login. The client must reach SSL_write
#       of the login with the socket non-blocking (the state http_send_login_deadline
#       puts it in, recorded in a marker that never carries the buffer, its length
#       or the secret) and must simulate the WANT_WRITE the loop handles.
#       Case 7 (stall) proves the wait: the shim's poll interposer swaps the fd
#       of the observed SSL (POLLOUT) for a synthetic non-blocking eventfd filled
#       up to its limit — POLLOUT is absent, the real socket never sees I/O, the
#       timerfd stays in the wait — so the wait ends only when the timer fires.
#       The peer stays connected until the client exits or the watchdog,
#       collecting zero bytes of login/logout; the real exit instant is compared
#       with the saldo the armed wait recorded, inside the relative margin, and
#       the client itself exits with the deadline category. Case 8 (retry) keeps
#       the real socket and the normal poll: one injected WANT_WRITE, then the
#       same real call; the peer receives the login and the marker proves a retry
#       followed by completion. The two new cases share the CA creation, the
#       pinentry channel, the absolute timerfd and the unprivileged user
#       namespace of the existing script and enable the fixture only through the
#       fixture variable.
#
# usage: scripts/linux/check-openfortivpn-pinentry.sh <path-to-openfortivpn>
#
# Everything is local and synthetic, like check-openfortivpn-pin.sh: a throwaway
# CA and certificates, an `openssl s_server` on 127.0.0.1 whose reply is held
# until the client's descriptors were read, and a fake pinentry that speaks the
# few Assuan lines the client uses. Cases 1-6 need no compiler. Cases 7 and 8
# compile tests/fixtures/openfortivpn/login_write_deadline.c with cc and the
# OpenSSL headers already used by the job (libssl-dev), into the disposable
# directory, and need a C compiler: the toolchain of the linux-openfortivpn job.
# pppd is never needed: the client stops at the login. No network, no sudo
# (an unprivileged user namespace gives the client the uid 0 it checks for).
#
# Exit status: 0 when every case behaves as required, 1 when one does not
# (a binary without the bounded-write patch fails), 2 when the setup cannot run
# (a wrong invocation, a missing tool, or an unavailable user namespace).
# A failure to compile the fixture is reported as a case-7/8 verdict, never as a
# PASS, and never hides the cases 1-6 results.

set -uo pipefail

if [ "$#" -ne 1 ] || [ ! -x "$1" ]; then
  echo "usage: $0 <path-to-openfortivpn>" >&2
  exit 2
fi
BIN=$(readlink -f -- "$1")
for tool in openssl timeout mkfifo mktemp readlink sed grep tr cut python3; do
  command -v "$tool" > /dev/null 2>&1 || { echo "missing tool: $tool" >&2; exit 2; }
done
if [ "$(id -u)" -eq 0 ]; then
  AS_ROOT=""
else
  command -v unshare > /dev/null 2>&1 || { echo "missing tool: unshare" >&2; exit 2; }
  unshare -Ur true 2> /dev/null || { echo "unprivileged user namespaces are unavailable" >&2; exit 2; }
  AS_ROOT="unshare -Ur"
fi

ROOT=$(cd -- "$(dirname -- "$0")/../.." && pwd -P) || { echo "cannot resolve fixture root" >&2; exit 2; }
FIXTURE_C="$ROOT/tests/fixtures/openfortivpn/login_write_deadline.c"

T=$(mktemp -d "${TMPDIR:-/tmp}/vpnt-ofv-pinentry.XXXXXX") || exit 2
SERVER_PID=""
stop_server() {
  # Only the s_server this script started, by its recorded PID.
  if [ -n "$SERVER_PID" ] && kill -0 "$SERVER_PID" 2> /dev/null; then
    kill "$SERVER_PID" 2> /dev/null
    wait "$SERVER_PID" 2> /dev/null
  fi
  SERVER_PID=""
}
cleanup() {
  stop_server
  exec 4>&-
  rm -rf -- "$T"
}
trap cleanup EXIT
cd "$T" || exit 2

PASSWORD="synthetic-pw-$(openssl rand -hex 8)"
: > empty.conf
fail_setup() { echo "setup failed: $1" >&2; exit 2; }

openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 \
  -subj "/CN=vpnt pinentry test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" > /dev/null 2>&1 || fail_setup "ca"
openssl req -newkey rsa:2048 -nodes -keyout srv.key -out srv.csr \
  -subj "/CN=localhost" > /dev/null 2>&1 || fail_setup "server key"
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > srv.ext
openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
  -out srv.pem -extfile srv.ext > /dev/null 2>&1 || fail_setup "server cert"
openssl req -x509 -newkey rsa:2048 -nodes -keyout ss.key -out ss.pem -days 2 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" > /dev/null 2>&1 \
  || fail_setup "self-signed cert"
digest() {
  openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
}
SRV_DIGEST=$(digest srv.pem)
SS_DIGEST=$(digest ss.pem)
[ "${#SRV_DIGEST}" -eq 64 ] && [ "${#SS_DIGEST}" -eq 64 ] && [ "$SRV_DIGEST" != "$SS_DIGEST" ] \
  || fail_setup "digests"

# The fake pinentry: records that it ran, whether it was given descriptor 3 as a
# socket, then answers the Assuan exchange of the client with the password.
cat > pinentry.py << 'PY'
#!/usr/bin/env python3
import json, os, stat, sys
state = {"ran": True, "fd3_socket": False}
try:
    state["fd3_socket"] = stat.S_ISSOCK(os.fstat(3).st_mode)
except OSError:
    pass
with open(sys.argv[1], "w") as mark:
    json.dump(state, mark)
password = sys.argv[2]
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
printf '#!/bin/sh\nexec python3 %s/pinentry.py %s/pinentry.mark %s\n' "$T" "$T" "$PASSWORD" > pinentry
chmod +x pinentry

mkfifo reply.fifo || fail_setup "fifo"
exec 4<> reply.fifo # keeps the server's stdin open; closed on exit

start_server() { # $1 = cert prefix; sets PORT, SERVER_PID, server.log
  local attempt
  for attempt in 1 2 3 4 5; do
    PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])') \
      || return 1
    : > server.log
    openssl s_server -accept "127.0.0.1:$PORT" -cert "$1.pem" -key "$1.key" -naccept 1 \
      < reply.fifo > server.log 2>&1 &
    SERVER_PID=$!
    local waited=0
    while [ "$waited" -lt 50 ]; do
      grep -q '^ACCEPT' server.log && return 0
      kill -0 "$SERVER_PID" 2> /dev/null || break
      sleep 0.1
      waited=$((waited + 1))
    done
    stop_server
  done
  return 1
}

# Runs the client with descriptor 3 an AF_UNIX socket (the capability the
# supervisor installs), holds the server's reply until the client's descriptors
# were read, and prints: `fd3=<open|closed|unreadable> rc=<exit status>`.
drive() { # $1 = port, remaining arguments = --trusted-cert pins
  local port=$1
  shift
  python3 - "$port" "$BIN" "$T" "$AS_ROOT" "$@" << 'PY'
import os, socket, subprocess, sys, time
port, binary, tmp, as_root = sys.argv[1:5]
pins = sys.argv[5:]
argv = as_root.split() + [binary, "localhost:" + port, "-c", tmp + "/empty.conf",
    "-u", "tester", "--pinentry=" + tmp + "/pinentry", "--ca-file", tmp + "/ca.pem",
    "--no-routes", "--no-dns"]
for pin in pins:
    argv += ["--trusted-cert", pin]
mine, theirs = socket.socketpair()
def install():
    os.dup2(theirs.fileno(), 3)
    os.set_inheritable(3, True)
child = subprocess.Popen(argv, pass_fds=(3,), preexec_fn=install, stdin=subprocess.DEVNULL,
    stdout=open(tmp + "/client.log", "w"), stderr=subprocess.STDOUT,
    env={"HOME": tmp, "PATH": os.environ["PATH"]})
theirs.close()
fd3 = "unreadable"
deadline = time.time() + 15
posted = False
while time.time() < deadline and child.poll() is None:
    if "POST /remote/logincheck" in open(tmp + "/server.log", errors="replace").read():
        posted = True
        break
    time.sleep(0.05)
if posted:
    # The client now waits for the login reply: its descriptors are stable.
    try:
        os.stat("/proc/%d/fd" % child.pid)
        fd3 = "open" if os.path.lexists("/proc/%d/fd/3" % child.pid) else "closed"
    except OSError:
        pass
    reply = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    with open(tmp + "/reply.fifo", "wb", buffering=0) as fifo:
        fifo.write(reply)
try:
    rc = child.wait(timeout=15)
except subprocess.TimeoutExpired:
    child.kill()
    child.wait()
    rc = 124
print("fd3=%s rc=%d" % (fd3, rc))
PY
}

# The deadline cases (S3d). The client runs with the vpnt bound transport on
# loopback and the writer's CLOCK_MONOTONIC timerfd on descriptor 4. The gateway
# is a Python TLS server on 127.0.0.1 that drops the first connection (a TCP
# reset) after reading the login request, so the client reconnects and repeats
# the request. mode `late` holds that first connection until the deadline has
# passed: the repeat must then send nothing. mode `early` is the control, with the
# deadline far away: the repeat must arrive, which shows the fixture sees it.
# Prints `key=value` words; all times are CLOCK_MONOTONIC.
drive_deadline() { # $1 = late|early
  python3 - "$BIN" "$T" "$AS_ROOT" "$SRV_DIGEST" "$PASSWORD" "$1" << 'PY'
import ctypes, fcntl, os, re, socket, ssl, subprocess, sys, time
binary, tmp, as_root, pin, password, mode = sys.argv[1:7]
window = 6.0 if mode == "late" else 60.0
out = {"mode": mode, "conns": 0, "first_login": "no", "first_before_deadline": "no",
       "fd4": "unreadable", "fd4_cloexec": "unknown", "second_login": "no",
       "second_secret": "no", "second_bytes": -1, "second_end": "none"}

libc = ctypes.CDLL(None, use_errno=True)
class Spec(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]
class ITimer(ctypes.Structure):
    _fields_ = [("it_interval", Spec), ("it_value", Spec)]
timer = libc.timerfd_create(1, 0o2000000)  # CLOCK_MONOTONIC, TFD_CLOEXEC
deadline_ns = time.monotonic_ns() + int(window * 1e9)
spec = ITimer(Spec(0, 0), Spec(deadline_ns // 10**9, deadline_ns % 10**9))
if timer < 0 or libc.timerfd_settime(timer, 1, ctypes.byref(spec), None) < 0:  # TFD_TIMER_ABSTIME
    sys.exit("timerfd setup failed")

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(tmp + "/srv.pem", tmp + "/srv.key")
listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen(4)
listener.settimeout(20)

def read_request(tls):
    tls.settimeout(5)
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 8192:
        chunk = tls.recv(4096)
        if not chunk:
            return data
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = re.search(rb"content-length: *(\d+)", head, re.I)
    while length and len(body) < int(length.group(1)):
        chunk = tls.recv(4096)
        if not chunk:
            break
        body += chunk
    return head + b"\r\n\r\n" + body

argv = as_root.split() + [binary, "localhost:%d" % listener.getsockname()[1],
    "-c", tmp + "/empty.conf", "-u", "tester", "--pinentry=" + tmp + "/pinentry",
    "--ca-file", tmp + "/ca.pem", "--trusted-cert", pin, "--no-routes", "--no-dns",
    "--ifname=lo", "--vpnt-ifindex=%d" % socket.if_nametoindex("lo"),
    "--vpnt-gateway-ip=127.0.0.1"]
mine, theirs = socket.socketpair()
# The sources sit above 3 and 4 so that placing one cannot overwrite the other.
socket_high = fcntl.fcntl(theirs.fileno(), fcntl.F_DUPFD, 10)
timer_high = fcntl.fcntl(timer, fcntl.F_DUPFD, 10)
def install():
    os.dup2(socket_high, 3)
    os.set_inheritable(3, True)
    os.dup2(timer_high, 4)
    os.set_inheritable(4, True)
child = subprocess.Popen(argv, pass_fds=(3, 4), preexec_fn=install, stdin=subprocess.DEVNULL,
    stdout=open(tmp + "/client.log", "w"), stderr=subprocess.STDOUT,
    env={"HOME": tmp, "PATH": os.environ["PATH"]})
theirs.close()
rc = 124
try:
    # Connection 1: the login request, then a TCP reset.
    raw, _ = listener.accept()
    out["conns"] += 1
    tls = context.wrap_socket(raw, server_side=True)
    request = read_request(tls)
    seen_ns = time.monotonic_ns()
    out["first_login"] = "yes" if request.startswith(b"POST /remote/logincheck") and password.encode() in request else "no"
    out["first_before_deadline"] = "yes" if seen_ns < deadline_ns else "no"
    try:
        flags = [l for l in open("/proc/%d/fdinfo/4" % child.pid) if l.startswith("flags:")]
        out["fd4"] = "open"
        out["fd4_cloexec"] = "yes" if flags and int(flags[0].split()[1], 8) & 0o2000000 else "no"
    except OSError:
        out["fd4"] = "closed" if os.path.isdir("/proc/%d/fd" % child.pid) else "unreadable"
    if mode == "late":
        time.sleep(max(0.0, (deadline_ns - time.monotonic_ns()) / 1e9) + 0.3)
    tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00\x00\x00\x00\x00")
    tls.close()  # RST, no close_notify: the client's read fails with a transport error
    # Connection 2: the client reconnected; what does it send?
    raw, _ = listener.accept()
    out["conns"] += 1
    tls = context.wrap_socket(raw, server_side=True)
    if mode == "early":
        request = read_request(tls)
        out["second_login"] = "yes" if request.startswith(b"POST /remote/logincheck") else "no"
        out["second_secret"] = "yes" if password.encode() in request else "no"
        tls.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        out["second_bytes"] = len(request)
    else:
        tls.settimeout(4)
        received = b""
        try:
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    out["second_end"] = "eof"
                    break
                received += chunk
        except socket.timeout:
            out["second_end"] = "timeout"
        except OSError:
            out["second_end"] = "reset"
        out["second_bytes"] = len(received)
        out["second_login"] = "yes" if b"/remote/logincheck" in received else "no"
        out["second_secret"] = "yes" if password.encode() in received else "no"
    listener.settimeout(1.5)
    try:  # a third connection is the client's logout attempt, none is expected
        extra, _ = listener.accept()
        out["conns"] += 1
        extra.close()
    except OSError:
        pass
    rc = child.wait(timeout=15)
except Exception as error:  # reported as a failing verdict, never swallowed
    out["error"] = type(error).__name__ + ":" + str(error).replace(" ", "_")
finally:
    if child.poll() is None:
        child.kill()
        child.wait()
        rc = 124
    else:
        rc = child.returncode
    listener.close()
    mine.close()
    for descriptor in (socket_high, timer_high, timer):
        os.close(descriptor)
out["rc"] = rc
print(" ".join("%s=%s" % item for item in out.items()))
PY
}

# Builds the write fixture from tests/fixtures/openfortivpn/login_write_deadline.c,
# the LD_PRELOAD interposer against the client's OpenSSL. Only the two new cases
# use it; it is built once into the disposable directory. A build failure leaves
# FIXTURE_SO empty: the new cases then fail as reported, never as PASS.
build_write_fixture() {
  FIXTURE_SO=
  if [ ! -f "$FIXTURE_C" ]; then
    echo "fixture missing: $FIXTURE_C" >&2
    return 1
  fi
  if ! command -v cc > /dev/null 2>&1; then
    echo "missing tool: cc" >&2
    return 1
  fi
  # The same OpenSSL already used by the job (libssl-dev): no other dependency.
  if ! cc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC \
      -o "$T/login_write_fixture.so" "$FIXTURE_C" -lssl -lcrypto -ldl \
      > "$T/fixture-build.log" 2>&1; then
    echo "fixture did not compile (see $T/fixture-build.log)" >&2
    return 1
  fi
  [ -s "$T/login_write_fixture.so" ] || { echo "fixture did not compile" >&2; return 1; }
  FIXTURE_SO="$T/login_write_fixture.so"
}

# Runs the client with the write fixture preloaded. The shim blocks the write
# at the very first send and simulates the WANT_WRITE the bounded-write loop
# handles; the marker never carries the buffer, its length or the secret.
# Usage: drive_write_fixture <mode> <window-seconds> <wait-seconds>
# Prints key=value words; all clocks are CLOCK_MONOTONIC.
drive_write_fixture() { # $1 = stall|retry, $2 = window, $3 = wait
  python3 - "$FIXTURE_SO" "$BIN" "$T" "$AS_ROOT" "$SRV_DIGEST" "$PASSWORD" "$1" "$2" "$3" << 'PY'
import ctypes, fcntl, os, re, socket, ssl, subprocess, sys, time
fixture_so, binary, tmp, as_root, pin, password, mode = sys.argv[1:8]
window = float(sys.argv[8])
wait = float(sys.argv[9])
marker_path = tmp + "/write.mark"
out = {"mode": mode, "conns": 0, "peer_bytes": -1, "peer_end": "none",
       "first_login": "no", "secret": "no", "rc": 124, "elapsed_ns": -1,
       "elapsed_s": "0.0", "saldo_ns": -1, "saldo_s": "0.0", "window_ns": -1,
       "exit_instant_ns": -1, "wait_armed": "0", "logout": "n/a"}
child = None
listener = None
timer = None
socket_high = None
timer_high = None
mine = None
theirs = None
rc = 124
try:
    libc = ctypes.CDLL(None, use_errno=True)
    class Spec(ctypes.Structure):
        _fields_ = [("tv_sec", ctypes.c_long), ("tv_nsec", ctypes.c_long)]
    class ITimer(ctypes.Structure):
        _fields_ = [("it_interval", Spec), ("it_value", Spec)]
    timer = libc.timerfd_create(1, 0o2000000)  # CLOCK_MONOTONIC, TFD_CLOEXEC
    deadline_ns = time.monotonic_ns() + int(window * 1e9)
    spec = ITimer(Spec(0, 0), Spec(deadline_ns // 10**9, deadline_ns % 10**9))
    if timer < 0 or libc.timerfd_settime(timer, 1, ctypes.byref(spec), None) < 0:
        sys.exit("timerfd setup failed")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp + "/srv.pem", tmp + "/srv.key")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(20)

    env = {"HOME": tmp, "PATH": os.environ["PATH"],
           "LD_PRELOAD": fixture_so,
           "VPNT_LOGIN_WRITE_FIXTURE": mode,
           "VPNT_LOGIN_WRITE_MARK": marker_path}
    argv = as_root.split() + [binary, "localhost:%d" % listener.getsockname()[1],
        "-c", tmp + "/empty.conf", "-u", "tester", "--pinentry=" + tmp + "/pinentry",
        "--ca-file", tmp + "/ca.pem", "--trusted-cert", pin, "--no-routes", "--no-dns",
        "--ifname=lo", "--vpnt-ifindex=%d" % socket.if_nametoindex("lo"),
        "--vpnt-gateway-ip=127.0.0.1"]
    mine, theirs = socket.socketpair()
    # The sources sit above 3 and 4 so that placing one cannot overwrite the other.
    socket_high = fcntl.fcntl(theirs.fileno(), fcntl.F_DUPFD, 10)
    timer_high = fcntl.fcntl(timer, fcntl.F_DUPFD, 10)
    def install():
        os.dup2(socket_high, 3)
        os.set_inheritable(3, True)
        os.dup2(timer_high, 4)
        os.set_inheritable(4, True)
    child = subprocess.Popen(argv, pass_fds=(3, 4), preexec_fn=install,
        stdin=subprocess.DEVNULL,
        stdout=open(tmp + "/client.log", "w"), stderr=subprocess.STDOUT,
        env=env)
    theirs.close()
    theirs = None
    start_s = time.monotonic()
    try:
        raw, _ = listener.accept()
        out["conns"] += 1
        tls = context.wrap_socket(raw, server_side=True)
        if mode == "retry":
            # Read the login request to its end; the peer receives the login.
            tls.settimeout(5)
            data = b""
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
            request = head + b"\r\n\r\n" + body
            out["peer_bytes"] = len(request)
            out["first_login"] = "yes" if request.startswith(b"POST /remote/logincheck") else "no"
            # yes/no only: the credential bytes never leave this process.
            out["secret"] = "yes" if password.encode() in request else "no"
            out["peer_end"] = "eof"
            try:
                tls.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            try:
                tls.close()
            except OSError:
                pass
            # After an auth failure the client reconnects and logs out: the
            # conversation the implementation runs before exiting. Complete
            # it deterministically — handshake, logout request, response and
            # TLS shutdown — so the client can exit within the watchdog.
            out["logout"] = "absent"
            try:
                listener.settimeout(wait)
                raw, _ = listener.accept()
                out["conns"] += 1
                tls2 = context.wrap_socket(raw, server_side=True)
                tls2.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 8192:
                    chunk = tls2.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                if b"/remote/logout" in data:
                    try:
                        tls2.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    except OSError:
                        pass
                    # The deterministic end of the conversation: the response
                    # the implementation expects after the logout request.
                    out["logout"] = "yes"
                    try:
                        tls2.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                try:
                    tls2.close()
                except OSError:
                    pass
            except OSError:
                pass
            rc = child.wait(timeout=wait)
        else:
            # stall: the peer stays connected until the client exits or the
            # watchdog, collecting zero bytes of login/logout. It is never
            # closed before the deadline the client is waiting on.
            tls.settimeout(wait)
            received = b""
            try:
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        out["peer_end"] = "eof"
                        break
                    received += chunk
            except socket.timeout:
                out["peer_end"] = "timeout"
            except OSError:
                out["peer_end"] = "reset"
            out["peer_bytes"] = len(received)
            try:
                tls.close()
            except OSError:
                pass
            elapsed_since_start = time.monotonic() - start_s
            rc = child.wait(timeout=max(0.1, wait - elapsed_since_start))
        out["exit_instant_ns"] = str(time.monotonic_ns())
    except subprocess.TimeoutExpired:
        # The watchdog beat the client: kill it, and let the receipt record the
        # moment the watchdog fired.
        out["exit_instant_ns"] = str(time.monotonic_ns())
        try:
            child.kill()
            child.wait()
        except Exception:
            pass
        rc = 124
    except Exception as error:
        # The driver errored: never swallow it in a verdict.
        out["error"] = type(error).__name__ + ":" + str(error).replace(" ", "_")
        out["exit_instant_ns"] = str(time.monotonic_ns())
        try:
            child.wait(timeout=2)
        except Exception:
            pass
finally:
    if child is not None and child.poll() is None:
        child.kill()
        child.wait()
        rc = 124
    if listener is not None:
        listener.close()
    if mine is not None:
        mine.close()
    for descriptor in (socket_high, timer_high, timer):
        if descriptor is not None:
            os.close(descriptor)
out["rc"] = rc

# The marker is the fixture's receipt: only flags and clocks.
marker = {}
try:
    for line in open(marker_path, errors="replace"):
        if "=" in line:
            key, _, value = line.strip().partition("=")
            marker[key] = value
except OSError:
    pass
out["first_write_seen"] = marker.get("first_write_seen", "0")
out["socket_nonblock"] = marker.get("socket_nonblock", "-1")
out["saldo_ns"] = marker.get("timer_left_ns", "-1")
out["retry_injected"] = marker.get("retry_injected", "0")
out["completed"] = marker.get("completed", "0")
out["wait_armed"] = marker.get("wait_armed", "0")
out["window_ns"] = str(int(window * 1e9))
try:
    first_ns = int(marker.get("first_write_mono_ns", "0"))
except ValueError:
    first_ns = 0
try:
    exit_ns = int(out["exit_instant_ns"])
except ValueError:
    exit_ns = 0
try:
    saldo_ns = int(out["saldo_ns"])
except ValueError:
    saldo_ns = -1
if first_ns > 0 and exit_ns > 0:
    out["elapsed_ns"] = str(exit_ns - first_ns)
    out["elapsed_s"] = "%.2f" % ((exit_ns - first_ns) / 1e9)
if saldo_ns > 0:
    out["saldo_s"] = "%.2f" % (saldo_ns / 1e9)
print(" ".join("%s=%s" % item for item in out.items()))

PY
}

FAILURES=0
verdict() { # $1 = label, $2 = PASS|FAIL, $3 = reason
  printf '%-5s %s: %s\n' "$2" "$1" "$3"
  [ "$2" = PASS ] || FAILURES=$((FAILURES + 1))
}

# run_case <label> <cert prefix> <expect: login|refused> <pin>
run_case() {
  local label=$1 cert=$2 expect=$3 pin=$4 result fd3 rc ran=no secret=no login=no
  rm -f pinentry.mark
  start_server "$cert" || { verdict "$label" FAIL "s_server did not start"; return; }
  result=$(drive "$PORT" "$pin")
  sleep 0.3
  stop_server
  fd3=$(printf '%s' "$result" | sed -n 's/.*fd3=\([a-z]*\).*/\1/p')
  rc=$(printf '%s' "$result" | sed -n 's/.*rc=\([0-9]*\).*/\1/p')
  [ -e pinentry.mark ] && ran=yes
  grep -q '^POST /remote/logincheck' server.log && login=yes
  grep -q -F -- "$PASSWORD" server.log && secret=yes
  if [ "$expect" = refused ]; then
    if [ "$ran" = no ] && [ "$login" = no ] && [ "$secret" = no ] && [ "$rc" != 0 ] && [ "$rc" != 124 ]; then
      verdict "$label" PASS "refused; the pinentry never ran, no credential left the client (exit $rc)"
    else
      verdict "$label" FAIL "pinentry_ran=$ran login=$login credential_at_server=$secret exit=$rc"
    fi
    return
  fi
  if [ "$ran" = yes ] && grep -q '"fd3_socket": true' pinentry.mark \
    && [ "$login" = yes ] && [ "$secret" = yes ]; then
    verdict "$label (pinentry got fd 3, login sent)" PASS "after the pin was accepted"
  else
    verdict "$label (pinentry got fd 3, login sent)" FAIL "pinentry_ran=$ran login=$login credential_at_server=$secret exit=$rc: $(cat pinentry.mark 2> /dev/null)"
  fi
  if [ "$fd3" = closed ]; then
    verdict "$label (fd 3 after the read)" PASS "descriptor 3 is closed in the client while it waits for the login reply"
  else
    verdict "$label (fd 3 after the read)" FAIL "descriptor 3 is $fd3 in the client: a process it starts inherits it"
  fi
}

echo "binary: $BIN"
run_case "1 PKI valid + wrong digest   -> pinentry not asked" srv refused "$SS_DIGEST"
run_case "2 self-signed + wrong digest -> pinentry not asked" ss refused "$SRV_DIGEST"
run_case "3 PKI valid + right digest   -> asked after the pin" srv login "$SRV_DIGEST"
run_case "4 self-signed + right digest -> asked after the pin" ss login "$SS_DIGEST"

field() { printf '%s' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p"; }

# run_deadline_case <label> <late|early>
run_deadline_case() {
  local label=$1 mode=$2 result
  rm -f pinentry.mark
  result=$(drive_deadline "$mode" 2> driver.err) || {
    verdict "$label" FAIL "driver failed: $(tr '\n' ' ' < driver.err)"
    return
  }
  local conns first before fd4 cloexec second_login second_secret second_bytes second_end rc err
  conns=$(field "$result" conns); first=$(field "$result" first_login)
  before=$(field "$result" first_before_deadline); fd4=$(field "$result" fd4)
  cloexec=$(field "$result" fd4_cloexec); second_login=$(field "$result" second_login)
  second_secret=$(field "$result" second_secret); second_bytes=$(field "$result" second_bytes)
  second_end=$(field "$result" second_end); rc=$(field "$result" rc); err=$(field "$result" error)
  if [ "$first" != yes ] || [ "$before" != yes ]; then
    verdict "$label (setup)" FAIL "the first login was not seen before the deadline: $result; client: $(tail -n 4 client.log | tr '\n' '|')"
    return
  fi
  if [ "$fd4" = open ] && [ "$cloexec" = yes ]; then
    verdict "$label (fd 4 during the login)" PASS "the deadline timer is open and close-on-exec while the login runs"
  else
    verdict "$label (fd 4 during the login)" FAIL "fd4=$fd4 close_on_exec=$cloexec: $result"
  fi
  if [ "$mode" = early ]; then
    if [ -z "$err" ] && [ "$conns" -ge 2 ] && [ "$second_login" = yes ] && [ "$second_secret" = yes ]; then
      verdict "$label (resend before the deadline)" PASS "the client reconnected and repeated the login (control: the fixture sees a resend)"
    else
      verdict "$label (resend before the deadline)" FAIL "$result"
    fi
    return
  fi
  if [ -z "$err" ] && [ "$conns" -eq 2 ] && [ "$second_bytes" = 0 ] && [ "$second_login" = no ] \
    && [ "$second_secret" = no ] && [ "$rc" != 0 ] && [ "$rc" != 124 ] \
    && grep -q 'VPN establishment deadline expired or unavailable' client.log; then
    verdict "$label (resend after the deadline)" PASS "reconnected after the cutoff, zero bytes sent, no logout either (exit $rc, second connection ended: $second_end)"
  else
    verdict "$label (resend after the deadline)" FAIL "$result"
  fi
}


# The write fixture cases (VPT-37). They share the CA, pinentry channel,
# absolute timerfd and unprivileged user namespace of the existing cases and
# enable the fixture only through the fixture variable.
# run_write_fixture_case <label> <mode> <window> <wait>
run_write_fixture_case() {
  local label=$1 mode=$2 window=$3 wait=$4 result err conns
  rm -f write.mark
  if [ ! -s "$FIXTURE_SO" ]; then
    verdict "$label" FAIL "write fixture was not built (cc or OpenSSL headers unavailable); cases 7 and 8 need it"
    return
  fi
  result=$(drive_write_fixture "$mode" "$window" "$wait" 2> driver-write.err) || {
    verdict "$label" FAIL "driver failed: $(tr '\n' ' ' < driver-write.err)"
    return
  }
  err=$(field "$result" error)
  conns=$(field "$result" conns)
  local first_seen nonblock retry completed login secret bytes end rc elapsed elapsed_s wait_armed saldo saldo_s logout
  first_seen=$(field "$result" first_write_seen)
  nonblock=$(field "$result" socket_nonblock)
  saldo=$(field "$result" saldo_ns)
  saldo_s=$(field "$result" saldo_s)
  retry=$(field "$result" retry_injected)
  completed=$(field "$result" completed)
  login=$(field "$result" first_login)
  secret=$(field "$result" secret)
  bytes=$(field "$result" peer_bytes)
  end=$(field "$result" peer_end)
  rc=$(field "$result" rc)
  elapsed=$(field "$result" elapsed_ns)
  elapsed_s=$(field "$result" elapsed_s)
  wait_armed=$(field "$result" wait_armed)
  logout=$(field "$result" logout)
  case $saldo in ""|*[!0-9-]*) saldo=-1 ;; esac
  case $elapsed in ""|*[!0-9-]*) elapsed=-1 ;; esac

  if [ -n "$err" ]; then
    verdict "$label (setup)" FAIL "the driver failed: $err"
    return
  fi
  if [ "$first_seen" != 1 ]; then
    verdict "$label (setup)" FAIL "the client never reached the write (no marker: $result)"
    return
  fi
  if [ "$nonblock" != 1 ]; then
    verdict "$label (setup)" FAIL "the socket was not non-blocking at the first call (socket_nonblock=$nonblock): the marker detects a blocking regression"
    return
  fi
  if [ "$saldo" -le 0 ]; then
    verdict "$label (setup)" FAIL "the first attempt did not carry a timer saldo (timer_left_ns=$saldo)"
    return
  fi
  if [ "$conns" -lt 1 ]; then
    verdict "$label (setup)" FAIL "the TLS handshake did not happen (conns=$conns)"
    return
  fi
  if [ "$mode" = stall ] && [ "$conns" != 1 ]; then
    verdict "$label (setup)" FAIL "an unexpected reconnection happened in the stall case (conns=$conns)"
    return
  fi
  if [ "$mode" != stall ] && [ "$conns" != 2 ]; then
    verdict "$label (setup)" FAIL "the conversation has unexpected connections (conns=$conns): expected the login handshake and the logout reconnection"
    return
  fi
  if [ "$mode" = stall ] && [ "$wait_armed" != 1 ]; then
    verdict "$label (setup)" FAIL "the write wait was not armed (wait_armed=$wait_armed): the synthetic descriptor did not absorb the poll"
    return
  fi

  if [ "$mode" = stall ]; then
    # Wait control: the peer must never receive bytes, the client must exit
    # itself with the deadline category inside the relative margin, and the
    # exit instant must match the saldo the armed wait carried. Any failure in
    # that window is a watchdog signal, never a setup phase.
    if [ "$retry" != 0 ] || [ "$completed" != 0 ]; then
      verdict "$label (wait)" FAIL "a real write happened in the stall case (retry_injected=$retry completed=$completed)"
      return
    fi
    if [ "$rc" = 124 ]; then
      verdict "$label (wait)" FAIL "the client did not exit within the watchdog (rc=124 after ${wait}s): the stall proof must fail by the watchdog, not by a phase failure"
      return
    fi
    if [ "$rc" = 0 ]; then
      verdict "$label (wait)" FAIL "the client exited with 0 (rc=0), not the deadline category"
      return
    fi
    if ! grep -q 'VPN establishment deadline expired or unavailable' client.log; then
      verdict "$label (wait)" FAIL "the client exited without the deadline category (client.log: $(tail -n 3 client.log | tr '\n' '|'))"
      return
    fi
    if [ -n "$bytes" ] && [ "$bytes" != 0 ]; then
      verdict "$label (wait)" FAIL "the peer received bytes (login/logout) after the deadline (peer_bytes=$bytes peer_end=$end)"
      return
    fi
    if [ "$elapsed" -lt 0 ]; then
      verdict "$label (wait)" FAIL "the marker carried no usable clock (elapsed unreadable)"
      return
    fi
    if [ "$elapsed" -lt $((saldo - 1000000000)) ]; then
      verdict "$label (wait)" FAIL "the client exited earlier than the armed wait could allow (elapsed=${elapsed}ns, saldo=${saldo}ns)"
      return
    fi
    if [ "$elapsed" -gt $((saldo + 6000000000)) ]; then
      verdict "$label (wait)" FAIL "the client exited outside the relative margin (elapsed=${elapsed}ns, saldo=${saldo}ns)"
      return
    fi
    verdict "$label (wait)" PASS "the first attempt carried saldo, the wait was armed with the synthetic descriptor, the operation stayed connected until the timer fired, the client exited itself with the deadline category, and the peer received nothing (elapsed ${elapsed_s}s, saldo ${saldo_s}s, rc $rc, peer $end)"
    return
  fi

  # Recovery control: one injected WANT_WRITE, then the real call.
  if [ "$retry" != 1 ]; then
    verdict "$label (setup)" FAIL "no retry was injected (retry_injected=$retry)"
    return
  fi
  if [ "$completed" != 1 ]; then
    verdict "$label (setup)" FAIL "the real call never completed (completed=$completed)"
    return
  fi
  if [ "$login" != yes ]; then
    verdict "$label (recovery)" FAIL "the peer did not receive the login request (peer_bytes=$bytes peer_end=$end)"
    return
  fi
  if [ "$secret" != yes ]; then
    verdict "$label (recovery)" FAIL "the credential was not in the received login request"
    return
  fi
  if [ "$logout" != yes ]; then
    verdict "$label (recovery)" FAIL "the conversation was not finalized (logout=$logout): the client did not run the logout path after the auth failure"
    return
  fi
  if [ "$rc" = 124 ]; then
    verdict "$label (recovery)" FAIL "the client did not exit within the watchdog (rc=124 after ${wait}s)"
    return
  fi
  if grep -q 'VPN establishment deadline expired or unavailable' client.log; then
    verdict "$label (recovery)" FAIL "the client logged the deadline category — the recovery must not hit the deadline"
    return
  fi
  verdict "$label (recovery)" PASS "the peer received the login and the marker proves a retry followed by completion (rc $rc, peer $end, bytes $bytes, logout $logout)"
}

run_deadline_case "5 deadline passed, gateway drops TLS -> nothing sent  " late
run_deadline_case "6 deadline far, gateway drops TLS  -> login repeated " early

# Cases 7 and 8 (VPT-37): the bounded login write. Built once into the
# disposable directory; a build failure reports the two cases as failed, never
# as passed, and leaves the earlier cases 1-6 verdicts untouched.
build_write_fixture || echo "write fixture unavailable; cases 7 and 8 will report it" >&2
run_write_fixture_case "7 write stall -> wait, deadline, nothing sent  " stall 3.0 9.0
run_write_fixture_case "8 write retry -> login sent after one retry    " retry 6.0 20.0

if [ "$FAILURES" -eq 0 ]; then
  echo "RESULT: all cases behave as required"
  exit 0
fi
echo "RESULT: $FAILURES check(s) failed"
exit 1
