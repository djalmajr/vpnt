#!/usr/bin/env python3
"""Behavioural oracle for the VPT-29 Fortinet local-scope wiring.

It runs the real openfortivpn binary against a loopback TLS gateway and a fake
pppd, and asserts what reaches the pppd side of the pty. Nothing leaves the
machine: no real pppd, no network beyond 127.0.0.1, no profile, no service.

usage: local_cidr_wiring.py <openfortivpn> <work-dir> <cert.pem> <key.pem>
                            <sha256-pin> <scope> [as-root-argv...]
       local_cidr_wiring.py --print-fake-pppd

The binary must have been built with PPP_PATH=<work-dir>/fake-pppd (the check
script rebuilds a private copy of the prepared tree that way). Each case gets
its own directory under <work-dir>; the fake pppd writes `argv` (NUL separated)
and `frames.log` (one hex PPP frame per line, HDLC removed) there.

Exit status: 0 every case behaved, 1 one did not, 2 the fixture cannot run.
"""

import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

HOLD = 4.0  # longest wait for one frame to reach the pty, in seconds
REFUSED_HOLD = 2.0  # how long a refused frame may still be forwarded, in seconds
LOCAL_IPCP_MARKER = "INFO:   IPCP request sent by local PPP."

# Gateway-to-client PPP frames, starting at the PPP Protocol field.
LCP_A = bytes.fromhex("c021 01 01 0004")
LCP_B = bytes.fromhex("c021 01 02 0004")
IPCP_ACK = "8021 02 {id:02x} 000a 0306 {addr}"
IPCP_IN = bytes.fromhex(IPCP_ACK.format(id=7, addr="0a630002"))  # 10.99.0.2
IPCP_OUT = bytes.fromhex(IPCP_ACK.format(id=8, addr="c000024d"))  # 192.0.2.77
IPCP_NEIGHBOUR = bytes.fromhex(IPCP_ACK.format(id=9, addr="0a630102"))  # 10.99.1.2
CCP_DEFLATE = bytes.fromhex("80fd 01 09 0008 1a04 7800")
CCP_LINK = bytes.fromhex("80fb 01 0a 0004")
COMPRESSED = bytes.fromhex("00fd 0001 8021 0207 000a 0306 c000024d")
COMPRESSED_PFC = bytes.fromhex("fd 0001 8021 0207 000a 0306 c000024d")
MULTILINK = bytes.fromhex("003d c000 0001 8021 0207 000a 0306 c000024d")

# IPCP Configure-Request and Configure-Nak frames. The payload starts at the
# PPP Protocol field, as the existing frames do, and each case mirrors an inert
# example of the pure policy fixture
# (tests/fixtures/openfortivpn/local_ipcp_scope.c and
# local_ipcp_scope_boundaries.c), so the behavioural verdict here is a check
# of the same decision, not a re-derivation of it.
# Modern CI_ADDR: in a Configure-Request the address is the technical peer's,
# which the policy never checks; in a Configure-Ack/-Nak it is the local
# address, which is checked. A Configure-Nak commits nothing.
# Legacy CI_ADDRS: in a Configure-Request the address at ciaddr1 is the sender's
# and the address at ciaddr2 is the local one; in a Configure-Ack/-Nak the
# address at ciaddr1 is the local one. An out-of-scope or zero local address
# ends the attempt before pppd.
CONFREQ_MODERN_PEER_OUTSIDE = bytes.fromhex("8021 01 2a 000a 0306 cb007109")  # peer 203.0.113.9, not checked
CONFREQ_LEGACY_LOCAL_IN = bytes.fromhex("8021 01 2b 000e 010a a9fe0201 0a630002")  # local 10.99.0.2 at ciaddr2
CONFREQ_LEGACY_PEER_IN_LOCAL_OUT = bytes.fromhex("8021 01 2c 000e 010a 0a630002 cb007109")  # peer 10.99.0.2 in, local 203.0.113.9 out
CONFREQ_LEGACY_ZERO_LOCAL = bytes.fromhex("8021 01 2d 000e 010a a9fe0201 00000000")  # local 0.0.0.0 at ciaddr2
CONFNAK_MODERN_IN = bytes.fromhex("8021 03 2e 000a 0306 0a630002")  # local 10.99.0.2
CONFNAK_MODERN_OUT = bytes.fromhex("8021 03 2f 000a 0306 cb007109")  # local 203.0.113.9
CONFNAK_MODERN_ZERO = bytes.fromhex("8021 03 30 000a 0306 00000000")  # local 0.0.0.0
CONFNAK_LEGACY_IN = bytes.fromhex("8021 03 31 000e 010a 0a630002 a9fe0201")  # local at ciaddr1 10.99.0.2
CONFNAK_LEGACY_OUT = bytes.fromhex("8021 03 32 000e 010a cb007109 0a630002")  # peer 10.99.0.2 in, local at ciaddr1 203.0.113.9 out

# VPT-56 pinned-scope frames. The client's reader pins its scope to the /32
# of the first accepted ConfAck (here IPCP_IN, 10.99.0.2), so every later
# frame must carry that address to pass. 10.99.0.3 is inside the admin range
# 10.99.0.0/24 the cases run with but outside the pinned /32: a recharter,
# refused in every encoding, while the pinned address keeps passing (the
# compatible renegotiation). Each case mirrors the production sequence
# check, confirm, check of tests/fixtures/openfortivpn/local_ipcp_scope.c.
IPCP_RENEGOTIATE_SAME = bytes.fromhex("8021 02 0a 000a 0306 0a630002")  # re-ack of 10.99.0.2
CONFACK_LEGACY_SAME = bytes.fromhex("8021 02 0b 000e 010a 0a630002 a9fe0201")  # legacy re-ack, ciaddr1 10.99.0.2
CONFACK_MODERN_RECHARTER = bytes.fromhex("8021 02 0c 000a 0306 0a630003")  # 10.99.0.3: in range, outside the /32
CONFNAK_RECHARTER = bytes.fromhex("8021 03 33 000a 0306 0a630003")  # ConfNak may not move the address either
CONFACK_LEGACY_RECHARTER = bytes.fromhex("8021 02 34 000e 010a 0a630003 a9fe0201")  # legacy ciaddr1 10.99.0.3

# VPT-38 B state-up oracle. The fixture build (see
# scripts/linux/check-openfortivpn-local-cidr.sh) gives the compiled client,
# only in the STATE_UP cases, a synthetic, controlled observation of a
# ready interface (only after the client obtained an approved local address)
# and marks the real STATE_UP transition right after the assignment, with a
# local, address-free file in the case directory (VPNT_FAKE_PPPD_DIR). The
# other cases run in the same build without the opt-in and keep the
# previous real interface read. The oracle waits, bounded and verifiable, for
# that marker before scoring a nominal attempt or a scope decision during
# renegotiation: anything else is a setup failure, never a PASS.
STATE_UP_MARKER = "state-up"
STATE_UP_MARKER_CONTENT = b"up\n"
STATE_UP_WAIT = 10.0  # bound on the STATE_UP marker, in seconds
STATE_UP_OPT_IN = {"VPNT_FIXTURE_STATE_UP": "1"}

# (label, frames the gateway sends, frames pppd must read, the client must be
# denied). A frame the client refuses ends the attempt: nothing after it counts.
# Every refused case keeps the LCP frame delivered before the refused frame, so
# a pass cannot come from a client that never started pppd or never delivered.
CASES = [
    ("IPCP local inside the scope reaches the pty",
     [LCP_A, IPCP_IN, LCP_B], [LCP_A, IPCP_IN, LCP_B], False),
    ("IPCP local outside the scope ends the attempt before the pty",
     [LCP_A, IPCP_OUT], [LCP_A], True),
    ("IPCP local in a neighbour /24 ends the attempt before the pty",
     [LCP_A, IPCP_NEIGHBOUR], [LCP_A], True),
    ("CCP offered by the gateway never reaches the pty",
     [LCP_A, CCP_DEFLATE], [LCP_A], True),
    ("individual-link CCP never reaches the pty",
     [LCP_A, CCP_LINK], [LCP_A], True),
    ("a compressed datagram never reaches the pty",
     [LCP_A, COMPRESSED], [LCP_A], True),
    ("a compressed datagram with a compressed protocol field never reaches the pty",
     [LCP_A, COMPRESSED_PFC], [LCP_A], True),
    ("a multilink fragment never reaches the pty",
     [LCP_A, MULTILINK], [LCP_A], True),
    ("IPCP Configure-Request (modern CI_ADDR): peer address outside the scope is allowed",
     [LCP_A, CONFREQ_MODERN_PEER_OUTSIDE], [LCP_A, CONFREQ_MODERN_PEER_OUTSIDE], False),
    ("IPCP Configure-Request (legacy CI_ADDRS): explicit local at ciaddr2 inside the scope is allowed",
     [LCP_A, CONFREQ_LEGACY_LOCAL_IN], [LCP_A, CONFREQ_LEGACY_LOCAL_IN], False),
    ("IPCP Configure-Request (legacy CI_ADDRS): peer inside / explicit local at ciaddr2 outside is refused",
     [LCP_A, CONFREQ_LEGACY_PEER_IN_LOCAL_OUT], [LCP_A], True),
    ("IPCP Configure-Request (legacy CI_ADDRS): zero local at ciaddr2 is refused",
     [LCP_A, CONFREQ_LEGACY_ZERO_LOCAL], [LCP_A], True),
    ("IPCP Configure-Nak (modern CI_ADDR): local inside the scope is allowed",
     [LCP_A, CONFNAK_MODERN_IN], [LCP_A, CONFNAK_MODERN_IN], False),
    ("IPCP Configure-Nak (modern CI_ADDR): local outside the scope is refused",
     [LCP_A, CONFNAK_MODERN_OUT], [LCP_A], True),
    ("IPCP Configure-Nak (modern CI_ADDR): zero local address is refused",
     [LCP_A, CONFNAK_MODERN_ZERO], [LCP_A], True),
    ("IPCP Configure-Nak (legacy CI_ADDRS): explicit local at ciaddr1 inside the scope is allowed",
     [LCP_A, CONFNAK_LEGACY_IN], [LCP_A, CONFNAK_LEGACY_IN], False),
    ("IPCP Configure-Nak (legacy CI_ADDRS): peer inside / explicit local at ciaddr1 outside is refused",
     [LCP_A, CONFNAK_LEGACY_OUT], [LCP_A], True),
    # VPT-56: after the first accepted ConfAck pins the reader to 10.99.0.2/32,
    # another local address is refused before the pty even inside the initial
    # range, in every encoding; the pinned address keeps passing.
    ("After the first ack, a re-ack of the same local (modern CI_ADDR) stays allowed",
     [LCP_A, IPCP_IN, IPCP_RENEGOTIATE_SAME], [LCP_A, IPCP_IN, IPCP_RENEGOTIATE_SAME], False),
    ("After the first ack, a re-ack of the same local (legacy CI_ADDRS at ciaddr1) stays allowed",
     [LCP_A, IPCP_IN, CONFACK_LEGACY_SAME], [LCP_A, IPCP_IN, CONFACK_LEGACY_SAME], False),
    ("After the first ack, another local inside the range (modern ConfAck) is refused before the pty",
     [LCP_A, IPCP_IN, CONFACK_MODERN_RECHARTER], [LCP_A, IPCP_IN], True),
    ("After the first ack, another local inside the range (modern ConfNak) is refused before the pty",
     [LCP_A, IPCP_IN, CONFNAK_RECHARTER], [LCP_A, IPCP_IN], True),
    ("After the first ack, another local inside the range (legacy ConfAck) is refused before the pty",
     [LCP_A, IPCP_IN, CONFACK_LEGACY_RECHARTER], [LCP_A, IPCP_IN], True),
]

# Options pppd must receive: compression off, so the kernel never decompresses,
# and noremoteip, so pppd 2.5 keeps the fixed peer address when the gateway
# sends none instead of closing IPCP. Only the argv is checked here.
REQUIRED_ARGV = ["noccp", "nobsdcomp", "nodeflate", "nopredictor1", "noremoteip"]
# The gateway insists on its own peer address. Without this limit pppd refuses it
# 100 times, one round trip each, and the connection takes six more seconds.
REQUIRED_ARGV_PAIR = ("ipcp-max-failure", "5")
DENIED_EXIT = 3  # VPNT_IPCP_DENIED_EXIT


def fake_pppd():
    return """#!/usr/bin/env python3
import os, signal, sys, termios, tty

def stop(signum, frame):
    sys.exit(0)

signal.signal(signal.SIGTERM, stop)
directory = os.environ["VPNT_FAKE_PPPD_DIR"]
with open(os.path.join(directory, "argv"), "wb") as out:
    out.write(b"".join(a.encode() + b"\\0" for a in sys.argv[1:]))
tty.setraw(0, termios.TCSANOW)
log = os.open(os.path.join(directory, "frames.log"),
              os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)

def emit(raw):
    frame, escaped = bytearray(), False
    for byte in raw:
        if escaped:
            frame.append(byte ^ 0x20)
            escaped = False
        elif byte == 0x7d:
            escaped = True
        else:
            frame.append(byte)
    if frame[:2] == b"\\xff\\x03":
        frame = frame[2:]
    if len(frame) > 2:
        os.write(log, bytes(frame[:-2]).hex().encode() + b"\\n")

def fcs16(data):
    fcs = 0xffff
    for byte in data:
        fcs ^= byte
        for _ in range(8):
            fcs = (fcs >> 1) ^ 0x8408 if fcs & 1 else fcs >> 1
    return fcs ^ 0xffff

# The client lets nothing through to pppd until pppd has spoken first, as a
# real pppd does with its LCP Configure-Request. The hello can be overridden per
# case with a <dir>/hello.hex file (one packet per line);
# the default stays the LCP hello.
hello_file = os.path.join(directory, "hello.hex")
if os.path.exists(hello_file):
    with open(hello_file) as fh:
        hello_frames = [bytes.fromhex(line) for line in fh]
else:
    hello_frames = [bytes.fromhex("ff03 c021 01 01 0004")]
wire = bytearray(b"\x7e")
for frame in hello_frames:
    frame += fcs16(frame).to_bytes(2, "little")
    for byte in frame:
        wire += bytes([0x7d, byte ^ 0x20]) if byte < 0x20 or byte in (0x7d, 0x7e) else bytes([byte])
    wire.append(0x7e)
os.write(1, wire)

pending = bytearray()
while True:
    try:
        data = os.read(0, 4096)
    except OSError:
        break
    if not data:
        break
    for byte in data:
        if byte == 0x7e:
            if pending:
                emit(pending)
            pending = bytearray()
        else:
            pending.append(byte)
"""


def delivered(directory):
    try:
        with open(os.path.join(directory, "frames.log")) as log:
            return [line.strip() for line in log if line.strip()]
    except FileNotFoundError:
        return []


class Gateway(threading.Thread):
    """A loopback TLS gateway that logs the client in and then sends frames."""

    def __init__(self, cert, key, directory, frames, expected,
                 wait_state_up=False, post_frames=(), expected_from_ppp=()):
        super().__init__(daemon=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.context = context
        self.directory = directory
        self.frames = frames
        self.expected = expected
        self.wait_state_up = wait_state_up
        self.post_frames = post_frames
        self.case_start = time.time()
        # The order fact: false until the gateway has observed the valid
        # marker on the expected path. Never set by reading the file
        # directly — a file that exists at the end of the case is not
        # evidence of the transition having happened.
        self.state_up_seen = False
        self.expected_from_ppp = expected_from_ppp
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.stopping = False
        self.notes = []
        self.tunnel_requests = 0

    def run(self):
        while not self.stopping:
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def stop(self):
        self.stopping = True
        self.listener.close()

    @staticmethod
    def respond(conn, body=b"", headers=""):
        conn.sendall(("HTTP/1.1 200 OK\r\n%sContent-Length: %d\r\n\r\n"
                      % (headers, len(body))).encode() + body)

    def serve(self, raw):
        try:
            conn = self.context.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):
            raw.close()
            return
        try:
            buffer = b""
            while True:
                while b"\r\n\r\n" not in buffer:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buffer += chunk
                head, _, buffer = buffer.partition(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                method, path = lines[0].split(" ")[:2]
                length = 0
                for line in lines[1:]:
                    if line.lower().startswith("content-length:"):
                        length = int(line.split(":", 1)[1])
                while len(buffer) < length:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buffer += chunk
                buffer = buffer[length:]
                if path == "/remote/logincheck":
                    self.respond(conn, b"ret=1",
                                 "Set-Cookie: SVPNCOOKIE=fixture; path=/; secure\r\n")
                elif path == "/remote/fortisslvpn_xml":
                    self.respond(conn, b'<?xml version="1.0"?><sslvpn-tunnel ver="2">'
                                       b"</sslvpn-tunnel>")
                elif path == "/remote/sslvpn-tunnel":
                    self.tunnel_requests += 1
                    self.tunnel(conn)
                    return
                else:
                    self.respond(conn)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def closed_by_client(self, conn, timeout):
        conn.settimeout(timeout)
        try:
            return conn.recv(1) == b""
        except (OSError, ssl.SSLError):
            return True

    @staticmethod
    def frame_on_wire(frame):
        return struct.pack(">HHH", len(frame) + 6, 0x5050, len(frame)) + frame

    def tunnel(self, conn):
        if self.expected_from_ppp:
            expected = b"".join(self.frame_on_wire(frame) for frame in self.expected_from_ppp)
            received = bytearray()
            deadline = time.monotonic() + HOLD
            try:
                while len(received) < len(expected):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    conn.settimeout(remaining)
                    chunk = conn.recv(len(expected) - len(received))
                    if not chunk:
                        break
                    received.extend(chunk)
            except (OSError, ssl.SSLError):
                pass
            if received != expected:
                self.notes.append("local PPP requests did not both reach the loopback gateway")
            return
        count = 0
        for frame in self.frames:
            conn.sendall(self.frame_on_wire(frame))
            if count < len(self.expected) and frame.hex() == self.expected[count]:
                count += 1
                deadline = time.monotonic() + HOLD
                while len(delivered(self.directory)) < count:
                    if time.monotonic() > deadline:
                        self.notes.append("frame %d never reached the pty" % count)
                        break
                    time.sleep(0.02)
            else:
                # A frame the client must refuse. Keep the connection open for a
                # while: a client that wrongly forwards it has time to write it
                # to the pty, where the case then sees it. A client that refuses
                # it stops by itself; the exit status is checked by the case.
                self.closed_by_client(conn, REFUSED_HOLD)
                return
        if self.wait_state_up:
            # Bounded, verifiable wait for the client's STATE_UP marker before
            # the case is scored and before any post-transition frame goes out.
            # A timeout, a missing or a tampered marker is a setup failure.
            # Marker mtime and time.time() are both wall clock (mtime comes
            # from os.stat), so the freshness comparison is same-clock.
            marker = os.path.join(self.directory, STATE_UP_MARKER)
            deadline = time.monotonic() + STATE_UP_WAIT
            observed = False
            while time.monotonic() < deadline:
                try:
                    with open(marker, "rb") as f:
                        text = f.read()
                    fresh = os.stat(marker).st_mtime >= self.case_start
                except OSError:
                    text = None
                    fresh = False
                if text == STATE_UP_MARKER_CONTENT and fresh:
                    observed = True
                    break
                time.sleep(0.05)
            if not observed:
                self.notes.append("STATE_UP marker never appeared (or was never fresh) after the pre-transition frames")
                return
            # Only after the marker is observed on this path may the
            # renegotiation frame be sent and may the case be scored as
            # transition-observed.
            self.state_up_seen = True
        # Post-transition phase: only after the transition is observed does
        # the gateway send the renegotiation frame, so the scope decision
        # that follows is provably post-STATE_UP.
        for frame in self.post_frames:
            size = len(frame)
            conn.sendall(bytes([(size + 6) >> 8, (size + 6) & 0xff, 0x50, 0x50,
                                size >> 8, size & 0xff]) + frame)
            self.closed_by_client(conn, REFUSED_HOLD)
            return
        # Everything delivered: close, so the client ends the attempt.
        time.sleep(0.2)


def run_client(binary, as_root, directory, port, pin, scope, extra=(),
               extra_env=None):
    argv = list(as_root) + [binary, "localhost:%d" % port, "-c", os.devnull,
                            "-u", "tester", "--password", "fixture-password",
                            "--trusted-cert", pin, "--no-routes", "--no-dns"]
    if scope:
        argv += ["--fortinet-local-cidr", scope]
    argv += list(extra)
    env = {"HOME": directory, "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "VPNT_FAKE_PPPD_DIR": directory}
    if extra_env:
        env.update(extra_env)
    with open(os.path.join(directory, "client.log"), "wb") as log:
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=log,
                                 stderr=subprocess.STDOUT, env=env,
                                 start_new_session=True)
        try:
            return child.wait(timeout=30)
        except subprocess.TimeoutExpired:
            # Only the group this fixture started, led by the PID it launched.
            os.killpg(child.pid, signal.SIGKILL)
            child.wait()
            return None


def client_log(directory):
    try:
        with open(os.path.join(directory, "client.log"), errors="replace") as log:
            return log.read()
    except FileNotFoundError:
        return ""


def main():
    if sys.argv[1:] == ["--print-fake-pppd"]:
        sys.stdout.write(fake_pppd())
        return 0
    if len(sys.argv) < 7:
        print(__doc__, file=sys.stderr)
        return 2
    binary, work, cert, key, pin, scope = sys.argv[1:7]
    as_root = sys.argv[7:]
    failures = 0

    def verdict(ok, label, detail=""):
        nonlocal failures
        failures += 0 if ok else 1
        print("%s %s%s" % ("PASS" if ok else "FAIL", label,
                           ": " + detail if detail else ""))

    def start(name, frames, expected, local_requests=()):
        directory = os.path.join(work, name)
        os.makedirs(directory)
        if local_requests:
            with open(os.path.join(directory, "hello.hex"), "w") as hello_file:
                hello_file.writelines("ff03" + frame.hex() + "\n" for frame in local_requests)
        gateway = Gateway(cert, key, directory, frames, [f.hex() for f in expected],
                          expected_from_ppp=local_requests)
        gateway.start()
        return directory, gateway

    for number, (label, frames, expected, denied) in enumerate(CASES, 1):
        directory, gateway = start("case%d" % number, frames, expected)
        code = run_client(binary, as_root, directory, gateway.port, pin, scope)
        gateway.stop()
        got = delivered(directory)
        want = [f.hex() for f in expected]
        log = client_log(directory)
        rejected = "IPCP rejected by the Fortinet local IPv4 policy" in log
        # The default hello is LCP, so the marker must not appear.
        marker = log.splitlines().count(LOCAL_IPCP_MARKER)
        problems = []
        if marker:
            problems.append("marker logged on LCP-only traffic (%d time(s))" % marker)
        if code is None:
            problems.append("client timed out")
        if got != want:
            problems.append("pppd read %s, expected %s" % (got, want))
        if denied and (code != DENIED_EXIT or not rejected):
            problems.append("exit=%s rejected_logged=%s, expected exit %d and the log line"
                            % (code, rejected, DENIED_EXIT))
        if not denied and (code == DENIED_EXIT or rejected):
            problems.append("the attempt was denied (exit=%s)" % code)
        problems += gateway.notes
        verdict(not problems, label, "; ".join(problems) or
                "pppd read %d frame(s), exit %s" % (len(got), code))
        if number == 1:
            # The effective pppd argv of the attempt that went through.
            try:
                with open(os.path.join(directory, "argv"), "rb") as argv_file:
                    argv = argv_file.read().split(b"\0")[:-1]
            except FileNotFoundError:
                argv = []
            options = [a.decode("latin-1") for a in argv]
            for option in REQUIRED_ARGV:
                verdict(option in options, "pppd argv carries %s" % option,
                        "argv=%s" % options)
            verdict(REQUIRED_ARGV_PAIR in list(zip(options, options[1:])),
                    "pppd argv carries %s %s" % REQUIRED_ARGV_PAIR, "argv=%s" % options)
            verdict("nodetach" in options and "noipdefault" in options,
                    "pppd argv keeps the fixed Fortinet options", "argv=%s" % options)

    # VPT-38 B state-up oracle. The fixture build marks the real STATE_UP
    # transition with a file in the case directory; this oracle waits for that
    # marker — bounded and verifiable — before scoring a nominal attempt or a
    # scope decision during renegotiation. A timeout, an interface that was
    # never ready, a lost TLS connection or a failure to reach STATE_UP are
    # setup failures, never a PASS.
    STATE_UP_CASES = [
        # (label, pre-transition frames the gateway sends, frames pppd must
        # have read, post-transition frames the gateway sends once the marker
        # appears, the client must be denied). The marker is required for
        # all three cases; a marker the case itself did not earn is not a
        # pass.
        ("STATE_UP: nominal attempt — the client transitions before the verdict",
         [LCP_A, IPCP_IN, LCP_B], [LCP_A, IPCP_IN, LCP_B], (), False),
        ("STATE_UP: renegotiation — a refused scope decision is scored after the transition",
         [LCP_A, IPCP_IN], [LCP_A, IPCP_IN], [IPCP_OUT], True),
        # The pin from the first accepted ack survives the real transition:
        # an in-range recharter sent after STATE_UP is still refused.
        ("STATE_UP: recharter — an in-range ConfAck with another local is refused after the transition",
         [LCP_A, IPCP_IN], [LCP_A, IPCP_IN], [CONFACK_MODERN_RECHARTER], True),
    ]
    state_up_failures = 0
    for number, (label, frames, expected, post_frames, denied) in enumerate(STATE_UP_CASES, 1):
        directory = os.path.join(work, "state-up%d" % number)
        os.makedirs(directory)
        gateway = Gateway(cert, key, directory, frames, [f.hex() for f in expected],
                          wait_state_up=True, post_frames=post_frames)
        gateway.start()
        code = run_client(binary, as_root, directory, gateway.port, pin, scope,
                          (), STATE_UP_OPT_IN)
        gateway.stop()
        got = delivered(directory)
        want = [f.hex() for f in expected]
        log = client_log(directory)
        rejected = "IPCP rejected by the Fortinet local IPv4 policy" in log
        marker = os.path.join(directory, STATE_UP_MARKER)
        problems = []
        if not gateway.state_up_seen:
            # The gateway never observed a valid marker on the expected path:
            # the case cannot prove that the decision happened after the
            # transition, even if a file exists at the end. A file that exists
            # at the end is not evidence of the order.
            problems.append("gateway did not observe the STATE_UP marker on the expected path")
        try:
            with open(marker, "rb") as f:
                marker_content = f.read()
            marker_mtime = os.stat(marker).st_mtime
        except OSError:
            marker_content = None
            marker_mtime = None
        if marker_content is None:
            problems.append("STATE_UP marker never appeared in the case directory")
        else:
            if marker_content != STATE_UP_MARKER_CONTENT:
                problems.append("STATE_UP marker content %r, expected %r"
                                % (marker_content, STATE_UP_MARKER_CONTENT))
            if marker_mtime is not None and marker_mtime < gateway.case_start:
                problems.append("STATE_UP marker predates this case (mtime %s < case start %s)"
                                % (time.ctime(marker_mtime), time.ctime(gateway.case_start)))
        if code is None:
            problems.append("client timed out")
        if got != want:
            problems.append("pppd read %s, expected %s" % (got, want))
        if denied and (code != DENIED_EXIT or not rejected):
            problems.append("exit=%s rejected_logged=%s, expected exit %d and the log line"
                            % (code, rejected, DENIED_EXIT))
        if not denied and code != 0:
            problems.append("the attempt ended with exit=%s, expected 0" % code)
        if not denied and rejected:
            problems.append("the attempt was denied (rejected logged)")
        problems += gateway.notes
        ok = not problems
        verdict(ok, label, "; ".join(problems) or
                "STATE_UP observed, pppd read %d frame(s), exit %s" % (len(got), code))
        state_up_failures += 0 if ok else 1

    if state_up_failures:
        print("STATE_UP oracle: FAIL (%d case(s))" % state_up_failures)
    else:
        print("STATE_UP oracle: PASS")

    # No scope: the client must refuse before it starts pppd.
    directory, gateway = start("noscope", [LCP_A], [LCP_A])
    code = run_client(binary, as_root, directory, gateway.port, pin, "")
    gateway.stop()
    started = os.path.exists(os.path.join(directory, "argv"))
    verdict(code not in (None, 0) and not started and not delivered(directory),
            "no approved scope: pppd is never started",
            "exit=%s pppd_started=%s frames=%s" % (code, started, delivered(directory)))

    # VPT-50: the marker is the fixed line the client prints when the local PPP
    # first hands the gateway an IPCP Configure-Request. The default LCP-hello
    # case above proves absence. Wait until both copies of a normal request
    # with CI_ADDR reach the loopback gateway before ending this case.
    request = bytes.fromhex("8021 01 01 000a 0306 0a630002")
    directory, gateway = start(
        "local-ipcp-req", [], [], local_requests=(request, request))
    code = run_client(binary, as_root, directory, gateway.port, pin, scope)
    gateway.stop()
    log = client_log(directory)
    marker = log.splitlines().count(LOCAL_IPCP_MARKER)
    problems = []
    if code is None:
        problems.append("client timed out")
    if marker != 1:
        problems.append("marker logged %d time(s), expected exactly 1" % marker)
    if code == DENIED_EXIT:
        problems.append("the attempt was denied (exit=%s)" % code)
    problems += gateway.notes
    verdict(not problems,
            "local IPCP request is logged exactly once",
            "marker=%d exit=%s" % (marker, code))

    print("failures=%d" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
