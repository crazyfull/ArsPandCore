#!/usr/bin/env python3
"""HTTPS test server for AuthClient: starts it with a self-signed certificate, runs
`ArsPandCoreTests --https 127.0.0.1:<port> <server.pem>` against it and checks what the server received.
usage: authServerTest.py <path to ArsPandCoreTests>"""
import base64
import json
import os
import re
import socket
import struct
import shutil
import ssl
import os
import select
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import authpacket as lp
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

received = []
problems = []
syncs = []          # (username, etag, seller) of every sync
seen_ids = []       # ids of every notices/seen
ticks = {}
seen_calls = {"seenbad": 0}
lock = threading.Lock()

tunnel_requests = []     # first line of the handshake of every tunnel connection
tunnel_logins = []       # (user, password, accepted) of every login on a tunnel connection
login_problems = []      # login packets that are not well formed
login_sizes = []         # size of every login packet
login_packets = []       # every login packet
tunnel_open = [0, 0]     # open now, most open at once
TUNNEL_PORT = [0]
DNS_PORT = [0]
DNS_NAMES = {"vpn.test.invalid": ("127.0.0.1", None), "irc.x81.ir": ("192.0.2.7", "2001:db8::7")}

SYNC = "/api/client/v1/sync"
SEEN = "/api/client/v1/notices/seen"
ETAG = "v1-0123456789abcdef"


def data_for(user, etag):
    """The 200 answer for a known user: the etag decides whether settings, configs and notices are present."""
    now = int(time.time())
    with lock:
        ticks[user] = ticks.get(user, 0) + 1
        count = ticks[user]
    data = {"etag": ETAG, "serverTime": now, "changed": etag != ETAG,
            "account": {"username": user, "enable": True, "sharedUsers": 1,
                        "profiles": [{"id": 1, "profileId": 7, "name": "Plan", "nameForUsers": "Gold", "status": "active",
                                      "remainingSeconds": 100000 - count, "totalRemaining": 5000000000, "totalLimit": 9000000000}]}}
    if data["changed"]:
        data["settings"] = {"dns": "1.1.1.1", "refreshIntervalSeconds": 1800}
        if user == "core":          # a server whose name only the DNS server of the settings can resolve
            header = "SSH /[random=10,160]/ HTTP/1.1\r\nHost: vpn.test.invalid\r\n\r\n"
            data["settings"] = {"dns": "127.0.0.1", "refreshIntervalSeconds": 1800, "futureSetting": [1, 2]}
            data["unknownMember"] = {"kept": True}
            data["account"]["profiles"][0].update({"rateLimit": "5M/5M", "rateUpload": "5M", "rateDownload": "5M"})
            data["configs"] = [{"id": 7, "name": "Tun", "host": "vpn.test.invalid", "port": TUNNEL_PORT[0], "country": "DE", "protocol": "tcp",
                                "sni": "", "header": base64.b64encode(header.encode()).decode(), "udpOverTcp": False,
                                "minTunnels": 1, "maxTunnels": 3, "futureField": "kept"}]
            data["notices"] = []
            return data
        if user == "kicked":
            data["settings"] = {"dns": "", "refreshIntervalSeconds": 1800, "reconnectDelaySeconds": 4}
            data["configs"] = [{"id": 1, "name": "Tun", "host": "127.0.0.1", "port": TUNNEL_PORT[0], "country": "DE", "protocol": "tcp",
                                "sni": "", "header": "", "udpOverTcp": False, "minTunnels": 1, "maxTunnels": 3}]
            data["notices"] = []
            return data
        if user == "cli":
            header = "SSH /[random=10,160]/ HTTP/1.1\r\nHost: cli.example\r\n\r\n"
            data["settings"] = {"dns": "", "refreshIntervalSeconds": 1800}
            data["configs"] = [
                {"id": 1, "name": "Other", "host": "127.0.0.1", "port": 1, "country": "DE", "protocol": "tcp", "sni": "",
                 "header": "", "udpOverTcp": False, "minTunnels": 1, "maxTunnels": 1},
                {"id": 2, "name": "Chosen", "host": "127.0.0.1", "port": TUNNEL_PORT[0], "country": "NL", "protocol": "tcp", "sni": "",
                 "header": base64.b64encode(header.encode()).decode(), "udpOverTcp": False, "minTunnels": 1, "maxTunnels": 2},
                {"id": 3, "name": "Bare", "host": "127.0.0.1", "port": TUNNEL_PORT[0], "country": "NL", "protocol": "tcp", "sni": "",
                 "header": "", "udpOverTcp": False, "minTunnels": 1, "maxTunnels": 1}]
            data["notices"] = []
            return data
        data["configs"] = [
            {"id": 3, "name": "Berlin", "host": "de1.example.com", "port": 443, "country": "DE", "protocol": "tls",
             "sni": "cdn.example.com", "header": "R0VUIC8gSFRUUC8xLjENCg0K", "udpOverTcp": True, "minTunnels": 2, "maxTunnels": 8},
            {"id": 4, "name": "Plain", "host": "10.0.0.1", "port": 8080, "country": "", "protocol": "tcp", "sni": "",
             "header": "", "udpOverTcp": False, "minTunnels": 1, "maxTunnels": 1},
            {"id": 5, "name": "Unusable", "host": "x.example.com", "port": 0, "protocol": "tcp"},      # port 0: skipped by the client
            {"id": 6, "name": "Unknown transport", "host": "y.example.com", "port": 1, "protocol": "quic"}]
        data["notices"] = [
            {"id": 12, "title": "Welcome", "body": "**Hello** see [x](https://t.me/x)", "format": "markdown", "direction": "auto", "maxViews": 3, "endsAt": 0},
            {"id": 11, "title": "Old", "body": "ended", "format": "markdown", "direction": "rtl", "maxViews": 0, "endsAt": now - 60},
            {"id": 10, "title": "", "body": "first", "format": "markdown", "direction": "ltr", "maxViews": 0, "endsAt": now + 3600}]
    return data


def error(status, code, text):
    return status, {"ok": False, "error": text, "code": code}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        received.append(raw)
        if self.headers.get("Content-Type") != "application/json":
            problems.append("Content-Type: %r" % self.headers.get("Content-Type"))
        path = self.path
        prefix = "/account" if path.startswith("/account/") else ""
        if path[len(prefix):] not in (SYNC, SEEN):
            problems.append("unexpected path %r" % path)
        try:
            body = json.loads(raw.decode("utf-8"))
            user, password = body["username"], body["password"]
        except Exception as exc:
            problems.append("bad request body %r: %s" % (raw, exc))
            user = password = None

        text = None
        status, answer = 200, None
        if path.endswith(SEEN):
            ids = body.get("ids", [])
            with lock:
                if user == "seenbad":
                    seen_calls["seenbad"] += 1
                fail = user == "seenbad" and seen_calls["seenbad"] == 1
                if not fail:
                    seen_ids.append(list(ids))
            status, answer = (500, {"ok": False, "error": "later", "code": "internal"}) if fail else (200, {"ok": True, "data": {"counted": len(ids)}})
        else:
            syncs.append((user, body.get("etag"), body.get("seller")))
            if user == "slow":
                time.sleep(5)
                answer = {"ok": True, "data": data_for("slow", "")}
            elif user == "broken":
                status, text = 500, "oops"
            elif user == "portal":
                text = "<html>sign in to the wifi</html>"
            elif user == "nodata":
                answer = {"ok": True}
            elif user == "bad":
                status, answer = error(400, "bad_request", "Missing field")
            elif user == "disabled":
                status, answer = error(403, "account_disabled", "Your account is switched off")
            elif user == "many":
                status, answer = error(429, "too_many_attempts", "Wait a few minutes")
            elif user == "dup" and body.get("seller") != "shopa":
                status, answer = error(409, "seller_required", "Several sellers have this username: enter the name of your seller")
            elif password == "wrong":
                status, answer = error(401, "invalid_credentials", "Wrong username or password")
            elif user == "weird401":
                status, answer = error(401, "something_else", "Unexpected")
            elif user in ("alice", "dup", "tick", "seenbad", "core", "cli", "kicked"):
                answer = {"ok": True, "data": data_for(user, body.get("etag", ""))}
                if user == "alice":
                    answer["data"]["echoPassword"] = password
            else:
                status, answer = error(401, "invalid_credentials", "Wrong username or password")

        payload = text.encode() if text is not None else json.dumps(answer).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "text/plain" if text is not None else "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except OSError:         # the client may close first (ConnectionAbortedError on Windows, SSLError)
            pass


HANDSHAKE_ANSWERS = [
    b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\n\r\n",
    b"HTTP/1.1 200 OK\nContent-Length: 0\n\n",
    b"SSH-2.0-OpenSSH_9.6 no line end",
    bytes(range(256)) + b"\r\n\r\nbinary",
]


KICKED = []          # the connections of user "kicked" before the one disconnect
REFUSE_KICKED = [3]  # logins of "kicked" that are refused after it (like a RADIUS server whose session is still taken)


def disconnect_once(connection):
    """2 s after the first login of user "kicked": Yamux GoAway (Normal) on its tunnels and close, like ArsPandServer. Once."""
    def disconnect():
        with lock:
            connections = list(KICKED)
            KICKED.append(None)
        for one in connections:
            if one is not None:
                try:
                    one.sendall(bytes([0, 3]) + bytes(10))
                    one.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    with lock:
        if None in KICKED:
            return
        first = not KICKED
        KICKED.append(connection)
    if first:
        threading.Timer(2.0, disconnect).start()


class Tunnel(threading.Thread):
    """A fake ArsPandServer: whatever arrives first is the handshake (answered at once, each time with another kind of answer) unless it is a login packet
    already (no handshake). The login is the first valid auth packet (tests/authpacket.py); the password "secret" is
    accepted with an answer packet 00, everything else is refused with an answer packet 01 and a close. After an accepted login the connection
    stays open and the mux frames are read."""
    def __init__(self, connection):
        super().__init__(daemon=True)
        self.connection = connection

    def run(self):
        with lock:
            tunnel_open[0] += 1
            tunnel_open[1] = max(tunnel_open[1], tunnel_open[0])
        try:
            data = b""
            while True:
                chunk = self.connection.recv(4096)
                if not chunk:
                    return
                data += chunk
                state = lp.parse_at(data, 0)
                if state[0] != "incomplete":
                    break
            if state[0] == "invalid":
                with lock:
                    tunnel_requests.append(data.split(b"\r\n")[0].decode("latin-1"))
                # ArsPandServer's answer is configurable: a websocket answer, another status, no line end at all, binary
                # data, and one that arrives in two pieces. The client has to work with every one of them.
                with lock:
                    kind = len(tunnel_requests) % len(HANDSHAKE_ANSWERS)
                answer = HANDSHAKE_ANSWERS[kind]
                self.connection.sendall(answer[:7])
                time.sleep(0.05)
                self.connection.sendall(answer[7:])
            else:
                with lock:
                    tunnel_requests.append("(no handshake)")
            # the login: the first valid packet in what arrives
            while True:
                found = lp.scan(data)
                if found[0] == "found":
                    break
                if len(data) > 16384:
                    return
                chunk = self.connection.recv(4096)
                if not chunk:
                    return
                data += chunk
            _, start, consumed, content = found
            packet = data[start:start + consumed]
            ulen = content[0] if content else 0
            user = content[1:1 + ulen]
            plen = content[1 + ulen] if len(content) > 1 + ulen else 0
            password = content[2 + ulen:2 + ulen + plen]
            with lock:
                rest = content[2 + ulen + plen:]       # the Device-ID (8 bytes, the same for every tunnel of one core) and
                device = rest[:8]                      # the connection number (4 bytes; left out after a refusal, for
                if ulen == 0 or len(rest) not in (8, 12) or not any(device) or 255 in packet:
                    login_problems.append(packet[:40])
                login_sizes.append(len(packet))
                login_packets.append(packet)
            accepted = password == b"secret"
            if user == b"kicked" and accepted:
                with lock:
                    if None in KICKED and REFUSE_KICKED[0] > 0:     # after the disconnect the first try of each tunnel is refused
                        REFUSE_KICKED[0] -= 1
                        accepted = False
            with lock:
                tunnel_logins.append((user.decode(), password.decode(), accepted))
            self.connection.sendall(lp.response(accepted))
            if not accepted:
                return
            if user == b"kicked":
                disconnect_once(self.connection)
            while self.connection.recv(4096):
                pass
        except OSError:
            pass
        finally:
            with lock:
                tunnel_open[0] -= 1
            self.connection.close()


def serve_tunnels():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    TUNNEL_PORT[0] = listener.getsockname()[1]

    def accept_loop():
        while True:
            connection, _ = listener.accept()
            Tunnel(connection).start()
    threading.Thread(target=accept_loop, daemon=True).start()


def serve_dns():
    """A DNS server on 127.0.0.1 (UDP): the names of DNS_NAMES, NXDOMAIN for the rest."""
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    DNS_PORT[0] = udp.getsockname()[1]

    def loop():
        while True:
            packet, peer = udp.recvfrom(1500)
            labels, at = [], 12
            while packet[at]:
                labels.append(packet[at + 1:at + 1 + packet[at]].decode())
                at += 1 + packet[at]
            question = packet[12:at + 5]
            qtype = struct.unpack("!H", packet[at + 1:at + 3])[0]
            name = ".".join(labels)
            answers, rcode = b"", 0
            if name not in DNS_NAMES:
                rcode = 3
            else:
                v4, v6 = DNS_NAMES[name]
                if qtype == 1 and v4:
                    answers = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + socket.inet_pton(socket.AF_INET, v4)
                if qtype == 28 and v6:
                    answers = b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10" + socket.inet_pton(socket.AF_INET6, v6)
            reply = packet[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, 1 if answers else 0, 0, 0) + question + answers
            udp.sendto(reply, peer)
    threading.Thread(target=loop, daemon=True).start()


def run(command, **kwargs):
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kwargs)


def check_cli(cli, port, ca):
    """ArsPandCoreCli: sign in, list, choose by name, connect (the fake tunnel server sees the handshake of that entry only)."""
    base = [cli, "--server", "https://127.0.0.1:%d" % port, "--ca", ca, "--password", "secret"]
    listing = subprocess.run(base + ["--user", "cli", "--list"], capture_output=True, text=True, timeout=30)
    if listing.returncode != 0 or "Chosen" not in listing.stdout or "Other" not in listing.stdout or "Account: cli" not in listing.stdout:
        problems.append("cli --list: rc=%d %r %r" % (listing.returncode, listing.stdout, listing.stderr))
    refused = subprocess.run(base + ["--user", "nobody", "--list"], capture_output=True, text=True, timeout=30)
    if refused.returncode != 4 or "Wrong username or password" not in refused.stderr:
        problems.append("cli wrong password: rc=%d %r" % (refused.returncode, refused.stderr))
    ambiguous = subprocess.run(base + ["--user", "cli"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    if ambiguous.returncode != 2 or "--config" not in ambiguous.stderr:
        problems.append("cli without a choice: rc=%d %r" % (ambiguous.returncode, ambiguous.stderr))
    missing = subprocess.run(base + ["--user", "cli", "--config", "Nope"], capture_output=True, text=True, timeout=30)
    if missing.returncode != 2:
        problems.append("cli unknown config: rc=%d" % missing.returncode)
    if os.name == "posix":      # in a terminal the list is shown and the choice is asked for (password too)
        import pty
        master, slave = pty.openpty()
        interactive = subprocess.Popen([cli, "--server", "https://127.0.0.1:%d" % port, "--ca", ca, "--user", "cli"],
                                       stdin=slave, stdout=slave, stderr=slave, close_fds=True)
        os.close(slave)
        shown = b""
        sent = []
        end = time.time() + 20
        while time.time() < end and b"Connecting to Chosen" not in shown:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    shown += os.read(master, 4096)
                except OSError:
                    break
            if b"Password: " in shown and "p" not in sent:
                os.write(master, b"secret\n")
                sent.append("p")
            if b"Connect to (" in shown and "c" not in sent:
                os.write(master, b"2\n")
                sent.append("c")
        interactive.terminate()
        interactive.wait(timeout=10)
        os.close(master)
        if b"Connecting to Chosen" not in shown or b"secret" in shown:
            problems.append("cli in a terminal: %r" % shown)
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    listen = "127.0.0.1:%d" % probe.getsockname()[1]
    probe.close()
    before = len(tunnel_requests)
    process = subprocess.Popen(base + ["--user", "cli", "--config", "chosen", "--listen", listen],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 20
    while time.time() < deadline and len(tunnel_requests) - before < 2:
        time.sleep(0.1)
    process.kill()      # hard (Windows has no SIGTERM): what it printed must already have left the program
    out, err = process.communicate(timeout=10)
    mine = tunnel_requests[before:]
    if len(mine) < 2 or not all(re.fullmatch(r"SSH /[A-Za-z0-9]{10,160}/ HTTP/1\.1", line) for line in mine):
        problems.append("cli tunnels: %r\n%s\n%s" % (mine, out, err))
    if "Connecting to Chosen" not in out:
        problems.append("cli output: %r" % out)
    print("cli: %d tunnel handshakes of the chosen entry" % len(mine))

    # an entry without a header: no handshake at all, the login is the first thing on the connection
    logins_before = len(tunnel_logins)
    requests_before = len(tunnel_requests)
    process = subprocess.Popen(base + ["--user", "cli", "--config", "Bare", "--listen", listen], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 20
    while time.time() < deadline and len(tunnel_logins) == logins_before:
        time.sleep(0.1)
    process.kill()
    process.communicate(timeout=10)
    if not (len(tunnel_logins) > logins_before and tunnel_logins[logins_before] == ("cli", "secret", True)):
        problems.append("cli without a handshake: %r" % tunnel_logins[logins_before:])
    if tunnel_requests[requests_before:requests_before + 1] != ["(no handshake)"]:
        problems.append("cli without a handshake: %r" % tunnel_requests[requests_before:])


def main():
    if not shutil.which("openssl"):
        print("openssl not found: skipped")
        return 0
    tests = sys.argv[1]
    work = tempfile.mkdtemp()
    try:
        # One self-signed certificate (a config file: works with OpenSSL and LibreSSL alike); it is also the CA file
        # of the client: a self-signed certificate is its own trust anchor.
        with open(work + "/cert.cnf", "w") as handle:
            handle.write("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n"
                         "[ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:TRUE\n"
                         "keyUsage=digitalSignature,keyCertSign\n")
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-keyout", work + "/server.key",
             "-out", work + "/server.pem", "-days", "2", "-config", work + "/cert.cnf"])

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(work + "/server.pem", work + "/server.key")
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        port = server.server_address[1]
        serve_tunnels()
        serve_dns()

        result = subprocess.run([tests, "--https", "127.0.0.1:%d" % port, work + "/server.pem", str(DNS_PORT[0])], timeout=180)
        if len(sys.argv) > 2:
            check_cli(sys.argv[2], port, work + "/server.pem")
        server.shutdown()
        if problems:
            print("server side problems:", *problems, sep="\n  ")
        print("requests received by the server: %d (%d sync, %d seen)" % (len(received), len(syncs), len(seen_ids)))
        # what only the server can see
        if ("alice", ETAG, None) not in syncs:
            problems.append("the client never sent the etag it held")
        if ("dup", None, "shopa") not in syncs:
            problems.append("the client never sent the seller")
        if not any(12 in ids for ids in seen_ids):
            problems.append("notices/seen never received notice 12")
        # the tunnels: the handshake bytes of the server entry went out untouched, with a new random part every time
        handshakes = [line for line in tunnel_requests if line != "(no handshake)"]
        paths = [re.fullmatch(r"SSH /([A-Za-z0-9]{10,160})/ HTTP/1\.1", line) for line in handshakes]
        if len(handshakes) < 3 or not all(paths):
            problems.append("tunnel handshakes: %r" % tunnel_requests)
        elif len({m.group(1) for m in paths}) != len(paths):
            problems.append("the random part of the handshake repeated")
        # the login of the tunnels: the account of the sync, once per connection, before anything else
        users = {(user, password) for user, password, _ in tunnel_logins}
        if not users <= {("core", "secret"), ("core", "wrong"), ("cli", "secret"), ("kicked", "secret")} or ("core", "wrong") not in users:
            problems.append("tunnel logins: %r" % sorted(users))
        if any(accepted != (password == "secret") for user, password, accepted in tunnel_logins if user != "kicked") or login_problems:
            problems.append("login bytes: %r %r" % (tunnel_logins, login_problems))
        # the login packets differ in size and in content every time, even for the same account
        if len(login_packets) >= 6:
            if len(set(login_packets)) != len(login_packets):
                problems.append("two login packets were equal")
            if len(set(login_sizes)) < 4:
                problems.append("login packet sizes hardly vary: %r" % sorted(set(login_sizes)))
        print("tunnel logins: %d (%d refused)" % (len(tunnel_logins), sum(1 for _, _, ok in tunnel_logins if not ok)))
        if tunnel_open[1] < 3:
            problems.append("never more than %d tunnels at once (max is 3)" % tunnel_open[1])
        print("tunnel connections: %d, most open at once: %d" % (len(tunnel_requests), tunnel_open[1]))
        for problem in problems:
            print("problem:", problem)
        return 1 if result.returncode or problems or not received else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


sys.exit(main())
